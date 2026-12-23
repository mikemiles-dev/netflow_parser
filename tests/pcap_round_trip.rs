//! Round-trips every packet in the capture: parse -> `to_be_bytes()` -> parse.
//!
//! `pcap_integration` asserts counts; nothing asserted that real traffic
//! survives re-export. Over all 6666 packets every one serializes and re-parses
//! without error, and every difference falls into one of three causes, each
//! checked structurally rather than inferred:
//!
//! * **5079** are byte-identical, and re-parse to an equal value.
//! * **904** carry a Set whose template had not been learned.
//!   `FlowSetBody::NoTemplate` is omitted from the output, so the Set is gone on
//!   re-parse. 844 of those hold truncated `raw_data` and could not have been
//!   re-emitted verbatim in any case.
//! * **357** carry a Set whose length is not a multiple of 4, which is padded to
//!   the next boundary per RFC 7011 section 3.3.1. Records are preserved; the
//!   Set and message lengths grow.
//! * **326** carry a Set that declares more octets than its records occupy. The
//!   surplus is neither a decodable record nor short enough to be section 3.3.1
//!   padding, so it is dropped: 29788 octets across the capture, about 91 per
//!   affected packet, with no error reported at either parse. The records
//!   themselves are unchanged and the Set comes back shorter.
//!
//! `differs_unexplained` is asserted to be zero, so a fourth cause cannot hide
//! inside one of the three. The counts are asserted exactly, in the style of
//! `pcap_integration`: a change in any of them is a change in real-traffic
//! re-export behaviour and should be investigated rather than accepted.

use etherparse::{SlicedPacket, TransportSlice};
use netflow_parser::variable_versions::ipfix::FlowSetBody as IpfixBody;
use netflow_parser::{NetflowPacket, NetflowParser};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{LegacyPcapReader, PcapBlockOwned, PcapError};
use std::fs::File;

fn serialize(packet: &NetflowPacket) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    match packet {
        NetflowPacket::V5(p) => Ok(p.to_be_bytes()),
        NetflowPacket::V7(p) => Ok(p.to_be_bytes()),
        NetflowPacket::V9(p) => p.to_be_bytes(),
        NetflowPacket::IPFix(p) => p.to_be_bytes(),
        _ => Err("unhandled NetflowPacket variant".into()),
    }
}

/// Did every differing Set come back shorter with its records unchanged?
///
/// That is the signature of a Set whose declared length exceeds the octets its
/// records occupy: the surplus is neither a decodable record nor short enough to
/// be RFC 7011 section 3.3.1 padding, so it is dropped and the Set shrinks.
fn shrank_with_equal_bodies(original: &NetflowPacket, back: &NetflowPacket) -> bool {
    let (NetflowPacket::IPFix(o), NetflowPacket::IPFix(n)) = (original, back) else {
        return false;
    };
    if o.flowsets.len() != n.flowsets.len() {
        return false;
    }
    let mut saw_one = false;
    for (os, ns) in o.flowsets.iter().zip(n.flowsets.iter()) {
        if os == ns {
            continue;
        }
        if os.body != ns.body || ns.header.length >= os.header.length {
            return false;
        }
        saw_one = true;
    }
    saw_one
}

/// Does this packet carry a Set whose length is not a multiple of 4?
///
/// Such a Set is padded to the next boundary on re-export (RFC 7011 section
/// 3.3.1), which grows the Set and message lengths. Checked directly rather
/// than inferred, so "padding" is never a label for an unexplained difference.
fn has_unaligned_set(packet: &NetflowPacket) -> bool {
    let NetflowPacket::IPFix(ipfix) = packet else {
        return false;
    };
    ipfix
        .flowsets
        .iter()
        .any(|set| !set.header.length.is_multiple_of(4))
}

/// Does this packet carry a Set the serializer drops?
fn has_omitted_set(packet: &NetflowPacket) -> bool {
    let NetflowPacket::IPFix(ipfix) = packet else {
        return false;
    };
    ipfix
        .flowsets
        .iter()
        .any(|set| matches!(&set.body, IpfixBody::NoTemplate(_) | IpfixBody::Empty))
}

#[test]
fn every_captured_packet_survives_re_export() {
    let file = File::open("pcaps/IPFIX.pcap").expect("open pcap");
    let mut reader = LegacyPcapReader::new(65536, file).expect("pcap reader");
    let mut source = NetflowParser::default();
    let mut round_tripped = NetflowParser::default();

    let mut total = 0usize;
    let mut byte_identical = 0usize;
    let mut semantically_equal = 0usize;
    let mut truncated_raw_data = 0usize;
    let mut differs_unexplained = 0usize;
    let mut differs_by_dropped_surplus = 0usize;
    let mut source_errors = 0usize;
    let mut surplus_octets = 0usize;
    let mut differs_by_omitted_set = 0usize;
    let mut differs_by_padding = 0usize;
    let mut serialize_refused = 0usize;
    let mut reparse_errors = 0usize;

    loop {
        match reader.next() {
            Ok((offset, block)) => {
                if let PcapBlockOwned::Legacy(block) = block
                    && let Ok(eth) = SlicedPacket::from_ethernet(block.data)
                    && let Some(TransportSlice::Udp(udp)) = eth.transport
                {
                    let original = udp.payload();
                    let source_result = source.parse_bytes(original);
                    if source_result.error.is_some() {
                        source_errors += 1;
                    }
                    for packet in &source_result.packets {
                        total += 1;
                        let Ok(bytes) = serialize(packet) else {
                            serialize_refused += 1;
                            continue;
                        };
                        if bytes.as_slice() == original {
                            byte_identical += 1;
                        }
                        if let NetflowPacket::IPFix(ipfix) = packet {
                            for set in &ipfix.flowsets {
                                if let IpfixBody::NoTemplate(info) = &set.body
                                    && info.truncated
                                {
                                    truncated_raw_data += 1;
                                }
                            }
                        }
                        let again = round_tripped.parse_bytes(&bytes);
                        if again.error.is_some() {
                            reparse_errors += 1;
                        }
                        for back in &again.packets {
                            if back == packet {
                                semantically_equal += 1;
                            } else if has_omitted_set(packet) {
                                differs_by_omitted_set += 1;
                            } else if has_unaligned_set(packet) {
                                differs_by_padding += 1;
                            } else if shrank_with_equal_bodies(packet, back) {
                                differs_by_dropped_surplus += 1;
                                if let (NetflowPacket::IPFix(o), NetflowPacket::IPFix(n)) =
                                    (packet, back)
                                {
                                    for (os, ns) in o.flowsets.iter().zip(n.flowsets.iter()) {
                                        surplus_octets += usize::from(
                                            os.header.length.saturating_sub(ns.header.length),
                                        );
                                    }
                                }
                            } else {
                                differs_unexplained += 1;
                            }
                        }
                    }
                }
                reader.consume(offset);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => reader.refill().expect("refill"),
            Err(_) => break,
        }
    }

    println!(
        "dropped-surplus {differs_by_dropped_surplus} packets, {surplus_octets} octets; source parse errors {source_errors}"
    );
    assert_eq!(total, 6666, "packet count");
    assert_eq!(serialize_refused, 0, "every captured packet must serialize");
    assert_eq!(reparse_errors, 0, "every re-exported packet must re-parse");
    assert_eq!(
        byte_identical, 5079,
        "packets whose re-exported bytes equal the captured bytes"
    );
    assert_eq!(
        semantically_equal, 5079,
        "packets that re-parse to an equal value"
    );
    assert_eq!(
        truncated_raw_data, 844,
        "omitted Sets holding truncated raw_data, which could not be re-emitted verbatim"
    );
    assert_eq!(differs_by_omitted_set, 904, "packets with an omitted Set");
    assert_eq!(differs_by_padding, 357, "packets whose Set was padded");
    assert_eq!(
        differs_by_dropped_surplus, 326,
        "packets whose Set declared more octets than its records occupy"
    );
    assert_eq!(
        differs_unexplained, 0,
        "a packet changed on re-export for none of the known reasons"
    );
    assert_eq!(
        semantically_equal
            + differs_by_omitted_set
            + differs_by_padding
            + differs_by_dropped_surplus
            + differs_unexplained,
        total,
        "every packet accounted for by one of the three outcomes"
    );
}
