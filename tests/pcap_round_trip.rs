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
//! * **355** carry a Set whose length is not a multiple of 4, which is padded to
//!   the next boundary per RFC 7011 section 3.3.1. Records are preserved; the
//!   Set and message lengths grow.
//! * **328** carry a Set that declares more octets than its records occupy. The
//!   surplus is neither a decodable record nor short enough to be section 3.3.1
//!   padding, so it is dropped: 29869 octets across the capture, about 91 per
//!   affected packet, with no error reported at either parse. The records
//!   themselves are unchanged and the Set comes back shorter.
//!
//! `differs_unexplained` is asserted to be zero, so a fourth cause cannot hide
//! inside one of the three. The counts are asserted exactly, in the style of
//! `pcap_integration`: a change in any of them is a change in real-traffic
//! re-export behaviour and should be investigated rather than accepted.

use etherparse::{SlicedPacket, TransportSlice};
use netflow_parser::variable_versions::field_value::{DataNumber, FieldValue};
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

/// Why a packet differs after re-export, decided by comparing it against the
/// packet it came back as rather than by inspecting it alone.
///
/// Only two differences are allowed, and every surviving Set must otherwise
/// match on Set ID and decoded body. A corrupted record, a reordered Set or a
/// changed header is `Unexplained`, which the test asserts never happens — so
/// a real defect cannot hide behind one of the benign labels.
#[derive(Debug, PartialEq)]
enum Divergence {
    /// A `NoTemplate` or `Empty` Set was omitted from the output.
    OmittedSet,
    /// A Set whose length was not a multiple of 4 was padded to the next
    /// boundary, per RFC 7011 section 3.3.1.
    PaddedSet,
    /// A Set declared more octets than its records occupy; the surplus is
    /// dropped and the Set comes back shorter.
    DroppedSurplus(usize),
    Unexplained,
}

fn classify(original: &NetflowPacket, back: &NetflowPacket) -> Divergence {
    let (NetflowPacket::IPFix(before), NetflowPacket::IPFix(after)) = (original, back) else {
        return Divergence::Unexplained;
    };
    if before.header != after.header
        && (before.header.export_time != after.header.export_time
            || before.header.sequence_number != after.header.sequence_number
            || before.header.observation_domain_id != after.header.observation_domain_id
            || before.header.version != after.header.version)
    {
        // Only `length` may move, and only as a consequence of the Set changes
        // accounted for below.
        return Divergence::Unexplained;
    }

    let surviving: Vec<_> = before
        .flowsets
        .iter()
        .filter(|set| !matches!(&set.body, IpfixBody::NoTemplate(_) | IpfixBody::Empty))
        .collect();
    let omitted = before.flowsets.len() - surviving.len();
    if surviving.len() != after.flowsets.len() {
        return Divergence::Unexplained;
    }

    let mut padded = false;
    let mut surplus = 0usize;
    for (os, ns) in surviving.iter().zip(after.flowsets.iter()) {
        if os.header.header_id != ns.header.header_id || os.body != ns.body {
            return Divergence::Unexplained;
        }
        match ns.header.length.cmp(&os.header.length) {
            std::cmp::Ordering::Greater => {
                if ns.header.length != os.header.length.next_multiple_of(4) {
                    return Divergence::Unexplained;
                }
                padded = true;
            }
            std::cmp::Ordering::Less => {
                surplus += usize::from(os.header.length - ns.header.length);
            }
            std::cmp::Ordering::Equal => {}
        }
    }

    if omitted > 0 {
        Divergence::OmittedSet
    } else if padded {
        Divergence::PaddedSet
    } else if surplus > 0 {
        Divergence::DroppedSurplus(surplus)
    } else {
        Divergence::Unexplained
    }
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
                                continue;
                            }
                            match classify(packet, back) {
                                Divergence::OmittedSet => differs_by_omitted_set += 1,
                                Divergence::PaddedSet => differs_by_padding += 1,
                                Divergence::DroppedSurplus(octets) => {
                                    differs_by_dropped_surplus += 1;
                                    surplus_octets += octets;
                                }
                                Divergence::Unexplained => differs_unexplained += 1,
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
    assert_eq!(differs_by_padding, 355, "packets whose Set was padded");
    assert_eq!(
        differs_by_dropped_surplus, 328,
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

/// The classifier must reject a changed record rather than file it under one of
/// the benign labels.
///
/// Without this, every count above could stay correct while a corrupted record
/// rode along inside the padded or omitted bucket -- the hole this file had
/// before the classifier compared the two packets against each other.
#[test]
fn a_changed_record_is_never_explained_away() {
    fn message(set_id: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&10u16.to_be_bytes());
        m.extend_from_slice(&u16::try_from(20 + body.len()).unwrap().to_be_bytes());
        m.extend_from_slice(&1u32.to_be_bytes());
        m.extend_from_slice(&2u32.to_be_bytes());
        m.extend_from_slice(&1u32.to_be_bytes());
        m.extend_from_slice(&set_id.to_be_bytes());
        m.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes()); // IE 1, octetDeltaCount
    template.extend_from_slice(&4u16.to_be_bytes());

    let mut parser = NetflowParser::default();
    assert!(parser.parse_bytes(&message(2, &template)).error.is_none());
    let decoded = parser.parse_bytes(&message(256, &7u32.to_be_bytes()));
    assert!(decoded.error.is_none(), "{:#?}", decoded.error);
    let original = decoded.packets[0].clone();

    // Same packet with one decoded value changed.
    let mut tampered = original.clone();
    let NetflowPacket::IPFix(ipfix) = &mut tampered else {
        panic!("expected IPFIX");
    };
    let IpfixBody::Data(data) = &mut ipfix.flowsets[0].body else {
        panic!("expected a Data Set");
    };
    data.fields[0][0].1 = FieldValue::DataNumber(DataNumber::U32(999));

    assert_ne!(
        tampered, original,
        "the tamper must actually change the packet"
    );
    assert_eq!(
        classify(&original, &tampered),
        Divergence::Unexplained,
        "a changed record must not be filed as padding or an omitted Set"
    );
    assert_eq!(
        classify(&original, &original),
        Divergence::Unexplained,
        "no allowed difference present means nothing to explain"
    );
}
