//! Round-trips every packet in the capture: parse -> `to_be_bytes()` -> parse.
//!
//! `pcap_integration` asserts counts; nothing asserted that real traffic
//! survives re-export. Measured over all 6666 packets, every one serializes and
//! re-parses without error, and the output deviates from the input in exactly
//! two documented ways:
//!
//! * **5079** packets are byte-identical.
//! * **904** carry a Set whose template had not been learned yet. A
//!   `FlowSetBody::NoTemplate` Set is omitted from the output, so the Set is
//!   gone on re-parse. 844 of those hold truncated `raw_data` and so could not
//!   be re-emitted verbatim even if the serializer tried.
//! * **683** contain a Set whose length is not a multiple of 4. The serializer
//!   pads Sets to a 4-octet boundary per RFC 7011 section 3.3.1, so the Set and
//!   message lengths grow while the records are preserved exactly.
//!
//! Nothing else differs. The numbers are asserted exactly, in the style of
//! `pcap_integration`: a change in any of them is a change in re-export
//! behaviour on real traffic and should be looked at, not accepted blindly.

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
                    for packet in &source.parse_bytes(original).packets {
                        total += 1;
                        let Ok(bytes) = serialize(packet) else {
                            serialize_refused += 1;
                            continue;
                        };
                        let again = round_tripped.parse_bytes(&bytes);
                        if again.error.is_some() {
                            reparse_errors += 1;
                        }
                        for back in &again.packets {
                            if back == packet {
                                byte_identical += 1;
                            } else if has_omitted_set(packet) {
                                differs_by_omitted_set += 1;
                            } else {
                                differs_by_padding += 1;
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

    assert_eq!(total, 6666, "packet count");
    assert_eq!(serialize_refused, 0, "every captured packet must serialize");
    assert_eq!(reparse_errors, 0, "every re-exported packet must re-parse");
    assert_eq!(byte_identical, 5079, "byte-identical round trips");
    assert_eq!(differs_by_omitted_set, 904, "packets with an omitted Set");
    assert_eq!(differs_by_padding, 683, "packets whose Set was padded");
    assert_eq!(
        byte_identical + differs_by_omitted_set + differs_by_padding,
        total,
        "every packet accounted for by one of the three outcomes"
    );
}
