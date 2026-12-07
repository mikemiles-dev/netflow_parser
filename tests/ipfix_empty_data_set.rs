use netflow_parser::NetflowParser;
use netflow_parser::variable_versions::NoTemplateReason;
use netflow_parser::variable_versions::ipfix::{
    Data, FlowSet, FlowSetBody, FlowSetHeader, Header, IPFix,
};

fn message_with_set(id: u16, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + body.len()).unwrap();
    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(&2u32.to_be_bytes());
    message.extend_from_slice(&3u32.to_be_bytes());
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    message.extend_from_slice(body);
    message
}

/// A Data Set declaring records but carrying no body is malformed, but only
/// that Set. It is reported as undecodable, and the Sets beside it in the same
/// message still decode -- failing the message would discard their records.
#[test]
fn an_empty_data_set_is_reported_without_losing_the_message() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&4u16.to_be_bytes());

    let mut parser = NetflowParser::default();
    assert!(parser.parse_bytes(&message_with_set(2, &template)).is_ok());

    let result = parser.parse_bytes(&message_with_set(256, &[]));
    assert!(result.error.is_none(), "{:?}", result.error);

    let bodies: Vec<_> = result
        .packets
        .iter()
        .filter_map(|p| match p {
            netflow_parser::NetflowPacket::IPFix(i) => Some(i),
            _ => None,
        })
        .flat_map(|i| i.flowsets.iter())
        .filter_map(|fs| match &fs.body {
            FlowSetBody::NoTemplate(info) => Some((info.template_id, info.reason)),
            _ => None,
        })
        .collect();
    assert_eq!(bodies, vec![(256, NoTemplateReason::UndecodableBody)]);
}

/// The same holds for a Set whose template is not cached: the Set is empty, so
/// it is undecodable rather than merely awaiting a template, and must not be
/// queued for replay.
#[test]
fn an_empty_data_set_for_an_unknown_template_is_not_replayable() {
    let result = NetflowParser::default().parse_bytes(&message_with_set(257, &[]));
    assert!(result.error.is_none(), "{:?}", result.error);

    let replayable: Vec<_> = result
        .packets
        .iter()
        .filter_map(|p| match p {
            netflow_parser::NetflowPacket::IPFix(i) => Some(i),
            _ => None,
        })
        .flat_map(|i| i.flowsets.iter())
        .filter_map(|fs| match &fs.body {
            FlowSetBody::NoTemplate(info) => Some(info.is_replayable()),
            _ => None,
        })
        .collect();
    assert_eq!(replayable, vec![false]);
}

/// A valid Data Set sharing a message with an empty one keeps its records.
#[test]
fn a_valid_data_set_survives_an_empty_one_beside_it() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&4u16.to_be_bytes());

    let mut parser = NetflowParser::default();
    assert!(parser.parse_bytes(&message_with_set(2, &template)).is_ok());

    // One message carrying a good Data Set for 256 and an empty Set for 301.
    let mut two_sets = Vec::new();
    two_sets.extend_from_slice(&256u16.to_be_bytes());
    two_sets.extend_from_slice(&8u16.to_be_bytes());
    two_sets.extend_from_slice(&[192, 0, 2, 1]);
    two_sets.extend_from_slice(&301u16.to_be_bytes());
    two_sets.extend_from_slice(&4u16.to_be_bytes());

    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&u16::try_from(16 + two_sets.len()).unwrap().to_be_bytes());
    for v in [1u32, 2, 3] {
        message.extend_from_slice(&v.to_be_bytes());
    }
    message.extend_from_slice(&two_sets);

    let result = parser.parse_bytes(&message);
    assert!(result.error.is_none(), "{:?}", result.error);

    let records: usize = result
        .packets
        .iter()
        .filter_map(|p| match p {
            netflow_parser::NetflowPacket::IPFix(i) => Some(i),
            _ => None,
        })
        .flat_map(|i| i.flowsets.iter())
        .map(|fs| match &fs.body {
            FlowSetBody::Data(d) => d.fields.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(records, 1, "the valid Data Set must keep its record");
}

#[test]
fn empty_data_set_is_not_serialized() {
    let packet = IPFix {
        header: Header {
            version: 10,
            length: 20,
            export_time: 1,
            sequence_number: 2,
            observation_domain_id: 3,
        },
        flowsets: vec![FlowSet {
            header: FlowSetHeader {
                header_id: 256,
                length: 4,
            },
            body: FlowSetBody::Data(Data::new(Vec::new())),
        }],
    };

    assert!(packet.to_be_bytes().is_err());
}
