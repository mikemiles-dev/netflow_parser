use netflow_parser::NetflowParser;
use netflow_parser::variable_versions::v9::{
    Data, FlowSet, FlowSetBody, FlowSetHeader, Header, V9,
};

fn header() -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&9u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&2u32.to_be_bytes());
    packet.extend_from_slice(&3u32.to_be_bytes());
    packet.extend_from_slice(&4u32.to_be_bytes());
    packet
}

fn append_flowset(packet: &mut Vec<u8>, id: u16, body: &[u8]) {
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    packet.extend_from_slice(body);
}

#[test]
fn an_empty_data_flowset_is_reported_without_losing_the_datagram() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&4u16.to_be_bytes());
    let mut template_packet = header();
    append_flowset(&mut template_packet, 0, &template);

    let mut parser = NetflowParser::default();
    assert!(parser.parse_bytes(&template_packet).is_ok());

    let mut empty_data = header();
    append_flowset(&mut empty_data, 256, &[]);
    // v9 has no per-message resync, so failing here would drop every FlowSet
    // already decoded in this datagram. The FlowSet is reported as undecodable
    // instead, and must not be queued for replay -- no template arriving later
    // puts records into an empty body.
    let result = parser.parse_bytes(&empty_data);
    assert!(result.error.is_none(), "{:?}", result.error);
    let reasons: Vec<_> = result
        .packets
        .iter()
        .filter_map(|p| match p {
            netflow_parser::NetflowPacket::V9(v9) => Some(v9),
            _ => None,
        })
        .flat_map(|v9| v9.flowsets.iter())
        .filter_map(|fs| match &fs.body {
            FlowSetBody::NoTemplate(info) => Some(info.is_replayable()),
            _ => None,
        })
        .collect();
    assert_eq!(reasons, vec![false], "must be reported and not replayable");
}

#[test]
fn an_empty_data_flowset_for_an_unknown_template_is_reported() {
    let mut empty_data = header();
    append_flowset(&mut empty_data, 257, &[]);

    let result = NetflowParser::default().parse_bytes(&empty_data);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !result.packets.is_empty(),
        "the datagram must still decode its header and other FlowSets"
    );
}

#[test]
fn empty_data_flowset_is_not_serialized() {
    let packet = V9 {
        header: Header {
            version: 9,
            count: 1,
            sys_up_time: 1,
            unix_secs: 2,
            sequence_number: 3,
            source_id: 4,
        },
        flowsets: vec![FlowSet {
            header: FlowSetHeader {
                flowset_id: 256,
                length: 4,
            },
            body: FlowSetBody::Data(Data::new(Vec::new())),
        }],
    };

    assert!(packet.to_be_bytes().is_err());
}
