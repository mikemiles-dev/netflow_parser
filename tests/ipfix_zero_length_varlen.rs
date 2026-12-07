use netflow_parser::variable_versions::field_value::FieldValue;
use netflow_parser::variable_versions::ipfix::FlowSetBody;
use netflow_parser::{NetflowPacket, NetflowParser};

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

#[test]
fn one_octet_zero_length_value_is_a_data_record() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&82u16.to_be_bytes());
    template.extend_from_slice(&u16::MAX.to_be_bytes());

    let mut parser = NetflowParser::default();
    let learned = parser.parse_bytes(&message_with_set(2, &template));
    assert!(learned.error.is_none(), "{:#?}", learned.error);

    let data_message = message_with_set(256, &[0]);
    let decoded = parser.parse_bytes(&data_message);
    assert!(decoded.error.is_none(), "{:#?}", decoded.error);
    let NetflowPacket::IPFix(packet) = &decoded.packets[0] else {
        panic!("expected IPFIX packet");
    };
    let FlowSetBody::Data(data) = &packet.flowsets[0].body else {
        panic!("expected IPFIX data");
    };
    assert_eq!(data.fields.len(), 1);
    assert!(matches!(
        &data.fields[0][0].1,
        FieldValue::String(value) if value.raw.is_empty()
    ));
    assert!(packet.to_be_bytes().is_ok());
}

#[test]
fn extended_zero_length_value_is_a_data_record() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&82u16.to_be_bytes());
    template.extend_from_slice(&u16::MAX.to_be_bytes());

    let mut parser = NetflowParser::default();
    let learned = parser.parse_bytes(&message_with_set(2, &template));
    assert!(learned.error.is_none(), "{:#?}", learned.error);

    let decoded = parser.parse_bytes(&message_with_set(256, &[255, 0, 0]));
    assert!(decoded.error.is_none(), "{:#?}", decoded.error);
    let NetflowPacket::IPFix(packet) = &decoded.packets[0] else {
        panic!("expected IPFIX packet");
    };
    let FlowSetBody::Data(data) = &packet.flowsets[0].body else {
        panic!("expected IPFIX data");
    };
    assert_eq!(data.fields.len(), 1);
    assert!(matches!(
        &data.fields[0][0].1,
        FieldValue::String(value) if value.raw.is_empty()
    ));
}

/// A zero-length value must survive re-parsing its own serialized output.
///
/// Byte-exactness is deliberately *not* asserted: the serializer pads a Set to
/// a 4-octet boundary, so a 5-octet Set comes back as 8. That is legal per RFC
/// 7011 Section 3.3.1 and predates this change. What matters is that the
/// zero-length value is preserved through the cycle rather than dropped or
/// turned into something else.
#[test]
fn a_zero_length_value_survives_reparsing_its_own_output() {
    let mut template = Vec::new();
    template.extend_from_slice(&256u16.to_be_bytes());
    template.extend_from_slice(&1u16.to_be_bytes());
    template.extend_from_slice(&82u16.to_be_bytes()); // interfaceName, a string
    template.extend_from_slice(&65535u16.to_be_bytes()); // variable length

    let mut parser = NetflowParser::default();
    let template_message = message_with_set(2, &template);
    assert!(parser.parse_bytes(&template_message).error.is_none());

    let data_message = message_with_set(256, &[0]);
    let decoded = parser.parse_bytes(&data_message);
    assert!(decoded.error.is_none(), "{:#?}", decoded.error);

    let NetflowPacket::IPFix(packet) = &decoded.packets[0] else {
        panic!("expected IPFIX packet");
    };
    let reserialized = packet.to_be_bytes().expect("serialize");

    // Re-parse the serializer's own output with a parser that knows the template.
    let mut round_trip_parser = NetflowParser::default();
    assert!(
        round_trip_parser
            .parse_bytes(&template_message)
            .error
            .is_none()
    );
    let again = round_trip_parser.parse_bytes(&reserialized);
    assert!(again.error.is_none(), "{:#?}", again.error);

    let NetflowPacket::IPFix(packet) = &again.packets[0] else {
        panic!("expected IPFIX packet on re-parse");
    };
    let FlowSetBody::Data(data) = &packet.flowsets[0].body else {
        panic!("expected IPFIX data on re-parse");
    };
    assert_eq!(data.fields.len(), 1);
    assert!(
        matches!(&data.fields[0][0].1, FieldValue::String(v) if v.raw.is_empty()),
        "the empty value must survive the cycle: {:?}",
        data.fields[0][0].1
    );
}
