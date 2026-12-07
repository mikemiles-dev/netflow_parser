use netflow_parser::NetflowParser;

#[test]
fn template_id_255_is_rejected() {
    let mut packet = Vec::new();
    packet.extend_from_slice(&9u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&2u32.to_be_bytes());
    packet.extend_from_slice(&3u32.to_be_bytes());
    packet.extend_from_slice(&4u32.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&12u16.to_be_bytes());
    packet.extend_from_slice(&255u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());

    // The definition is dropped, not cached -- but the export still decodes.
    // v9 has no per-Set skipping, so failing the parse here would discard every
    // other FlowSet in the datagram, including valid templates and all data.
    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&packet);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !parser.v9_template_ids().contains(&255),
        "a reserved Template ID must not be cached: {:?}",
        parser.v9_template_ids()
    );
}

#[test]
fn options_template_id_255_is_rejected() {
    let mut packet = Vec::new();
    packet.extend_from_slice(&9u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&2u32.to_be_bytes());
    packet.extend_from_slice(&3u32.to_be_bytes());
    packet.extend_from_slice(&4u32.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&18u16.to_be_bytes());
    packet.extend_from_slice(&255u16.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());

    // The definition is dropped, not cached -- but the export still decodes.
    // v9 has no per-Set skipping, so failing the parse here would discard every
    // other FlowSet in the datagram, including valid templates and all data.
    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&packet);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !parser.v9_template_ids().contains(&255),
        "a reserved Template ID must not be cached: {:?}",
        parser.v9_template_ids()
    );
}

/// A reserved Template ID must not take a valid template down with it. This is
/// the regression that mattered: the gate failed the whole export, so an
/// exporter sending one reserved ID lost every other template and all its data.
#[test]
fn a_reserved_id_does_not_discard_the_rest_of_the_export() {
    let mut packet = Vec::new();
    packet.extend_from_slice(&9u16.to_be_bytes());
    packet.extend_from_slice(&2u16.to_be_bytes());
    for v in [1000u32, 1_893_456_000, 1, 1] {
        packet.extend_from_slice(&v.to_be_bytes());
    }
    // One FlowSet declaring the reserved ID 100, one declaring the valid 300.
    for v in [0u16, 12, 100, 1, 8, 4] {
        packet.extend_from_slice(&v.to_be_bytes());
    }
    for v in [0u16, 12, 300, 1, 8, 4] {
        packet.extend_from_slice(&v.to_be_bytes());
    }

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&packet);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !result.packets.is_empty(),
        "the export must still decode: the valid template and any data must survive"
    );

    let ids = parser.v9_template_ids();
    assert!(
        ids.contains(&300),
        "the valid template must be cached: {ids:?}"
    );
    assert!(!ids.contains(&100), "the reserved one must not be: {ids:?}");
}
