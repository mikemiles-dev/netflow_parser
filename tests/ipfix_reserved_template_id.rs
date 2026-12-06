use netflow_parser::NetflowParser;

#[test]
fn template_id_255_is_rejected() {
    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&28u16.to_be_bytes());
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(&2u32.to_be_bytes());
    message.extend_from_slice(&3u32.to_be_bytes());
    message.extend_from_slice(&2u16.to_be_bytes());
    message.extend_from_slice(&12u16.to_be_bytes());
    message.extend_from_slice(&255u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&4u16.to_be_bytes());

    // Template IDs 0-255 are reserved for Set IDs, so this definition is
    // malformed and must not reach the cache. Dropping the definition is the
    // established handling for a reserved ID -- the export still decodes, and
    // a later Data Set for 255 simply finds no template.
    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !parser.ipfix_template_ids().contains(&255),
        "a reserved Template ID must not be cached: {:?}",
        parser.ipfix_template_ids()
    );
}

/// A reserved definition sharing a Template Set with a valid one must not take
/// the valid one down with it.
#[test]
fn a_reserved_definition_does_not_discard_a_valid_one_beside_it() {
    let mut set = Vec::new();
    set.extend_from_slice(&2u16.to_be_bytes());
    set.extend_from_slice(&20u16.to_be_bytes());
    for id in [255u16, 300] {
        set.extend_from_slice(&id.to_be_bytes());
        set.extend_from_slice(&1u16.to_be_bytes());
        set.extend_from_slice(&8u16.to_be_bytes());
        set.extend_from_slice(&4u16.to_be_bytes());
    }

    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&u16::try_from(16 + set.len()).unwrap().to_be_bytes());
    for v in [1u32, 2, 3] {
        message.extend_from_slice(&v.to_be_bytes());
    }
    message.extend_from_slice(&set);

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message);
    assert!(result.error.is_none(), "{:?}", result.error);
    let ids = parser.ipfix_template_ids();
    assert!(
        ids.contains(&300),
        "the valid template must be cached: {ids:?}"
    );
    assert!(!ids.contains(&255), "the reserved one must not be: {ids:?}");
}

#[test]
fn options_template_id_255_is_rejected() {
    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&34u16.to_be_bytes());
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(&2u32.to_be_bytes());
    message.extend_from_slice(&3u32.to_be_bytes());
    message.extend_from_slice(&3u16.to_be_bytes());
    message.extend_from_slice(&18u16.to_be_bytes());
    message.extend_from_slice(&255u16.to_be_bytes());
    message.extend_from_slice(&2u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&8u16.to_be_bytes());
    message.extend_from_slice(&4u16.to_be_bytes());
    message.extend_from_slice(&14u16.to_be_bytes());
    message.extend_from_slice(&4u16.to_be_bytes());

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !parser.ipfix_template_ids().contains(&255),
        "a reserved options Template ID must not be cached"
    );
}

/// A V9-style template carried inside an IPFIX message must be gated on the
/// reserved range by the same rule the secondary store's read-through uses.
/// Accepting an ID the restore path rejects would persist a template that can
/// never be restored.
#[test]
fn a_v9_style_template_with_a_reserved_id_is_not_cached() {
    // Set ID 1 is the V9-style options template path inside IPFIX.
    let mut set = Vec::new();
    set.extend_from_slice(&1u16.to_be_bytes());
    set.extend_from_slice(&22u16.to_be_bytes());
    set.extend_from_slice(&100u16.to_be_bytes()); // reserved Template ID
    set.extend_from_slice(&4u16.to_be_bytes()); // options_scope_length
    set.extend_from_slice(&8u16.to_be_bytes()); // options_length
    for v in [1u16, 4, 8, 4, 2, 4] {
        set.extend_from_slice(&v.to_be_bytes());
    }

    let mut message = Vec::new();
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&u16::try_from(16 + set.len()).unwrap().to_be_bytes());
    for v in [1u32, 2, 3] {
        message.extend_from_slice(&v.to_be_bytes());
    }
    message.extend_from_slice(&set);

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message);
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        !parser.ipfix_template_ids().contains(&100),
        "a reserved V9-style Template ID must not be cached: {:?}",
        parser.ipfix_template_ids()
    );
}
