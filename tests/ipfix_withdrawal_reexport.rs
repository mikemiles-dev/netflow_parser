//! A Template Withdrawal must survive re-export, and Set padding must not be
//! mistaken for one.
//!
//! RFC 7011 Section 8.1 signals a withdrawal with a Template Record whose Field
//! Count is 0. Section 3.3.1 requires padding octets to be zero, so padding
//! decodes to the same shape — Template ID 0, field count 0 — and the two can
//! only be told apart by the Template ID, since 0-255 are reserved.

use netflow_parser::variable_versions::ipfix::FlowSetBody;
use netflow_parser::{NetflowPacket, NetflowParser};

fn message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&10u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    for v in [1u32, 2, 3] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m.extend_from_slice(body);
    let len = u16::try_from(m.len()).unwrap();
    m[2..4].copy_from_slice(&len.to_be_bytes());
    m
}

fn definition_of(id: u16) -> Vec<u8> {
    let mut s = Vec::new();
    for v in [2u16, 12, id, 1, 8, 4] {
        s.extend_from_slice(&v.to_be_bytes());
    }
    s
}

fn withdrawal_of(id: u16) -> Vec<u8> {
    let mut s = Vec::new();
    for v in [2u16, 8, id, 0] {
        s.extend_from_slice(&v.to_be_bytes());
    }
    s
}

/// Definitions and withdrawals, separately — the representation no longer
/// allows one to be read as the other, so these cannot be conflated.
fn definitions_and_withdrawals(packets: &[NetflowPacket]) -> (Vec<u16>, Vec<u16>) {
    let mut defs = Vec::new();
    let mut wds = Vec::new();
    for fs in packets
        .iter()
        .filter_map(|p| match p {
            NetflowPacket::IPFix(i) => Some(i),
            _ => None,
        })
        .flat_map(|i| i.flowsets.iter())
    {
        if let FlowSetBody::TemplateSet {
            definitions,
            withdrawals,
        } = &fs.body
        {
            defs.extend(definitions.iter().map(|t| t.template_id));
            wds.extend(withdrawals.iter().copied());
        }
    }
    (defs, wds)
}

/// The withdrawal has to reach the parsed body, or a re-exporting collector
/// silently fails to propagate it. It previously decoded to `Empty`.
#[test]
fn a_withdrawal_survives_re_export() {
    let mut parser = NetflowParser::default();
    assert!(
        parser
            .parse_bytes(&message(&definition_of(300)))
            .error
            .is_none()
    );

    let original = message(&withdrawal_of(300));
    let result = parser.parse_bytes(&original);
    assert!(result.error.is_none(), "{:?}", result.error);

    assert_eq!(
        definitions_and_withdrawals(&result.packets),
        (vec![], vec![300]),
        "the withdrawal must appear in the body, and as a withdrawal"
    );

    let NetflowPacket::IPFix(packet) = &result.packets[0] else {
        panic!("expected an IPFIX packet");
    };
    assert_eq!(
        packet.to_be_bytes().expect("serialize"),
        original,
        "a withdrawal must re-export byte-for-byte"
    );

    // And it still takes effect.
    assert!(!parser.ipfix_template_ids().contains(&300));
}

/// Padding is zero octets, so it decodes as Template ID 0 with field count 0 —
/// the same shape as a withdrawal. It must not enter the body, or it would be
/// re-exported as a bogus withdrawal of a reserved ID.
#[test]
fn set_padding_is_not_mistaken_for_a_withdrawal() {
    // 4-octet Set header + one 8-octet Template record + 4 octets of padding.
    // The padding is shorter than the 8-octet record, so it is legal per
    // RFC 7011 Section 3.3.1 -- and it decodes as Template ID 0 / count 0.
    let mut set = Vec::new();
    set.extend_from_slice(&2u16.to_be_bytes());
    set.extend_from_slice(&16u16.to_be_bytes());
    set.extend_from_slice(&300u16.to_be_bytes());
    set.extend_from_slice(&1u16.to_be_bytes());
    set.extend_from_slice(&8u16.to_be_bytes());
    set.extend_from_slice(&4u16.to_be_bytes());
    set.extend_from_slice(&[0u8; 4]); // padding, decodes as id 0 / count 0

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(&set));
    assert!(result.error.is_none(), "{:?}", result.error);

    assert_eq!(
        definitions_and_withdrawals(&result.packets),
        (vec![300], vec![]),
        "only the real definition belongs in the body; padding is not a withdrawal"
    );
    assert!(parser.ipfix_template_ids().contains(&300));
}

/// A withdrawal alongside a definition keeps both, in wire order.
#[test]
fn a_withdrawal_and_a_definition_both_reach_the_body() {
    let mut parser = NetflowParser::default();
    assert!(
        parser
            .parse_bytes(&message(&definition_of(300)))
            .error
            .is_none()
    );

    let mut set = Vec::new();
    set.extend_from_slice(&2u16.to_be_bytes());
    set.extend_from_slice(&16u16.to_be_bytes()); // 4 + 4 withdrawal + 8 definition
    set.extend_from_slice(&300u16.to_be_bytes());
    set.extend_from_slice(&0u16.to_be_bytes());
    set.extend_from_slice(&301u16.to_be_bytes());
    set.extend_from_slice(&1u16.to_be_bytes());
    set.extend_from_slice(&8u16.to_be_bytes());
    set.extend_from_slice(&4u16.to_be_bytes());

    let result = parser.parse_bytes(&message(&set));
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_eq!(
        definitions_and_withdrawals(&result.packets),
        (vec![301], vec![300]),
        "the definition and the withdrawal, each in its own field"
    );
    assert!(parser.ipfix_template_ids().contains(&301));
}
