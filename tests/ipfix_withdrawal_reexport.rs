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
        if let FlowSetBody::TemplateSet { records } = &fs.body {
            for r in records {
                if let Some(t) = r.definition() {
                    defs.push(t.template_id);
                }
                if let Some(id) = r.withdrawal() {
                    wds.push(id);
                }
            }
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

/// Record order is normative. RFC 7011 section 8.1: "the Templates and Template
/// Withdrawals shall be interpreted as taking effect in the order in which they
/// appear". A withdrawal followed by a definition of the same ID leaves it
/// defined; the reverse leaves it withdrawn — so inverting the order inverts the
/// meaning of the Set for whoever receives the re-export.
///
/// The earlier representation grouped records by kind and emitted all
/// definitions before all withdrawals, which silently inverted exactly this
/// case.
#[test]
fn record_order_survives_re_export() {
    // Withdrawal of 300 first, then a redefinition of 300.
    let mut set = Vec::new();
    set.extend_from_slice(&2u16.to_be_bytes());
    set.extend_from_slice(&16u16.to_be_bytes());
    set.extend_from_slice(&300u16.to_be_bytes());
    set.extend_from_slice(&0u16.to_be_bytes()); // withdrawal
    set.extend_from_slice(&300u16.to_be_bytes());
    set.extend_from_slice(&1u16.to_be_bytes());
    set.extend_from_slice(&8u16.to_be_bytes());
    set.extend_from_slice(&4u16.to_be_bytes());

    let original = message(&set);
    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&original);
    assert!(result.error.is_none(), "{:?}", result.error);

    let NetflowPacket::IPFix(packet) = &result.packets[0] else {
        panic!("expected an IPFIX packet");
    };

    // The parsed records must be in wire order: withdrawal, then definition.
    let FlowSetBody::TemplateSet { records } = &packet.flowsets[0].body else {
        panic!("expected a TemplateSet, got {:?}", packet.flowsets[0].body);
    };
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].withdrawal(),
        Some(300),
        "withdrawal must come first"
    );
    assert!(
        records[1].definition().is_some(),
        "definition must come second"
    );

    assert_eq!(
        packet.to_be_bytes().expect("serialize"),
        original,
        "re-export must preserve record order byte-for-byte"
    );
}

/// An Options Template Record carries Template ID, Field Count *and* Scope
/// Field Count, so a withdrawal in an Options Template Set is six octets with
/// both counts zero — not the four of a data Template Withdrawal. Emitting four
/// produced a Set this parser could not read back, so the withdrawal was lost
/// on a round trip.
#[test]
fn an_options_withdrawal_round_trips() {
    let mut set = Vec::new();
    set.extend_from_slice(&3u16.to_be_bytes()); // Options Template Set
    set.extend_from_slice(&10u16.to_be_bytes()); // 4 header + 6 record
    set.extend_from_slice(&400u16.to_be_bytes());
    set.extend_from_slice(&0u16.to_be_bytes()); // field count
    set.extend_from_slice(&0u16.to_be_bytes()); // scope field count

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(&set));
    assert!(result.error.is_none(), "{:?}", result.error);

    let NetflowPacket::IPFix(packet) = &result.packets[0] else {
        panic!("expected an IPFIX packet");
    };
    let reserialized = packet.to_be_bytes().expect("serialize");

    // Re-parse the serializer's own output: the withdrawal must still be there.
    let mut again = NetflowParser::default();
    let second = again.parse_bytes(&reserialized);
    assert!(second.error.is_none(), "{:?}", second.error);
    let NetflowPacket::IPFix(packet) = &second.packets[0] else {
        panic!("expected an IPFIX packet on re-parse");
    };
    let FlowSetBody::OptionsTemplateSet { records } = &packet.flowsets[0].body else {
        panic!(
            "withdrawal lost on round trip; got {:?}",
            packet.flowsets[0].body
        );
    };
    let withdrawn: Vec<u16> = records.iter().filter_map(|r| r.withdrawal()).collect();
    assert_eq!(withdrawn, vec![400]);
}
