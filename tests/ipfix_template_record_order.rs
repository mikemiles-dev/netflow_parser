//! Record ordering *within a single Template Set*: the cache must not
//! contradict the parsed body.
//!
//! A Set that both defines and withdraws one Template ID is pathological input,
//! not an RFC case. RFC 7011 Section 8.1 states its ordering rule of
//! withdrawals interleaved with *Sets* -- "taking effect in the order in which
//! they appear in the IPFIX Message" -- which this parser already honoured, and
//! Section 3.4.1 sanctions reuse only by defining an ID *after* withdrawing it.
//! What these tests pin down is self-consistency: `ipfix_withdrawal_reexport`
//! covers a withdrawal reaching the re-exported bytes, so the cache has to agree
//! with those bytes rather than keeping a template the body reports withdrawn.

use netflow_parser::variable_versions::ipfix::{FlowSetBody, TemplateRecord};
use netflow_parser::{NetflowPacket, NetflowParser, PendingFlowsConfig};

/// Wrap `body` in an IPFIX message carrying a single Set with `set_id`.
fn message(set_id: u16, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&10u16.to_be_bytes());
    m.extend_from_slice(&u16::try_from(20 + body.len()).unwrap().to_be_bytes());
    m.extend_from_slice(&1u32.to_be_bytes()); // export time
    m.extend_from_slice(&2u32.to_be_bytes()); // sequence number
    m.extend_from_slice(&1u32.to_be_bytes()); // observation domain
    m.extend_from_slice(&set_id.to_be_bytes());
    m.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    m.extend_from_slice(body);
    m
}

/// A Template Record defining `id` with one 4-octet field.
fn definition(id: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes()); // field count
    v.extend_from_slice(&1u16.to_be_bytes()); // IE 1, octetDeltaCount
    v.extend_from_slice(&4u16.to_be_bytes());
    v
}

/// A Template Withdrawal for `id`: Field Count 0, four octets.
fn withdrawal(id: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v
}

/// An Options Template Record defining `id` with one scope field.
fn options_definition(id: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes()); // field count
    v.extend_from_slice(&1u16.to_be_bytes()); // scope field count
    v.extend_from_slice(&1u16.to_be_bytes()); // IE 1
    v.extend_from_slice(&4u16.to_be_bytes());
    v
}

/// An Options Template Withdrawal for `id`: six octets, Scope Field Count
/// included.
fn options_withdrawal(id: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes()); // field count
    v.extend_from_slice(&0u16.to_be_bytes()); // scope field count
    v
}

/// The definition comes first, so the withdrawal that follows it must win.
///
/// The reverse order is the one a drain-skip is allowed to collapse; this one
/// is not, and treating them alike leaves a collector decoding against a
/// template its exporter retired.
#[test]
fn a_withdrawal_after_its_definition_takes_effect() {
    let mut body = definition(256);
    body.extend_from_slice(&withdrawal(256));

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(2, &body));
    assert!(result.error.is_none(), "{:#?}", result.error);
    assert!(
        parser.ipfix_template_ids().is_empty(),
        "256 was withdrawn after being defined, so it must not be cached: {:?}",
        parser.ipfix_template_ids()
    );
}

/// Withdraw-all after definitions in the same Set clears those definitions too.
///
/// Installing every definition after the loop let them outlive the sentinel.
#[test]
fn a_withdraw_all_after_definitions_takes_effect() {
    let mut body = definition(256);
    body.extend_from_slice(&definition(257));
    body.extend_from_slice(&withdrawal(2)); // Set ID 2 + Field Count 0 = withdraw all data templates

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(2, &body));
    assert!(result.error.is_none(), "{:#?}", result.error);
    assert!(
        parser.ipfix_template_ids().is_empty(),
        "withdraw-all follows both definitions, so none may survive: {:?}",
        parser.ipfix_template_ids()
    );
}

/// Same two records the other way round: the definition wins, and nothing in
/// between drains the pending flows replayable against it.
///
/// This is the exception the ordering fix must preserve -- acting on a
/// withdrawal that the same Set immediately redefines would discard records the
/// new definition can still decode.
#[test]
fn a_withdrawal_redefined_later_in_its_set_does_not_drain_pending_flows() {
    let mut parser = NetflowParser::builder()
        .with_ipfix_pending_flows(PendingFlowsConfig::default())
        .build()
        .expect("build parser");

    // A data record for a template nobody has sent yet, so it is held pending.
    let mut data = Vec::new();
    data.extend_from_slice(&0x42u32.to_be_bytes());
    assert!(parser.parse_bytes(&message(256, &data)).error.is_none());
    assert_eq!(
        parser.ipfix_cache_info().pending_flow_count,
        1,
        "the data record should be held pending"
    );

    // Withdraw 256 and redefine it in one Set, in that order. Acting on the
    // withdrawal would drop the pending record; skipping it lets the
    // redefinition replay it.
    let mut body = withdrawal(256);
    body.extend_from_slice(&definition(256));
    let result = parser.parse_bytes(&message(2, &body));
    assert!(result.error.is_none(), "{:#?}", result.error);

    let info = parser.ipfix_cache_info();
    assert_eq!(
        parser.ipfix_template_ids(),
        vec![256],
        "the redefinition is the last record, so 256 stays cached"
    );
    assert_eq!(
        info.metrics.pending_replayed, 1,
        "the held record must be replayed against the redefinition"
    );
    assert_eq!(
        info.metrics.pending_dropped, 0,
        "a withdrawal its own Set redefines must not drop pending flows"
    );
}

/// The options-template path shares the generic, so it shares the ordering.
#[test]
fn an_options_withdrawal_after_its_definition_takes_effect() {
    let mut body = options_definition(256);
    body.extend_from_slice(&options_withdrawal(256));

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(3, &body));
    assert!(result.error.is_none(), "{:#?}", result.error);
    assert!(
        parser.ipfix_template_ids().is_empty(),
        "the options template was withdrawn after being defined: {:?}",
        parser.ipfix_template_ids()
    );
}

/// The case Section 8.1 actually describes: withdrawals interleaved with Sets
/// in one Message. This already held before the within-Set ordering fix; the
/// test guards it rather than reporting it.
#[test]
fn withdrawals_interleaved_with_sets_take_effect_in_order() {
    /// One IPFIX message carrying several Sets back to back.
    fn message_of(sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (set_id, set_body) in sets {
            body.extend_from_slice(&set_id.to_be_bytes());
            body.extend_from_slice(&u16::try_from(set_body.len() + 4).unwrap().to_be_bytes());
            body.extend_from_slice(set_body);
        }
        let mut m = Vec::new();
        m.extend_from_slice(&10u16.to_be_bytes());
        m.extend_from_slice(&u16::try_from(16 + body.len()).unwrap().to_be_bytes());
        m.extend_from_slice(&1u32.to_be_bytes());
        m.extend_from_slice(&2u32.to_be_bytes());
        m.extend_from_slice(&1u32.to_be_bytes());
        m.extend_from_slice(&body);
        m
    }

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message_of(&[(2, definition(256)), (2, withdrawal(256))]));
    assert!(result.error.is_none(), "{:#?}", result.error);
    assert!(
        parser.ipfix_template_ids().is_empty(),
        "the withdrawing Set follows the defining Set: {:?}",
        parser.ipfix_template_ids()
    );

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message_of(&[(2, withdrawal(256)), (2, definition(256))]));
    assert!(result.error.is_none(), "{:#?}", result.error);
    assert_eq!(
        parser.ipfix_template_ids(),
        vec![256],
        "the defining Set comes last, so 256 is cached"
    );
}

/// Wire order still reaches the parsed body, in the order received.
///
/// Guards the representation half of the fix against a regression while the
/// cache half changes around it.
#[test]
fn the_body_keeps_the_records_in_the_order_they_arrived() {
    let mut body = withdrawal(300);
    body.extend_from_slice(&definition(256));
    body.extend_from_slice(&withdrawal(301));

    let mut parser = NetflowParser::default();
    let result = parser.parse_bytes(&message(2, &body));
    assert!(result.error.is_none(), "{:#?}", result.error);

    let NetflowPacket::IPFix(packet) = &result.packets[0] else {
        panic!("expected an IPFIX packet");
    };
    let FlowSetBody::TemplateSet { records } = &packet.flowsets[0].body else {
        panic!("expected a Template Set");
    };
    assert!(
        matches!(records[0], TemplateRecord::Withdrawal(300))
            && matches!(records[1], TemplateRecord::Definition(_))
            && matches!(records[2], TemplateRecord::Withdrawal(301)),
        "records must stay in wire order: {records:?}"
    );
}
