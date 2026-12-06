//! Reduced-size encoding must survive a NetFlow v9 round trip.
//!
//! RFC 7011 Section 6.2 lets an unsigned field arrive in fewer octets than its
//! native width. The decoded value is then wider in memory than the octets it
//! came from, so the serializer has to narrow it back to the width the template
//! declared -- otherwise the Set length stops matching the template and a
//! consumer reading the declared width decodes the wrong value.

use netflow_parser::{NetflowPacket, NetflowParser};

/// A 6-octet reduced-size unsigned v9 field must re-serialize at 6 octets.
#[test]
fn v9_reduced_width_roundtrips() {
    let mut p = Vec::new();
    p.extend_from_slice(&9u16.to_be_bytes());
    p.extend_from_slice(&2u16.to_be_bytes()); // count = 2 flowsets
    for v in [1000u32, 1_893_456_000, 1, 1] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    // template FlowSet: id 0, len 16, template 256, 1 field, type 1, length 6
    for v in [0u16, 12, 256, 1, 1, 6] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    // data FlowSet: id 256, len 12 => 6 octets of value + 2 padding
    p.extend_from_slice(&256u16.to_be_bytes());
    p.extend_from_slice(&12u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 1, 2]);
    p.extend_from_slice(&[0, 0]);

    let mut parser = NetflowParser::default();
    let r = parser.parse_bytes(&p);
    assert!(r.error.is_none(), "{:?}", r.error);
    let Some(NetflowPacket::V9(v9)) = r.packets.first() else {
        panic!("no v9 packet")
    };
    let out = v9.to_be_bytes().expect("serialize");
    println!(
        "RT original={} reserialized={} identical={}",
        p.len(),
        out.len(),
        out == p
    );
    assert_eq!(out.len(), p.len(), "a 6-octet field must not widen to 8");
    assert_eq!(out, p, "byte-exact round trip");
}

/// Widths that already match the decoded type need no metadata and must still
/// round-trip.
#[test]
fn v9_native_width_roundtrips() {
    let mut p = Vec::new();
    p.extend_from_slice(&9u16.to_be_bytes());
    p.extend_from_slice(&2u16.to_be_bytes());
    for v in [1000u32, 1_893_456_000, 1, 1] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    // template 256, one 4-octet field
    for v in [0u16, 12, 256, 1, 1, 4] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p.extend_from_slice(&256u16.to_be_bytes());
    p.extend_from_slice(&8u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 1, 2]);

    let mut parser = NetflowParser::default();
    let r = parser.parse_bytes(&p);
    assert!(r.error.is_none(), "{:?}", r.error);
    let Some(NetflowPacket::V9(v9)) = r.packets.first() else {
        panic!("no v9 packet")
    };
    assert_eq!(v9.to_be_bytes().expect("serialize"), p);
}
