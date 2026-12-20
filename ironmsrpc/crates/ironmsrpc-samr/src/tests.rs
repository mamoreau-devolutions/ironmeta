#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, RpcUnicodeString};

use crate::{
    EnumerationBuffer, EnumerationResponse, RidEnumeration, RpcSid, connect_stub, lookup_domain_response,
    open_domain_stub, status,
};

const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(1, 2, 3, [4; 8]),
};

#[test]
fn sid() {
    let sid = RpcSid::new(5, vec![21, 1, 2, 3]);
    assert_eq!(sid.to_string(), "S-1-5-21-1-2-3");
    assert_eq!(sid.with_rid(500).to_string(), "S-1-5-21-1-2-3-500");

    // A conformant structure: the maximum count comes first.
    let stub = open_domain_stub(NdrSyntax::Ndr20, &HANDLE, 0x300, &sid).unwrap();
    assert_eq!(&stub[20..24], &0x300u32.to_le_bytes());
    assert_eq!(&stub[24..28], &4u32.to_le_bytes());
    assert_eq!(&stub[28..36], &[1, 4, 0, 0, 0, 0, 0, 5]);
    assert_eq!(&stub[36..40], &21u32.to_le_bytes());

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(sid.clone())).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            lookup_domain_response(syntax, &e.into_inner()).unwrap(),
            (Some(sid.clone()), 0)
        );
    }
}

#[test]
fn enumeration() {
    assert_eq!(
        connect_stub(NdrSyntax::Ndr20, 0x31).unwrap(),
        [0, 0, 0, 0, 0x31, 0, 0, 0]
    );
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let buffer = EnumerationBuffer {
            entries_read: 2,
            buffer: Some(vec![
                RidEnumeration {
                    relative_id: 500,
                    name: RpcUnicodeString::from("Administrator"),
                },
                RidEnumeration {
                    relative_id: 501,
                    name: RpcUnicodeString::from("Guest"),
                },
            ]),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&7u32).unwrap();
        e.write_value(&Some(buffer)).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&status::MORE_ENTRIES).unwrap();
        let response = EnumerationResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.context, 7);
        assert_eq!(response.status, status::MORE_ENTRIES);
        assert_eq!(response.entries[0].rid, 500);
        assert_eq!(response.entries[1].name, "Guest");
    }
}
