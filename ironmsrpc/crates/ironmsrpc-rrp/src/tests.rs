#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrEncoder, NdrSyntax};

use crate::{
    FileTime, RegValue, RrpString, enum_key_response, open_key_stub, query_value_response, query_value_stub, value_type,
};

const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(1, 2, 3, [4; 8]),
};

#[test]
fn strings() {
    let stub = open_key_stub(NdrSyntax::Ndr20, &HANDLE, "AB", 0x20019).unwrap();
    // Length and maximum length count the terminator; then the buffer: 3 of 3 characters.
    assert_eq!(&stub[20..28], &[6, 0, 6, 0, 0, 0, 2, 0]);
    assert_eq!(&stub[28..40], &[3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(&stub[40..46], b"A\0B\0\0\0");
    assert_eq!(&stub[48..], &[0, 0, 0, 0, 0x19, 0, 2, 0]);
    assert_eq!(RrpString::new("SOFTWARE").to_string_lossy(), "SOFTWARE");
    assert_eq!(RrpString::with_capacity(10).maximum_length, 20);
}

#[test]
fn responses() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&RrpString::new("Microsoft")).unwrap();
        e.write_value(&Some(RrpString::new(""))).unwrap();
        e.write_value(&Some(FileTime {
            low_date_time: 0,
            high_date_time: 0x01DB_0000,
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (key, status) = enum_key_response(syntax, &e.into_inner()).unwrap();
        assert_eq!((key.name.as_str(), status), ("Microsoft", 0));
        assert!(key.last_write_time.unix_seconds().unwrap() > 1_700_000_000);

        let data: Vec<u8> = "Windows Server\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = u32::try_from(data.len()).unwrap();
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(value_type::SZ)).unwrap();
        e.write_value(&Some(ConformantVaryingArray {
            max_count: 1024,
            offset: 0,
            items: data,
        }))
        .unwrap();
        e.write_value(&Some(len)).unwrap();
        e.write_value(&Some(len)).unwrap();
        e.write_value(&0u32).unwrap();
        let (data, status) = query_value_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!(data.value(), RegValue::String(String::from("Windows Server")));
    }
    assert!(query_value_stub(NdrSyntax::Ndr64, &HANDLE, "ProductName", 1024).is_ok());
}

#[test]
fn values() {
    assert_eq!(
        RegValue::decode(value_type::DWORD, vec![1, 2, 0, 0]),
        RegValue::Dword(0x201)
    );
    let multi: Vec<u8> = "a\0bc\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(
        RegValue::decode(value_type::MULTI_SZ, multi),
        RegValue::MultiString(vec![String::from("a"), String::from("bc")])
    );
    assert!(matches!(
        RegValue::decode(value_type::DWORD, vec![1]),
        RegValue::Other { .. }
    ));
}

#[test]
fn value_round_trip() {
    for value in [
        RegValue::String(String::from("héllo")),
        RegValue::ExpandString(String::from("%TEMP%")),
        RegValue::MultiString(vec![String::from("a"), String::from("bc")]),
        RegValue::Dword(7),
        RegValue::Qword(1 << 40),
        RegValue::Binary(vec![1, 2, 3]),
    ] {
        let (value_type, data) = value.encode();
        assert_eq!(RegValue::decode(value_type, data), value);
    }
    // A REG_MULTI_SZ ends with an empty string.
    let (_, data) = RegValue::MultiString(vec![String::from("a")]).encode();
    assert_eq!(data, [b'a', 0, 0, 0, 0, 0]);
}

#[test]
fn set_value_request() {
    let key = ContextHandle::default();
    let stub = crate::set_value_stub(NdrSyntax::Ndr20, &key, "N", &RegValue::Dword(0x0102_0304)).unwrap();
    // Handle, the name (lengths count the terminator), REG_DWORD, the conformant data, then cbData.
    assert_eq!(
        &stub[20..],
        &[
            4, 0, 4, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'N', 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 3, 2,
            1, 4, 0, 0, 0
        ]
    );
}

#[test]
fn key_security() {
    use crate::{get_key_security_response, get_key_security_stub, security_information};

    let key = ContextHandle::default();
    let stub = get_key_security_stub(NdrSyntax::Ndr20, &key, security_information::DACL, 16).unwrap();
    // SecurityInformation, the buffer's referent, cbIn 16, cbOut 0, then the empty buffer: max 16, offset 0, count 0.
    #[rustfmt::skip]
    assert_eq!(&stub[20..], &[
        4, 0, 0, 0,
        0, 0, 2, 0, 16, 0, 0, 0, 0, 0, 0, 0,
        16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    // ERROR_INSUFFICIENT_BUFFER: no buffer, cbIn the size needed.
    let stub = [0, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0, 0, 122, 0, 0, 0];
    let (descriptor, status) = get_key_security_response(NdrSyntax::Ndr20, &stub).unwrap();
    assert_eq!(
        (descriptor.security_descriptor, descriptor.cb_in, status),
        (None, 0x90, 122)
    );
}

/// `dwOptions` is between the name and the access.
#[test]
fn open_a_link() {
    let key = ContextHandle::default();
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let plain = open_key_stub(syntax, &key, "AB", 0x20019).unwrap();
        let link =
            crate::open_key_with_options_stub(syntax, &key, "AB", crate::key_options::OPEN_LINK, 0x20019).unwrap();
        let end = plain.len() - 8;
        assert_eq!(plain[..end], link[..end]);
        assert_eq!(plain[end..], [0, 0, 0, 0, 0x19, 0, 2, 0]);
        assert_eq!(link[end..], [8, 0, 0, 0, 0x19, 0, 2, 0]);
    }
}

#[test]
fn operations() {
    let mut all = [crate::WINREG_READS, crate::WINREG_ACTIONS].concat();
    all.sort_unstable();
    // 14 and 28 are reserved.
    let expected: Vec<u16> = (0..=35).filter(|n| ![14, 28].contains(n)).collect();
    assert_eq!(all, expected);
}
