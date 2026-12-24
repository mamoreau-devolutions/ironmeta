#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::wildcard_imports)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, WideString};

use crate::*;

const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(1, 2, 3, [4; 8]),
};

#[test]
fn open_requests() {
    let stub = open_sc_manager_stub(NdrSyntax::Ndr20, None, access::SC_MANAGER_CONNECT).unwrap();
    assert_eq!(stub, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);

    let stub = open_service_stub(NdrSyntax::Ndr20, &HANDLE, "Dnscache", access::SERVICE_QUERY_STATUS).unwrap();
    assert_eq!(&stub[..20], &[&[0u8; 4][..], &HANDLE.uuid.to_le_bytes()].concat());
    // The service name is a [string] array (no pointer): counts, then 9 characters with the terminator.
    assert_eq!(&stub[20..32], &[9, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0]);
    assert_eq!(&stub[32..34], b"D\0");
    assert_eq!(&stub[stub.len() - 4..], &4u32.to_le_bytes());

    let mut e = NdrEncoder::new(NdrSyntax::Ndr64);
    e.write_value(&HANDLE).unwrap();
    e.write_value(&0u32).unwrap();
    assert_eq!(handle_response(NdrSyntax::Ndr64, &e.into_inner()).unwrap(), (HANDLE, 0));
}

#[test]
fn service_config() {
    let ndr = ServiceConfigNdr {
        service_type: service_type::WIN32_SHARE_PROCESS,
        start_type: start_type::AUTO_START,
        error_control: 1,
        binary_path_name: Some(WideString::from("C:\\Windows\\system32\\svchost.exe -k NetworkService")),
        load_order_group: Some(WideString::from("TDI")),
        tag_id: 0,
        dependencies: Some(WideString::from("nsi/Tdx/")),
        service_start_name: Some(WideString::from("NT AUTHORITY\\NetworkService")),
        display_name: Some(WideString::from("DNS Client")),
    };
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ndr).unwrap();
        e.write_value(&1000u32).unwrap();
        e.write_value(&0u32).unwrap();
        let (config, needed, status) = query_service_config_response(syntax, &e.into_inner()).unwrap();
        assert_eq!((needed, status), (1000, 0));
        assert_eq!(config.dependencies, vec!["nsi", "Tdx"]);
        assert_eq!(config.display_name, "DNS Client");
        assert_eq!(config.start_type, start_type::AUTO_START);
    }
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

#[test]
fn enum_services() {
    let stub = enum_services_status_stub(
        NdrSyntax::Ndr20,
        &HANDLE,
        service_type::WIN32,
        service_state::ALL,
        MAX_ENUM_BUFFER,
        Some(0),
    )
    .unwrap();
    assert_eq!(&stub[20..32], &[0x30, 0, 0, 0, 3, 0, 0, 0, 0, 0, 4, 0]);
    assert_eq!(&stub[32..], &[0, 0, 2, 0, 0, 0, 0, 0]);

    // Two entries, then their strings, as the server lays them out.
    let names = ["Dnscache", "DNS Client", "W32Time", "Windows Time"];
    let mut strings = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        offsets.push(u32::try_from(72 + strings.len()).unwrap());
        strings.extend(utf16z(name));
    }
    let mut buffer = Vec::new();
    for (i, state) in [current_state::RUNNING, current_state::STOPPED].into_iter().enumerate() {
        buffer.extend(offsets[2 * i].to_le_bytes());
        buffer.extend(offsets[2 * i + 1].to_le_bytes());
        for value in [0x20, state, 0, 0, 0, 0, 0] {
            buffer.extend(u32::to_le_bytes(value));
        }
    }
    buffer.extend(strings);
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&buffer).unwrap();
    e.write_value(&u32::try_from(buffer.len()).unwrap()).unwrap();
    e.write_value(&2u32).unwrap();
    e.write_value(&Some(0u32)).unwrap();
    e.write_value(&0u32).unwrap();
    let response = EnumServicesStatusResponse::from_stub(NdrSyntax::Ndr20, &e.into_inner()).unwrap();
    assert_eq!(response.services.len(), 2);
    assert_eq!(response.services[0].service_name, "Dnscache");
    assert_eq!(response.services[1].display_name, "Windows Time");
    assert_eq!(response.services[1].status.current_state, current_state::STOPPED);
    assert!(parse_enum_buffer(&buffer, 3).is_err());
    // A count that no buffer holds: its entries used to be allocated first, which aborts.
    assert!(parse_enum_buffer(&buffer, u32::MAX).is_err());
}

#[test]
fn status_ex_and_names() {
    let stub = query_service_status_ex_stub(NdrSyntax::Ndr20, &HANDLE).unwrap();
    // The handle, the info level as an enum (2 bytes, padded), the buffer size.
    assert_eq!(&stub[20..], &[0, 0, 0, 0, 36, 0, 0, 0]);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut buffer = Vec::new();
        for value in [0x20u32, current_state::RUNNING, 0, 0, 0, 0, 0, 1234, 0] {
            buffer.extend(value.to_le_bytes());
        }
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&buffer).unwrap();
        e.write_value(&36u32).unwrap();
        e.write_value(&0u32).unwrap();
        let (status, error) = query_service_status_ex_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(error, 0);
        assert_eq!(status.unwrap().process_id, 1234);

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&WideString::from("Remote Procedure Call (RPC)")).unwrap();
        e.write_value(&27u32).unwrap();
        e.write_value(&0u32).unwrap();
        let (name, _) = get_service_name_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(name, "Remote Procedure Call (RPC)");
    }
}

#[test]
fn config2() {
    use crate::{parse_delayed_auto_start, parse_description};

    let mut buffer = 8u32.to_le_bytes().to_vec();
    buffer.extend([0; 4]);
    buffer.extend("Remote calls".encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    assert_eq!(parse_description(&buffer).unwrap().as_deref(), Some("Remote calls"));
    assert_eq!(parse_description(&[0; 4]).unwrap(), None);
    assert!(parse_description(&[0x40, 0, 0, 0]).is_err());
    assert!(parse_delayed_auto_start(&[1, 0, 0, 0]).unwrap());
}

#[test]
fn change_config2() {
    // Handle, level 1, the union's discriminant 1, the SERVICE_DESCRIPTIONW pointer, then its string pointer.
    let stub = change_service_config2_stub(NdrSyntax::Ndr20, &HANDLE, &ConfigInfo::description(Some("x"))).unwrap();
    assert_eq!(&stub[20..36], &[1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 4, 0, 2, 0]);
    assert_eq!(&stub[36..], &[2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'x', 0, 0, 0]);
    let stub = change_service_config2_stub(NdrSyntax::Ndr20, &HANDLE, &ConfigInfo::delayed_auto_start(true)).unwrap();
    assert_eq!(&stub[20..], &[3, 0, 0, 0, 3, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0]);
}

#[test]
fn object_security_requests() {
    use crate::{
        MAX_SECURITY_BUFFER, query_service_object_security_stub, security_information, set_service_object_security_stub,
    };

    let service = ContextHandle::default();
    let stub =
        query_service_object_security_stub(NdrSyntax::Ndr20, &service, security_information::DACL, u32::MAX).unwrap();
    assert_eq!(&stub[20..24], &[4, 0, 0, 0]);
    assert_eq!(&stub[24..], &MAX_SECURITY_BUFFER.to_le_bytes());
    // The descriptor is a conformant array (top-level reference: no referent ID), then its size.
    let stub =
        set_service_object_security_stub(NdrSyntax::Ndr20, &service, security_information::DACL, &[1, 0, 4, 0x80])
            .unwrap();
    assert_eq!(&stub[24..], &[4, 0, 0, 0, 1, 0, 4, 0x80, 4, 0, 0, 0]);
}

/// Every entry points to the same long string: a buffer of 1 MiB made gigabytes.
#[test]
fn enumerated_strings_share_a_limit() {
    let mut buffer = vec![0u8; 36 * 56];
    for entry in buffer.as_chunks_mut::<36>().0 {
        entry[..4].copy_from_slice(&2048u32.to_le_bytes());
        entry[4..8].copy_from_slice(&2048u32.to_le_bytes());
    }
    buffer.resize(4096, 0x41);
    assert!(parse_enum_buffer(&buffer, 1).is_ok());
    assert!(parse_enum_buffer(&buffer, 56).is_err());
}

/// Half a surrogate pair in one name, which a service may have, does not hide the other services.
#[test]
fn ill_formed_names_are_replaced() {
    let mut buffer = vec![0u8; 36];
    buffer[..4].copy_from_slice(&36u32.to_le_bytes());
    buffer[4..8].copy_from_slice(&36u32.to_le_bytes());
    buffer.extend([0x41u16, 0xD800, 0x42, 0].into_iter().flat_map(u16::to_le_bytes));
    let services = parse_enum_buffer(&buffer, 1).unwrap();
    assert_eq!(services[0].service_name, "A\u{FFFD}B");
    assert_eq!(services[0].display_name, "A\u{FFFD}B");
}

#[test]
fn encrypted_secrets() {
    // [MS-LSAD] 5.1.4.1.
    const KEY: [u8; 16] = [
        0x4E, 0x98, 0xC9, 0x10, 0xB2, 0xA9, 0x88, 0xD7, 0x92, 0xFB, 0x5A, 0xA3, 0x3E, 0x8E, 0xF7, 0x86,
    ];
    let secret: Vec<u8> = "Password123".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encrypted = encrypt_secret(&secret, &KEY);
    assert_eq!(
        encrypted,
        [
            0xAF, 0x78, 0x44, 0x03, 0xFB, 0xA0, 0x92, 0x27, 0x8C, 0x95, 0xFC, 0x7E, 0x88, 0x56, 0x4C, 0xCD, 0x7C, 0xD0,
            0xC2, 0x41, 0xDA, 0x6F, 0x14, 0x41, 0x56, 0x26, 0xCD, 0xA5, 0x81, 0xE9, 0x22, 0x3D,
        ]
    );
    assert_eq!(decrypt_secret(&encrypted, &KEY).as_deref(), Some(&secret[..]));
    assert_eq!(decrypt_secret(&encrypted, &[1; 16]), None);
}

#[test]
fn service_passwords() {
    let password = ServicePassword("p\u{e9}");
    assert_eq!(password.encode(None).unwrap(), [b'p', 0, 0xE9, 0, 0, 0]);
    assert_eq!(format!("{password:?}"), "ServicePassword");
    let encrypted = password.encode(Some(&[1; 16])).unwrap();
    assert_eq!(
        decrypt_secret(&encrypted, &[1; 16]).unwrap(),
        password.encode(None).unwrap()
    );
    let longest = "x".repeat(256);
    assert_eq!(ServicePassword(&longest).encode(None).unwrap().len(), 514);
    ServicePassword(&longest).encode(Some(&[1; 16])).unwrap_err();
    ServicePassword(&"x".repeat(257)).encode(None).unwrap_err();
    ServicePassword("a\0b").encode(None).unwrap_err();
}

#[test]
fn operations() {
    let mut all = [SVCCTL_READS, SVCCTL_ACTIONS].concat();
    all.sort_unstable();
    // The rest is reserved or only used on the machine itself.
    let local = [10, 22, 34, 43, 46, 52, 53, 54, 55, 57, 58, 59, 61, 62, 63];
    let expected: Vec<u16> = (0..=64).filter(|n| !local.contains(n)).collect();
    assert_eq!(all, expected);
}
