//! The C structures: their sizes and offsets are those of [MS-TSTS] 6.5, computed by hand.

use core::fmt::Debug;

use ironmsrpc_core::Uuid;

use crate::*;

#[test]
fn sizes() {
    let sizes = [
        ("WINSTATIONCREATE", WinStationCreate::SIZE, 8),
        ("SESSIONID", SessionId::SIZE, 76),
        ("WINSTATIONCLIENT", ClientInformation::SIZE, 2296),
        ("TS_TIME_ZONE_INFORMATION", TimeZoneInformation::SIZE, 172),
        ("PROTOCOLCOUNTERS", ProtocolCounters::SIZE, 460),
        ("CACHE_STATISTICS", CacheStatistics::SIZE, 84),
        ("PROTOCOLSTATUS", ProtocolStatus::SIZE, 1012),
        ("PROTOCOLSTATUSEX", ProtocolStatusEx::SIZE, 1032),
        ("WINSTATIONINFORMATION", WinStationInformation::SIZE, 1216),
        ("USERCONFIG", UserConfig::SIZE, 2536),
        ("WINSTATIONCONFIG", WinStationConfig::SIZE, 2664),
        ("WINSTACONFIGWIRE", ConfigWire::SIZE, 134),
        ("WDCONFIG", WdConfig::SIZE, 300),
        ("PDCONFIG2", PdConfig::SIZE, 168),
        ("ASYNCCONFIG", AsyncConfig::SIZE, 564),
        ("FLOWCONTROLCONFIG", FlowControlConfig::SIZE, 20),
        ("CDCONFIG", CdConfig::SIZE, 140),
        ("WINSTATIONVIDEODATA", VideoData::SIZE, 6),
        ("WINSTATIONLOADINDICATORDATA", LoadIndicatorData::SIZE, 72),
        ("WINSTATIONSHADOW", ShadowInfo::SIZE, 16),
        ("WINSTATIONPRODID", ProductIds::SIZE, 204),
        ("WINSTATIONVALIDATIONINFORMATION", ValidationInformation::SIZE, 16932),
        ("TS_TRACE", TraceSettings::SIZE, 652),
    ];
    for (name, size, expected) in sizes {
        assert_eq!(size, expected, "{name}");
    }
}

/// Where a member is: the first byte that it changes.
fn offset<T: CStruct>(set: impl FnOnce(&mut T)) -> usize {
    let mut value = T::zero();
    set(&mut value);
    let bytes = value.to_bytes().unwrap();
    assert_eq!(bytes.len(), T::SIZE);
    bytes.iter().position(|&b| b != 0).unwrap()
}

#[test]
fn offsets() {
    type Client = ClientInformation;
    assert_eq!(offset(|c: &mut Client| c.computer_name = "x".into()), 4);
    assert_eq!(offset(|c: &mut Client| c.password.0 = "x".into()), 124);
    assert_eq!(offset(|c: &mut Client| c.initial_program = "x".into()), 668);
    assert_eq!(offset(|c: &mut Client| c.encryption_level = 1), 1188);
    assert_eq!(offset(|c: &mut Client| c.address = "x".into()), 1196);
    assert_eq!(offset(|c: &mut Client| c.horizontal_resolution = 1), 1258);
    assert_eq!(offset(|c: &mut Client| c.keyboard_layout = 1), 1268);
    assert_eq!(offset(|c: &mut Client| c.client_modem = "x".into()), 1930);
    assert_eq!(offset(|c: &mut Client| c.build_number = 1), 2012);
    assert_eq!(offset(|c: &mut Client| c.time_zone.bias = 1), 2048);
    assert_eq!(offset(|c: &mut Client| c.time_zone.daylight_bias = 1), 2216);
    assert_eq!(offset(|c: &mut Client| c.active_input_locale = 1), 2292);

    type Station = WinStationInformation;
    assert_eq!(offset(|i: &mut Station| i.session_id = 1), 72);
    assert_eq!(offset(|i: &mut Station| i.connect_time.0 = 1), 80);
    assert_eq!(offset(|i: &mut Station| i.logon_time.0 = 1), 104);
    assert_eq!(offset(|i: &mut Station| i.domain = "x".into()), 1124);
    assert_eq!(offset(|i: &mut Station| i.user_name = "x".into()), 1160);
    assert_eq!(offset(|i: &mut Station| i.current_time.0 = 1), 1208);

    assert_eq!(offset(|c: &mut UserConfig| c.callback = 1), 1248);
    assert_eq!(offset(|c: &mut UserConfig| c.min_encryption_level = 1), 1272);
    assert_eq!(offset(|c: &mut UserConfig| c.nw_logon_server = "x".into()), 1274);
    assert_eq!(offset(|c: &mut UserConfig| c.home_directory_drive = "x".into()), 2528);
    assert_eq!(offset(|c: &mut WinStationConfig| c.user.flags = 1), 124);
    assert_eq!(offset(|c: &mut WinStationConfig| c.oem_id = [1; 4]), 2660);
    assert_eq!(offset(|s: &mut ProtocolStatusEx| s.counters[0] = 1), 1016);
    assert_eq!(offset(|p: &mut MachinePolicy| p.flags4 = 1), 16);
    assert_eq!(offset(|p: &mut MachinePolicy| p.flags5 = 1), 24);
    assert_eq!(offset(|p: &mut MachinePolicy| p.profile_path = "x".into()), 38);
}

fn round_trip<I: Information + PartialEq + Debug>(value: &I, length: usize) {
    let buffer = value.to_buffer().unwrap();
    assert_eq!(buffer.len(), length, "class {}", I::CLASS);
    assert_eq!(I::from_buffer(&buffer).unwrap(), *value);
    for end in 0..buffer.len() {
        // What is cut may be padding or data without a length, so this may succeed, but not panic.
        let _decoded = I::from_buffer(&buffer[..end]);
    }
    assert!(I::from_buffer(&[]).is_err());
}

#[test]
fn classes() {
    round_trip(
        &WinStationCreate {
            flags: 1,
            max_instance_count: u32::MAX,
        },
        8,
    );
    round_trip(
        &WinStationInformation {
            name: "Console".into(),
            session_id: 1,
            ..WinStationInformation::default()
        },
        1220,
    );
    round_trip(
        &ClientInformation {
            computer_name: "LAPTOP".into(),
            ..ClientInformation::default()
        },
        2300,
    );
    round_trip(
        &WdConfig {
            prefix: "RDP".into(),
            ..WdConfig::default()
        },
        304,
    );
    round_trip(
        &LoadIndicatorData {
            load_factor: 5,
            idle_cpu: 7,
            ..LoadIndicatorData::default()
        },
        72,
    );
    round_trip(&LockedState(true), 4);
    round_trip(&ActivityId(Uuid::new(1, 2, 3, [4; 8])), 16);
    round_trip(&DisallowAutoReconnect(true), 4);
    round_trip(&LoadBalanceSessionTarget(-1), 4);
    round_trip(&ReconnectedFromId(-1), 4);
    round_trip(&IdleTime(60), 4);
    round_trip(&LastReconnectType(2), 4);
    round_trip(&EffectsPolicy(1), 4);
    round_trip(&WinStationType(1), 4);
    round_trip(&VideoData::default(), 6);
    round_trip(&CdConfig::default(), 140);
    round_trip(&ShadowInfo::default(), 16);
    round_trip(&ProductIds::default(), 204);
    round_trip(&BeepInput { sound: 0x40 }, 4);
    round_trip(&TraceSettings::default(), 652);
    round_trip(&SystemTrace::default(), 652);
    let token = UserToken {
        process_id: 1,
        thread_id: 2,
        user_token: 3,
    };
    round_trip(&token, 24);
    // A 32-bit server has handles of 4 bytes.
    let narrow = [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
    assert_eq!(UserToken::from_buffer(&narrow).unwrap(), token);
    round_trip(
        &ClientData {
            name: FixedBytes(b"CTXDATA\0".to_vec()),
            unicode: true,
            data: vec![1, 0],
        },
        15,
    );
}

/// `WINSTACONFIGWIRE` tells where the `USERCONFIG` is.
#[test]
fn configuration() {
    let config = WinStationConfig {
        comment: "Desk".into(),
        user: UserConfig {
            flags: user_config_flags::RESET_BROKEN,
            user_name: "alice".into(),
            ..UserConfig::default()
        },
        oem_id: *b"MSFT",
    };
    round_trip(&config, 2670);
    let mut buffer = config.to_buffer().unwrap();
    assert_eq!(
        buffer[122..134],
        [b'M', b'S', b'F', b'T', 0xE8, 9, 134, 0, 0, 0, 0x6E, 10]
    );
    // `RpcGetConfigData` answers with the structure alone, or at the end of a longer one.
    let alone = config.to_bytes().unwrap();
    assert_eq!(WinStationConfig::from_config_data(&alone).unwrap(), config);
    let mut long = vec![0xFF; 10472 - alone.len()];
    long.extend(&alone);
    assert_eq!(WinStationConfig::from_config_data(&long).unwrap(), config);
    WinStationConfig::from_config_data(&alone[..2663]).unwrap_err();
    // A pointer outside the buffer.
    buffer[128..130].copy_from_slice(&[0xFF, 0xFF]);
    WinStationConfig::from_buffer(&buffer).unwrap_err();
}

#[test]
fn transport_driver() {
    let params = PdParams::Network(NetworkConfig {
        lan_adapter: 1,
        network_name: "tcp".into(),
        flags: 0,
    });
    round_trip(&params, 576);
    // The class, the size and the offset, and the class again in front of the union.
    let buffer = params.to_buffer().unwrap();
    assert_eq!(buffer[..16], [2, 0, 0, 0, 0x38, 2, 8, 0, 2, 0, 0, 0, 1, 0, 0, 0]);
    // A server that counts the union alone.
    let mut short = buffer[..8].to_vec();
    short[4..6].copy_from_slice(&564u16.to_le_bytes());
    short.extend(&buffer[12..]);
    assert_eq!(PdParams::from_buffer(&short).unwrap(), params);
    for params in [
        PdParams::None,
        PdParams::Console,
        PdParams::Async(AsyncConfig::default()),
        PdParams::OemTransport(OemTdConfig::default()),
    ] {
        round_trip(&params, 576);
    }
    PdParams::Nasi(NasiConfig::default()).to_buffer().unwrap_err();
    round_trip(
        &PdInformation {
            config: PdConfig {
                name: "tcp".into(),
                port_number: 3389,
                ..PdConfig::default()
            },
            params,
        },
        748,
    );
}

#[test]
fn remote_address() {
    for address in ["192.0.2.7:50000", "[2001:db8::7%5]:50000"] {
        let address = address.parse().unwrap();
        round_trip(&WinStationRemoteAddress(Some(address)), 32);
    }
    round_trip(&WinStationRemoteAddress(None), 32);
    let buffer = WinStationRemoteAddress(Some("192.0.2.7:50000".parse().unwrap()))
        .to_buffer()
        .unwrap();
    assert_eq!(buffer[..12], [2, 0, 0, 0, 0xC3, 0x50, 0, 0, 192, 0, 2, 7]);
    WinStationRemoteAddress::from_buffer(&[9; 32]).unwrap_err();
}

#[test]
fn enumerated_sessions() {
    let sessions = [
        SessionId {
            session_id: 0,
            name: "Services".into(),
            state: state::DISCONNECTED,
        },
        SessionId {
            session_id: 1,
            name: "Console".into(),
            state: state::ACTIVE,
        },
    ];
    let mut buffer = SessionId::write_all(&sessions).unwrap();
    buffer.resize(76 * 10, 0);
    assert_eq!(SessionId::read_all(&buffer, 2).unwrap(), sessions);
    // A count above the buffer reads what is there.
    assert_eq!(SessionId::read_all(&buffer[..100], u32::MAX).unwrap(), sessions[..1]);
}

/// A name that fills its array has no NUL, and one that does not fit is an error rather than cut.
#[test]
fn full_names() {
    let name = FixedText::<4>("abcd".to_owned());
    let bytes = name.to_bytes().unwrap();
    assert_eq!(FixedText::<4>::from_bytes(&bytes).unwrap(), name);
    FixedText::<4>("abcde".to_owned()).to_bytes().unwrap_err();
}
