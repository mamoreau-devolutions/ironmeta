//! The information about a session that `RpcWinStationQueryInformation` and `RpcWinStationSetInformation` carry, and
//! the buffers of `RCMPublic`: C structures ([MS-TSTS] 6.5), for a buffer of bytes. A server fills them as its memory
//! has them, so they are not NDR.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};

use crate::cstruct::{CStruct, FixedBytes, StructReader, c_struct};
use crate::text::{FileTime, FixedPassword, FixedText};

/// `WINSTATIONINFOCLASS`. A type that implements [`Information`] has the layout of one; for the others the
/// specification has none, or the class is not used.
pub mod information_class {
    pub const CREATE_DATA: u32 = 0;
    pub const CONFIGURATION: u32 = 1;
    pub const PD_PARAMS: u32 = 2;
    pub const WD: u32 = 3;
    pub const PD: u32 = 4;
    pub const PRINTER: u32 = 5;
    pub const CLIENT: u32 = 6;
    pub const MODULES: u32 = 7;
    pub const INFORMATION: u32 = 8;
    pub const TRACE: u32 = 9;
    pub const BEEP: u32 = 10;
    pub const ENCRYPTION_OFF: u32 = 11;
    pub const ENCRYPTION_PERMANENT: u32 = 12;
    pub const NT_SECURITY: u32 = 13;
    pub const USER_TOKEN: u32 = 14;
    pub const VIDEO_DATA: u32 = 16;
    pub const INITIAL_PROGRAM: u32 = 17;
    pub const CD: u32 = 18;
    pub const SYSTEM_TRACE: u32 = 19;
    /// The answer is that of the driver, for the 8 bytes of the name of a channel.
    pub const VIRTUAL_DATA: u32 = 20;
    pub const CLIENT_DATA: u32 = 21;
    pub const SECURE_DESKTOP_ENTER: u32 = 22;
    pub const SECURE_DESKTOP_EXIT: u32 = 23;
    pub const LOAD_BALANCE_SESSION_TARGET: u32 = 24;
    pub const LOAD_INDICATOR: u32 = 25;
    pub const SHADOW_INFO: u32 = 26;
    pub const DIG_PRODUCT_ID: u32 = 27;
    pub const LOCKED_STATE: u32 = 28;
    pub const REMOTE_ADDRESS: u32 = 29;
    pub const IDLE_TIME: u32 = 30;
    pub const LAST_RECONNECT_TYPE: u32 = 31;
    pub const DISALLOW_AUTO_RECONNECT: u32 = 32;
    pub const RECONNECTED_FROM_ID: u32 = 37;
    pub const EFFECTS_POLICY: u32 = 38;
    pub const TYPE: u32 = 39;
    /// The specification names its structure, `WINSTATIONINFORMATIONEX`, but does not define it. Windows Server 2025
    /// wants 1224 bytes.
    pub const INFORMATION_EX: u32 = 40;
    /// Not in the specification: the activity ID of the session, on Windows Server 2025.
    pub const ACTIVITY_ID: u32 = 42;
}

/// What a session information class carries, in the buffer of the class.
pub trait Information: Default {
    /// One of [`information_class`].
    const CLASS: u32;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self>;

    fn to_buffer(&self) -> EncodeResult<Vec<u8>>;

    /// The buffer of a query: the room, and the headers that the server expects in it.
    fn query_buffer() -> EncodeResult<Vec<u8>> {
        Self::default().to_buffer()
    }
}

c_struct! {
    /// `VARDATA_WIRE`: where a structure is in a buffer.
    pub struct VarData {
        pub size: u16,
        pub offset: u16,
    }
}

impl VarData {
    fn of(size: usize, offset: usize) -> EncodeResult<Self> {
        let number = |value: usize| {
            u16::try_from(value).map_err(|_| EncodeError::invalid_field("VARDATA_WIRE", "size", "above 65535"))
        };
        Ok(Self {
            size: number(size)?,
            offset: number(offset)?,
        })
    }

    fn slice<'a>(&self, buffer: &'a [u8]) -> DecodeResult<&'a [u8]> {
        let start = usize::from(self.offset);
        let end = start + usize::from(self.size);
        buffer
            .get(start..end)
            .ok_or_else(|| DecodeError::not_enough_bytes("VARDATA_WIRE", buffer.len(), end))
    }
}

/// A class whose buffer is the structure alone.
macro_rules! plain {
    ($($name:ident = $class:ident),* $(,)?) => { $(
        impl Information for $name {
            const CLASS: u32 = information_class::$class;

            fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
                Self::from_bytes(buffer)
            }

            fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
                self.to_bytes()
            }
        }
    )* };
}

/// A class whose buffer is a `VARDATA_WIRE` and the structure.
macro_rules! wrapped {
    ($($name:ident = $class:ident),* $(,)?) => { $(
        impl Information for $name {
            const CLASS: u32 = information_class::$class;

            fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
                Self::from_bytes(VarData::from_bytes(buffer)?.slice(buffer)?)
            }

            fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
                let mut buffer = VarData::of(Self::SIZE, VarData::SIZE)?.to_bytes()?;
                buffer.extend(self.to_bytes()?);
                Ok(buffer)
            }
        }
    )* };
}

plain! {
    WinStationCreate = CREATE_DATA,
    TraceSettings = TRACE,
    BeepInput = BEEP,
    VideoData = VIDEO_DATA,
    CdConfig = CD,
    LoadIndicatorData = LOAD_INDICATOR,
    ShadowInfo = SHADOW_INFO,
    ProductIds = DIG_PRODUCT_ID,
}

wrapped! {
    WdConfig = WD,
    ClientInformation = CLIENT,
    WinStationInformation = INFORMATION,
}

/// A class whose buffer is a `ULONG`.
macro_rules! numbers {
    ($($(#[$meta:meta])* $name:ident($ty:ty) = $class:ident),* $(,)?) => { $(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name(pub $ty);

        impl Information for $name {
            const CLASS: u32 = information_class::$class;

            fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
                <$ty>::from_bytes(buffer).map(Self)
            }

            fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
                self.0.to_bytes()
            }
        }
    )* };
}

numbers! {
    /// The session on this server for a client that a load balancer sent here, or -1.
    LoadBalanceSessionTarget(i32) = LOAD_BALANCE_SESSION_TARGET,
    /// In seconds.
    IdleTime(u32) = IDLE_TIME,
    /// `RECONNECT_TYPE`: 0 never, 1 by hand, 2 by itself.
    LastReconnectType(u32) = LAST_RECONNECT_TYPE,
    /// The temporary session from which it was reconnected, or -1.
    ReconnectedFromId(i32) = RECONNECTED_FROM_ID,
    EffectsPolicy(u32) = EFFECTS_POLICY,
    WinStationType(u32) = TYPE,
}

/// The ID that the events of a session have in the logs of the server. The specification does not have this class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActivityId(pub Uuid);

impl Information for ActivityId {
    const CLASS: u32 = information_class::ACTIVITY_ID;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let bytes = StructReader::new(buffer).array()?;
        Ok(Self(Uuid::from_le_bytes(bytes)))
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        Ok(self.0.to_le_bytes().to_vec())
    }
}

/// Whether the desktop is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockedState(pub bool);

impl Information for LockedState {
    const CLASS: u32 = information_class::LOCKED_STATE;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        u32::from_bytes(buffer).map(|value| Self(value != 0))
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        u32::from(self.0).to_bytes()
    }
}

/// Whether a client reconnects by itself. The text of the query says that 1 allows it and 0 does not, which is the
/// opposite of the name of the class: the value is as it is on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DisallowAutoReconnect(pub bool);

impl Information for DisallowAutoReconnect {
    const CLASS: u32 = information_class::DISALLOW_AUTO_RECONNECT;

    /// The answer of a query is a `BOOLEAN`, the input of a set is a `BOOL`: both start with this byte.
    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        u8::from_bytes(buffer).map(|value| Self(value != 0))
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        u32::from(self.0).to_bytes()
    }

    fn query_buffer() -> EncodeResult<Vec<u8>> {
        Ok(vec![0])
    }
}

c_struct! {
    /// `WINSTATIONCREATE`.
    pub struct WinStationCreate {
        /// Bit 0: the WinStation is enabled.
        pub flags: u32,
        pub max_instance_count: u32,
    }
}

c_struct! {
    /// `SESSIONID` (`LOGONID`): a session of `RpcWinStationEnumerate`.
    pub struct SessionId {
        pub session_id: i32,
        pub name: FixedText<33>,
        /// A [`state`](crate::state).
        pub state: i32,
    }
}

impl SessionId {
    /// Reads the sessions of a buffer, `entries` at most.
    pub fn read_all(buffer: &[u8], entries: u32) -> DecodeResult<Vec<Self>> {
        let entries = usize::try_from(entries).unwrap_or(usize::MAX);
        buffer
            .as_chunks::<{ Self::SIZE }>()
            .0
            .iter()
            .take(entries)
            .map(|session| Self::from_bytes(session))
            .collect()
    }

    pub fn write_all(sessions: &[Self]) -> EncodeResult<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::SIZE * sessions.len());
        for session in sessions {
            session.write(&mut out)?;
        }
        Ok(out)
    }
}

c_struct! {
    /// `TS_SYSTEMTIME`.
    pub struct SystemTime {
        pub year: u16,
        pub month: u16,
        pub day_of_week: u16,
        pub day: u16,
        pub hour: u16,
        pub minute: u16,
        pub second: u16,
        pub milliseconds: u16,
    }
}

c_struct! {
    /// `TS_TIME_ZONE_INFORMATION`.
    pub struct TimeZoneInformation {
        /// In minutes: UTC is the local time and the bias.
        pub bias: i32,
        pub standard_name: FixedText<32>,
        pub standard_date: SystemTime,
        pub standard_bias: i32,
        pub daylight_name: FixedText<32>,
        pub daylight_date: SystemTime,
        pub daylight_bias: i32,
    }
}

/// The flags of [`ClientInformation`].
pub mod client_flags {
    pub const TEXT_ONLY: u32 = 0x0000_0001;
    pub const DISABLE_CTRL_ALT_DEL: u32 = 0x0000_0002;
    pub const MOUSE: u32 = 0x0000_0004;
    pub const DOUBLE_CLICK_DETECT: u32 = 0x0000_0008;
    pub const INET_CLIENT: u32 = 0x0000_0010;
    pub const PROMPT_FOR_PASSWORD: u32 = 0x0000_0020;
    pub const MAXIMIZE_SHELL: u32 = 0x0000_0040;
    pub const ENABLE_WINDOWS_KEY: u32 = 0x0000_0080;
    pub const REMOTE_CONSOLE_AUDIO: u32 = 0x0000_0100;
    pub const PASSWORD_IS_SC_PIN: u32 = 0x0000_0200;
    pub const NO_AUDIO_PLAYBACK: u32 = 0x0000_0400;
    pub const USING_SAVED_CREDS: u32 = 0x0000_0800;
    pub const RESTRICTED_LOGON: u32 = 0x0000_1000;
}

c_struct! {
    /// `WINSTATIONCLIENT`: what the client asked for when it connected.
    pub struct ClientInformation {
        /// Of [`client_flags`].
        pub flags: u32,
        pub computer_name: FixedText<21>,
        pub domain: FixedText<18>,
        pub user_name: FixedText<21>,
        pub password: FixedPassword<15>,
        pub working_directory: FixedText<257>,
        pub initial_program: FixedText<257>,
        pub serial_number: u32,
        pub encryption_level: u8,
        /// 2 for IPv4, 23 for IPv6.
        pub address_family: u32,
        /// The address that the client gives as its own.
        pub address: FixedText<31>,
        pub horizontal_resolution: u16,
        pub vertical_resolution: u16,
        pub color_depth: u16,
        /// 0 for the console, 2 for RDP.
        pub protocol_type: u16,
        pub keyboard_layout: u32,
        pub keyboard_type: u32,
        pub keyboard_sub_type: u32,
        pub keyboard_function_key: u32,
        pub ime_file_name: FixedText<33>,
        pub client_directory: FixedText<257>,
        pub client_license: FixedText<33>,
        pub client_modem: FixedText<41>,
        pub build_number: u32,
        pub hardware_id: u32,
        pub product_id: u16,
        pub out_buf_count_host: u16,
        pub out_buf_count_client: u16,
        pub out_buf_length: u16,
        pub audio_driver_name: FixedText<9>,
        pub time_zone: TimeZoneInformation,
        pub client_session_id: u32,
        pub dig_product_id: FixedText<32>,
        pub performance_flags: u32,
        pub active_input_locale: u32,
    }
}

c_struct! {
    /// `PROTOCOLCOUNTERS`, of one direction.
    pub struct ProtocolCounters {
        pub wd_bytes: u32,
        pub wd_frames: u32,
        pub wait_for_out_buf: u32,
        pub frames: u32,
        pub bytes: u32,
        pub compressed_bytes: u32,
        pub compress_flushes: u32,
        pub errors: u32,
        pub timeouts: u32,
        pub async_framing_error: u32,
        pub async_overrun_error: u32,
        pub async_overflow_error: u32,
        pub async_parity_error: u32,
        pub td_errors: u32,
        pub protocol_type: u16,
        pub length: u16,
        pub specific: [u32; 100],
    }
}

c_struct! {
    /// `CACHE_STATISTICS`.
    pub struct CacheStatistics {
        pub protocol_type: u16,
        pub length: u16,
        pub specific: [u32; 20],
    }
}

c_struct! {
    /// `PROTOCOLSTATUS`: the traffic of a session.
    pub struct ProtocolStatus {
        pub output: ProtocolCounters,
        pub input: ProtocolCounters,
        pub cache: CacheStatistics,
        pub async_signal: u32,
        pub async_signal_mask: u32,
    }
}

c_struct! {
    /// `PROTOCOLSTATUSEX`.
    pub struct ProtocolStatusEx {
        pub status: ProtocolStatus,
        pub counters: [i64; 2],
    }
}

c_struct! {
    /// `WINSTATIONINFORMATION`: a session, its user and times.
    pub struct WinStationInformation {
        /// A [`state`](crate::state).
        pub connect_state: i32,
        pub name: FixedText<33>,
        pub session_id: i32,
        pub connect_time: FileTime,
        pub disconnect_time: FileTime,
        pub last_input_time: FileTime,
        pub logon_time: FileTime,
        pub status: ProtocolStatus,
        pub domain: FixedText<18>,
        pub user_name: FixedText<21>,
        /// The clock of the server.
        pub current_time: FileTime,
    }
}

/// The flags of [`UserConfig`].
pub mod user_config_flags {
    // In `flags`.
    pub const INHERIT_AUTO_LOGON: u32 = 0x0000_0001;
    pub const INHERIT_RESET_BROKEN: u32 = 0x0000_0002;
    pub const INHERIT_RECONNECT_SAME: u32 = 0x0000_0004;
    pub const INHERIT_INITIAL_PROGRAM: u32 = 0x0000_0008;
    pub const INHERIT_CALLBACK: u32 = 0x0000_0010;
    pub const INHERIT_CALLBACK_NUMBER: u32 = 0x0000_0020;
    pub const INHERIT_SHADOW: u32 = 0x0000_0040;
    pub const INHERIT_MAX_SESSION_TIME: u32 = 0x0000_0080;
    pub const INHERIT_MAX_DISCONNECTION_TIME: u32 = 0x0000_0100;
    pub const INHERIT_MAX_IDLE_TIME: u32 = 0x0000_0200;
    pub const INHERIT_AUTO_CLIENT: u32 = 0x0000_0400;
    pub const INHERIT_SECURITY: u32 = 0x0000_0800;
    pub const PROMPT_FOR_PASSWORD: u32 = 0x0000_1000;
    pub const RESET_BROKEN: u32 = 0x0000_2000;
    pub const RECONNECT_SAME: u32 = 0x0000_4000;
    pub const LOGON_DISABLED: u32 = 0x0000_8000;
    pub const WALL_PAPER_DISABLED: u32 = 0x0001_0000;
    pub const AUTO_CLIENT_DRIVES: u32 = 0x0002_0000;
    pub const AUTO_CLIENT_LPTS: u32 = 0x0004_0000;
    pub const FORCE_CLIENT_LPT_DEF: u32 = 0x0008_0000;
    pub const REQUIRE_ENCRYPTION: u32 = 0x0010_0000;
    pub const DISABLE_ENCRYPTION: u32 = 0x0020_0000;
    pub const UNUSED1: u32 = 0x0040_0000;
    pub const HOME_DIRECTORY_MAP_ROOT: u32 = 0x0080_0000;
    pub const USE_DEFAULT_GINA: u32 = 0x0100_0000;
    pub const CURSOR_BLINK_DISABLED: u32 = 0x0200_0000;
    pub const PUBLISHED_APP: u32 = 0x0400_0000;
    pub const HIDE_TITLE_BAR: u32 = 0x0800_0000;
    pub const MAXIMIZE: u32 = 0x1000_0000;
    pub const DISABLE_CPM: u32 = 0x2000_0000;
    pub const DISABLE_CDM: u32 = 0x4000_0000;
    pub const DISABLE_CCM: u32 = 0x8000_0000;
    // In `more_flags`.
    pub const DISABLE_LPT: u32 = 0x0000_0001;
    pub const DISABLE_CLIP: u32 = 0x0000_0002;
    pub const DISABLE_EXE: u32 = 0x0000_0004;
    pub const DISABLE_CAM: u32 = 0x0000_0008;
    pub const DISABLE_AUTO_RECONNECT: u32 = 0x0000_0010;
    pub const COLOR_DEPTH: u32 = 0x0000_00E0;
    pub const INHERIT_COLOR_DEPTH: u32 = 0x0000_0100;
    pub const ERROR_INVALID_PROFILE: u32 = 0x0000_0200;
    pub const PASSWORD_IS_SC_PIN: u32 = 0x0000_0400;
    pub const DISABLE_PNP_REDIR: u32 = 0x0000_0800;
}

c_struct! {
    /// `USERCONFIG`: the settings of a user or of a listener. The times are in milliseconds.
    pub struct UserConfig {
        /// Of [`user_config_flags`].
        pub flags: u32,
        /// Of [`user_config_flags`].
        pub more_flags: u32,
        pub user_name: FixedText<21>,
        pub domain: FixedText<18>,
        pub password: FixedPassword<15>,
        pub working_directory: FixedText<257>,
        pub initial_program: FixedText<257>,
        pub callback_number: FixedText<51>,
        /// 0 disabled, 1 the number of the user, 2 a fixed one.
        pub callback: u32,
        /// 0 disabled, 1 control with permission, 2 without, 3 view with permission, 4 without.
        pub shadow: u32,
        pub max_connection_time: u32,
        pub max_disconnection_time: u32,
        pub max_idle_time: u32,
        pub keyboard_layout: u32,
        pub min_encryption_level: u8,
        pub nw_logon_server: FixedText<48>,
        pub published_name: FixedText<65>,
        pub profile_path: FixedText<257>,
        pub home_directory: FixedText<257>,
        pub home_directory_drive: FixedText<4>,
    }
}

c_struct! {
    /// `WINSTATIONCONFIG`: the answer of `RpcGetConfigData`, and in another order of the class `CONFIGURATION`.
    pub struct WinStationConfig {
        pub comment: FixedText<61>,
        pub user: UserConfig,
        pub oem_id: [u8; 4],
    }
}

c_struct! {
    /// `WINSTACONFIGWIRE`, in front of a `USERCONFIG`.
    pub struct ConfigWire {
        pub comment: FixedText<61>,
        pub oem_id: [u8; 4],
        pub user_config: VarData,
        pub new_fields: VarData,
    }
}

impl WinStationConfig {
    /// `sizeof(WINSTATIONCONFIG2)`: `WINSTATIONCREATE`, 10 `PDCONFIG`, `WDCONFIG`, `CDCONFIG` and at the end the
    /// `WINSTATIONCONFIG`.
    const SIZE2: usize = WinStationCreate::SIZE
        + 10 * (PdConfig::SIZE + 4 + PdParams::BODY_SIZE)
        + WdConfig::SIZE
        + CdConfig::SIZE
        + Self::SIZE;

    /// Reads the buffer of `RpcGetConfigData`. The method has a `WINSTATIONCONFIG`, but Windows Server 2025 answers
    /// with the longer `WINSTATIONCONFIG2` around it.
    pub fn from_config_data(buffer: &[u8]) -> DecodeResult<Self> {
        let long = buffer.get(..Self::SIZE2);
        let config = long.and_then(|long| long.get(Self::SIZE2 - Self::SIZE..));
        Self::from_bytes(config.unwrap_or(buffer))
    }
}

impl Information for WinStationConfig {
    const CLASS: u32 = information_class::CONFIGURATION;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let wire = ConfigWire::from_bytes(buffer)?;
        Ok(Self {
            user: UserConfig::from_bytes(wire.user_config.slice(buffer)?)?,
            comment: wire.comment,
            oem_id: wire.oem_id,
        })
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        let mut buffer = ConfigWire {
            comment: self.comment.clone(),
            oem_id: self.oem_id,
            user_config: VarData::of(UserConfig::SIZE, ConfigWire::SIZE)?,
            new_fields: VarData::of(0, ConfigWire::SIZE + UserConfig::SIZE)?,
        }
        .to_bytes()?;
        buffer.extend(self.user.to_bytes()?);
        Ok(buffer)
    }
}

c_struct! {
    /// `NETWORKCONFIG`.
    pub struct NetworkConfig {
        pub lan_adapter: i32,
        pub network_name: FixedText<129>,
        pub flags: u32,
    }
}

c_struct! {
    /// `FLOWCONTROLCONFIG`.
    pub struct FlowControlConfig {
        /// Software sending 1, receiving 2, DTR 4, RTS 8.
        pub flags: u32,
        pub xon_char: u8,
        pub xoff_char: u8,
        pub flow_control: u32,
        pub hardware_receive: u32,
        pub hardware_transmit: u32,
    }
}

c_struct! {
    /// `ASYNCCONFIG`.
    pub struct AsyncConfig {
        pub device_name: FixedText<129>,
        pub modem_name: FixedText<129>,
        pub baud_rate: u32,
        pub parity: u32,
        pub stop_bits: u32,
        pub byte_size: u32,
        /// DSR sensitivity 1, connection driver 2.
        pub flags: u32,
        pub flow_control: FlowControlConfig,
        /// The type of `CONNECTCONFIG`.
        pub connect_type: u32,
        /// The flags of `CONNECTCONFIG`: 1 disconnects on a break.
        pub connect_flags: u32,
    }
}

c_struct! {
    /// `NASICONFIG`.
    pub struct NasiConfig {
        pub specific_name: FixedText<15>,
        pub user_name: FixedText<48>,
        pub password: FixedPassword<25>,
        pub session_name: FixedText<17>,
        pub file_server: FixedText<48>,
        pub global_session: u8,
    }
}

c_struct! {
    /// `OEMTDCONFIG`.
    pub struct OemTdConfig {
        pub adapter: i32,
        pub device_name: FixedText<129>,
        pub flags: u32,
    }
}

/// `PDPARAMS`: the parameters of a transport driver, by `SDCLASS`. A query tells the class it wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdParams {
    None,
    Console,
    Network(NetworkConfig),
    Async(AsyncConfig),
    Nasi(NasiConfig),
    OemTransport(OemTdConfig),
}

/// Of the network, as RDP is.
impl Default for PdParams {
    fn default() -> Self {
        Self::Network(NetworkConfig::default())
    }
}

impl PdParams {
    /// The size of the union: that of `ASYNCCONFIG`, the largest.
    const BODY_SIZE: usize = AsyncConfig::SIZE;

    /// `SDCLASS`. The enumeration has no value for NASI, which has an arm in the union: it is not written.
    fn class(&self) -> EncodeResult<u32> {
        match self {
            Self::None => Ok(0),
            Self::Console => Ok(1),
            Self::Network(_) => Ok(2),
            Self::Async(_) => Ok(3),
            Self::OemTransport(_) => Ok(4),
            Self::Nasi(_) => Err(EncodeError::invalid_field("PDPARAMS", "SdClass", "none for NASI")),
        }
    }

    fn read_body(class: u32, body: &[u8]) -> DecodeResult<Self> {
        Ok(match class {
            0 => Self::None,
            1 => Self::Console,
            2 => Self::Network(NetworkConfig::from_bytes(body)?),
            3 => Self::Async(AsyncConfig::from_bytes(body)?),
            4 => Self::OemTransport(OemTdConfig::from_bytes(body)?),
            _ => {
                return Err(DecodeError::invalid_field(
                    "PDPARAMS",
                    "SdClass",
                    format!("unknown class {class}"),
                ));
            }
        })
    }

    fn body(&self) -> EncodeResult<Vec<u8>> {
        let mut body = match self {
            Self::None | Self::Console => Vec::new(),
            Self::Network(network) => network.to_bytes()?,
            Self::Async(config) => config.to_bytes()?,
            Self::Nasi(nasi) => nasi.to_bytes()?,
            Self::OemTransport(oem) => oem.to_bytes()?,
        };
        body.resize(Self::BODY_SIZE, 0);
        Ok(body)
    }

    /// Reads what a `PDPARAMSWIRE` points at. The size tells whether the structure starts with its class: the
    /// text of the class `PD_PARAMS` counts it, that of `PD` does not.
    fn from_wire(wire: &PdParamsWire, buffer: &[u8]) -> DecodeResult<Self> {
        let bytes = wire.params.slice(buffer)?;
        match bytes.split_first_chunk::<4>() {
            Some((class, body)) if bytes.len() >= 4 + Self::BODY_SIZE => {
                Self::read_body(u32::from_le_bytes(*class), body)
            }
            _ => Self::read_body(wire.class, bytes),
        }
    }
}

c_struct! {
    /// `PDPARAMSWIRE`.
    pub struct PdParamsWire {
        pub class: u32,
        pub params: VarData,
    }
}

impl Information for PdParams {
    const CLASS: u32 = information_class::PD_PARAMS;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        Self::from_wire(&PdParamsWire::from_bytes(buffer)?, buffer)
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        let class = self.class()?;
        let mut buffer = PdParamsWire {
            class,
            params: VarData::of(4 + Self::BODY_SIZE, PdParamsWire::SIZE)?,
        }
        .to_bytes()?;
        buffer.extend(class.to_le_bytes());
        buffer.extend(self.body()?);
        Ok(buffer)
    }
}

c_struct! {
    /// `PDCONFIG2`: a transport driver.
    pub struct PdConfig {
        pub name: FixedText<33>,
        /// `SDCLASS`: 0 none, 1 console, 2 network, 3 asynchronous, 4 another.
        pub class: u32,
        pub dll: FixedText<33>,
        pub flags: u32,
        pub out_buf_length: u32,
        pub out_buf_count: u32,
        pub out_buf_delay: u32,
        pub interactive_delay: u32,
        pub port_number: u32,
        pub keep_alive_timeout: u32,
    }
}

/// The transport driver of a session, with its parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PdInformation {
    pub config: PdConfig,
    pub params: PdParams,
}

impl Information for PdInformation {
    const CLASS: u32 = information_class::PD;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let config = VarData::from_bytes(buffer)?;
        let wire = PdParamsWire::from_bytes(buffer.get(VarData::SIZE..).unwrap_or_default())?;
        Ok(Self {
            config: PdConfig::from_bytes(config.slice(buffer)?)?,
            params: PdParams::from_wire(&wire, buffer)?,
        })
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        let config_offset = VarData::SIZE + PdParamsWire::SIZE;
        let params_offset = config_offset + PdConfig::SIZE;
        let mut buffer = VarData::of(PdConfig::SIZE, config_offset)?.to_bytes()?;
        buffer.extend(
            PdParamsWire {
                class: self.params.class()?,
                params: VarData::of(PdParams::BODY_SIZE, params_offset)?,
            }
            .to_bytes()?,
        );
        buffer.extend(self.config.to_bytes()?);
        buffer.extend(self.params.body()?);
        // The length has room for the class too, although the size of the parameters leaves it out.
        buffer.resize(params_offset + 4 + PdParams::BODY_SIZE, 0);
        Ok(buffer)
    }
}

c_struct! {
    /// `WDCONFIG`: the protocol driver.
    pub struct WdConfig {
        pub name: FixedText<33>,
        pub dll: FixedText<33>,
        pub wsx_dll: FixedText<33>,
        /// `WDF_*`.
        pub flags: u32,
        pub input_buffer_length: u32,
        pub cfg_dll: FixedText<33>,
        /// The start of the names of its sessions: `RDP`.
        pub prefix: FixedText<13>,
    }
}

c_struct! {
    /// `CDCONFIG`: the connection driver.
    pub struct CdConfig {
        /// 0 for none, 1 for a modem.
        pub class: u32,
        pub name: FixedText<33>,
        pub dll: FixedText<33>,
        pub flags: u32,
    }
}

c_struct! {
    /// `TS_TRACE`.
    pub struct TraceSettings {
        pub file: FixedText<256>,
        pub debugger: u8,
        pub timestamp: u8,
        pub class: u32,
        pub enable: u32,
        pub option: FixedText<64>,
    }
}

/// The trace of the whole server, not of one session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemTrace(pub TraceSettings);

impl Information for SystemTrace {
    const CLASS: u32 = information_class::SYSTEM_TRACE;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        TraceSettings::from_bytes(buffer).map(Self)
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        self.0.to_bytes()
    }
}

c_struct! {
    /// `BEEPINPUT`.
    pub struct BeepInput {
        /// The sound, as in `MessageBeep`.
        pub sound: u32,
    }
}

c_struct! {
    /// `WINSTATIONVIDEODATA`.
    pub struct VideoData {
        pub horizontal_resolution: u16,
        pub vertical_resolution: u16,
        pub color_depth: u16,
    }
}

c_struct! {
    /// `WINSTATIONLOADINDICATORDATA`: the load of the server.
    pub struct LoadIndicatorData {
        pub remaining_session_capacity: u32,
        /// `LOADFACTORTYPE`, what limits it: 0 an error, 1 paged pool, 2 non-paged pool, 3 pages, 4 page table
        /// entries, 5 CPU.
        pub load_factor: u32,
        pub total_sessions: u32,
        pub disconnected_sessions: u32,
        pub idle_cpu: i64,
        pub total_cpu: i64,
        pub raw_session_capacity: u32,
        pub reserved: [u32; 9],
    }
}

c_struct! {
    /// `WINSTATIONSHADOW`.
    pub struct ShadowInfo {
        /// 0 none, 1 it sees another session, 2 another one sees it.
        pub shadow_state: u32,
        /// `SHADOWCLASS`, as [`UserConfig::shadow`].
        pub shadow_class: u32,
        pub session_id: i32,
        pub protocol_type: u32,
    }
}

c_struct! {
    /// `WINSTATIONPRODID`.
    pub struct ProductIds {
        pub dig_product_id: FixedText<32>,
        pub client_dig_product_id: FixedText<32>,
        pub outer_most_dig_product_id: FixedText<32>,
        pub current_session_id: u32,
        pub client_session_id: u32,
        pub outer_most_session_id: u32,
    }
}

/// `WINSTATIONUSERTOKEN`: handles that mean something on the server only. They have the size of a pointer there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserToken {
    pub process_id: u64,
    pub thread_id: u64,
    pub user_token: u64,
}

impl Information for UserToken {
    const CLASS: u32 = information_class::USER_TOKEN;

    /// The length tells the size of a handle.
    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let [process_id, thread_id, user_token] = if buffer.len() < 24 {
            <[u32; 3]>::from_bytes(buffer)?.map(u64::from)
        } else {
            <[u64; 3]>::from_bytes(buffer)?
        };
        Ok(Self {
            process_id,
            thread_id,
            user_token,
        })
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        [self.process_id, self.thread_id, self.user_token].to_bytes()
    }
}

/// `WINSTATIONREMOTEADDRESS`: the address of the client as the server sees it; `None` for no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WinStationRemoteAddress(pub Option<SocketAddr>);

impl WinStationRemoteAddress {
    /// The family, and the union for IPv6 at offset 4.
    const SIZE: usize = 32;
}

impl Information for WinStationRemoteAddress {
    const CLASS: u32 = information_class::REMOTE_ADDRESS;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let r = &mut StructReader::new(buffer);
        let family = u16::read(r)?;
        // The port, the address and the scope are in network byte order or opaque; the union is aligned to 4.
        r.align(4);
        Ok(Self(match family {
            0 => None,
            2 => {
                let port = u16::read(r)?.swap_bytes();
                let address = u32::read(r)?.to_le_bytes();
                Some(SocketAddrV4::new(Ipv4Addr::from(address), port).into())
            }
            23 => {
                let port = u16::read(r)?.swap_bytes();
                let flow_info = u32::read(r)?;
                let address = <[u16; 8]>::read(r)?.map(u16::swap_bytes);
                let scope_id = u32::read(r)?;
                Some(SocketAddrV6::new(Ipv6Addr::from(address), port, flow_info, scope_id).into())
            }
            _ => {
                return Err(DecodeError::invalid_field(
                    "WINSTATIONREMOTEADDRESS",
                    "sin_family",
                    format!("unknown family {family}"),
                ));
            }
        }))
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::SIZE);
        match self.0 {
            None => {}
            Some(SocketAddr::V4(v4)) => {
                2u32.write(&mut out)?;
                v4.port().swap_bytes().write(&mut out)?;
                u32::from_le_bytes(v4.ip().octets()).write(&mut out)?;
            }
            Some(SocketAddr::V6(v6)) => {
                23u32.write(&mut out)?;
                v6.port().swap_bytes().write(&mut out)?;
                v6.flowinfo().write(&mut out)?;
                v6.ip().segments().map(u16::swap_bytes).write(&mut out)?;
                v6.scope_id().write(&mut out)?;
            }
        }
        out.resize(Self::SIZE, 0);
        Ok(out)
    }
}

/// `WINSTATIONCLIENTDATA`: data for the client, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientData {
    /// 7 characters and a NUL at most.
    pub name: FixedBytes<8>,
    /// Whether the data is a text in UTF-16.
    pub unicode: bool,
    pub data: Vec<u8>,
}

impl Information for ClientData {
    const CLASS: u32 = information_class::CLIENT_DATA;

    fn from_buffer(buffer: &[u8]) -> DecodeResult<Self> {
        let header = VarData::from_bytes(buffer)?;
        let r = &mut StructReader::new(header.slice(buffer)?);
        let name = CStruct::read(r)?;
        let unicode = u8::read(r)? != 0;
        // The size is that of the structure without the data, which follows it.
        let data = buffer
            .get(usize::from(header.offset) + 9..)
            .unwrap_or_default()
            .to_vec();
        Ok(Self { name, unicode, data })
    }

    fn to_buffer(&self) -> EncodeResult<Vec<u8>> {
        let mut buffer = VarData::of(9, VarData::SIZE)?.to_bytes()?;
        self.name.write(&mut buffer)?;
        buffer.push(self.unicode.into());
        buffer.extend(&self.data);
        Ok(buffer)
    }
}

c_struct! {
    /// `WINSTATIONVALIDATIONINFORMATION`, of `RpcQuerySessionData`.
    pub struct ValidationInformation {
        pub company_name: FixedText<256>,
        pub product_id: FixedText<4>,
        pub license: FixedBytes<16384>,
        /// The bytes of `license` that count.
        pub license_length: u32,
        pub hardware_id: FixedBytes<20>,
        /// The bytes of `hardware_id` that count.
        pub hardware_id_length: u32,
    }
}

/// The flags of [`MachinePolicy`]. The ones that start with `POLICY` tell that the policy is set.
pub mod machine_policy {
    // In `flags1`.
    pub const POLICY_DISABLE_CLIP: u32 = 0x0000_0001;
    pub const POLICY_DISABLE_CAM: u32 = 0x0000_0002;
    pub const POLICY_DISABLE_CCM: u32 = 0x0000_0004;
    pub const POLICY_DISABLE_LPT: u32 = 0x0000_0008;
    pub const POLICY_DISABLE_CPM: u32 = 0x0000_0010;
    pub const POLICY_PROMPT_FOR_PASSWORD: u32 = 0x0000_0020;
    pub const POLICY_MAX_INSTANCE_COUNT: u32 = 0x0000_0040;
    pub const POLICY_MIN_ENCRYPTION_LEVEL: u32 = 0x0000_0080;
    pub const POLICY_FIPS_ENABLED: u32 = 0x0000_0100;
    pub const POLICY_DISABLE_AUTO_RECONNECT: u32 = 0x0000_0200;
    pub const POLICY_WF_PROFILE_PATH: u32 = 0x0000_0400;
    pub const POLICY_WF_HOME_DIR: u32 = 0x0000_0800;
    pub const POLICY_WF_HOME_DIR_DRIVE: u32 = 0x0000_1000;
    pub const POLICY_DENY_TS_CONNECTIONS: u32 = 0x0000_2000;
    pub const POLICY_TEMP_FOLDERS_PER_SESSION: u32 = 0x0000_4000;
    pub const POLICY_DELETE_TEMP_FOLDERS_ON_EXIT: u32 = 0x0000_8000;
    pub const POLICY_COLOR_DEPTH: u32 = 0x0001_0000;
    pub const POLICY_SESSION_DIRECTORY_ACTIVE: u32 = 0x0002_0000;
    pub const POLICY_SESSION_DIRECTORY_LOCATION: u32 = 0x0004_0000;
    pub const POLICY_SESSION_DIRECTORY_CLUSTER_NAME: u32 = 0x0008_0000;
    pub const POLICY_SESSION_DIRECTORY_ADDITIONAL_PARAMS: u32 = 0x0010_0000;
    pub const POLICY_SESSION_DIRECTORY_EXPOSE_SERVER_IP: u32 = 0x0020_0000;
    pub const POLICY_PREVENT_LICENSE_UPGRADE: u32 = 0x0040_0000;
    pub const POLICY_SECURE_LICENSING: u32 = 0x0080_0000;
    pub const POLICY_WRITABLE_TSCC_PERMISSIONS_TAB: u32 = 0x0100_0000;
    pub const POLICY_DISABLE_CDM: u32 = 0x0200_0000;
    pub const POLICY_FORCE_CLIENT_LPT_DEF: u32 = 0x0400_0000;
    pub const POLICY_SHADOW: u32 = 0x0800_0000;
    pub const POLICY_RESET_BROKEN: u32 = 0x1000_0000;
    pub const POLICY_RECONNECT_SAME: u32 = 0x2000_0000;
    pub const POLICY_MAX_SESSION_TIME: u32 = 0x4000_0000;
    pub const POLICY_MAX_DISCONNECTION_TIME: u32 = 0x8000_0000;
    // In `flags2`.
    pub const POLICY_MAX_IDLE_TIME: u32 = 0x0000_0001;
    pub const POLICY_INITIAL_PROGRAM: u32 = 0x0000_0002;
    pub const POLICY_SINGLE_SESSION_PER_USER: u32 = 0x0000_0004;
    pub const POLICY_DISABLE_WALLPAPER: u32 = 0x0000_0008;
    pub const POLICY_KEEP_ALIVE: u32 = 0x0000_0010;
    pub const POLICY_ENABLE_TIME_ZONE_REDIRECTION: u32 = 0x0000_0020;
    pub const POLICY_DISABLE_FORCIBLE_LOGOFF: u32 = 0x0000_0040;
    pub const POLICY_LICENSING_MODE: u32 = 0x0000_0080;
    pub const POLICY_EXPLICIT_LS_DISCOVERY: u32 = 0x0000_0100;
    pub const POLICY_DISABLE_TERMINAL_SERVER_TOOLTIP: u32 = 0x0000_0200;
    pub const DISABLE_CLIP: u32 = 0x0000_0400;
    pub const DISABLE_CAM: u32 = 0x0000_0800;
    pub const DISABLE_CCM: u32 = 0x0000_1000;
    pub const DISABLE_LPT: u32 = 0x0000_2000;
    pub const DISABLE_CPM: u32 = 0x0000_4000;
    pub const PROMPT_FOR_PASSWORD: u32 = 0x0000_8000;
    pub const COLOR_DEPTH: u32 = 0x0007_0000;
    pub const DENY_TS_CONNECTIONS: u32 = 0x0008_0000;
    pub const TEMP_FOLDERS_PER_SESSION: u32 = 0x0010_0000;
    pub const DELETE_TEMP_FOLDERS_ON_EXIT: u32 = 0x0020_0000;
    pub const WRITABLE_TSCC_PERMISSIONS_TAB: u32 = 0x0040_0000;
    pub const DISABLE_CDM: u32 = 0x0080_0000;
    pub const FORCE_CLIENT_LPT_DEF: u32 = 0x0100_0000;
    pub const RESET_BROKEN: u32 = 0x0200_0000;
    pub const RECONNECT_SAME: u32 = 0x0400_0000;
    pub const SINGLE_SESSION_PER_USER: u32 = 0x0800_0000;
    pub const DISABLE_WALLPAPER: u32 = 0x1000_0000;
    pub const KEEP_ALIVE_ENABLE: u32 = 0x2000_0000;
    pub const PREVENT_LICENSE_UPGRADE: u32 = 0x4000_0000;
    pub const SECURE_LICENSING: u32 = 0x8000_0000;
    // In `flags3`.
    pub const ENABLE_TIME_ZONE_REDIRECTION: u32 = 0x0000_0001;
    pub const DISABLE_AUTO_RECONNECT: u32 = 0x0000_0002;
    pub const DISABLE_FORCIBLE_LOGOFF: u32 = 0x0000_0004;
    pub const POLICY_ENCRYPT_RPC_TRAFFIC: u32 = 0x0000_0008;
    pub const ENCRYPT_RPC_TRAFFIC: u32 = 0x0000_0010;
    pub const ERROR_INVALID_PROFILE: u32 = 0x0000_0020;
    pub const POLICY_FALLBACK_PRINT_DRIVER: u32 = 0x0000_0040;
    pub const FALLBACK_PRINT_DRIVER_TYPE: u32 = 0x0000_0380;
    pub const DISABLE_TERMINAL_SERVER_TOOLTIP: u32 = 0x0000_0400;
    // In `flags4`.
    pub const POLICY_SECURITY_LAYER: u32 = 0x0000_0001;
    // In `flags5`.
    pub const POLICY_USER_AUTHENTICATION: u32 = 0x0000_0001;
    pub const POLICY_TURN_OFF_SINGLE_APP_MODE: u32 = 0x0000_0002;
    pub const TURN_OFF_SINGLE_APP_MODE: u32 = 0x0000_0004;
    pub const DISABLE_PNP_POLICY_IS_ENFORED: u32 = 0x0000_0008;
    pub const DISABLE_PNP_POLICY_VALUE: u32 = 0x0000_0010;
}

c_struct! {
    /// `POLICY_TS_MACHINE`. Its bit fields are packed as Microsoft C does it: 32 flags in each word, and a new word
    /// after a byte.
    pub struct MachinePolicy {
        pub flags1: u32,
        pub flags2: u32,
        pub flags3: u32,
        pub security_layer: u8,
        pub flags4: u32,
        pub user_authentication: u8,
        pub flags5: u32,
        pub max_instance_count: u32,
        pub licensing_mode: u32,
        pub min_encryption_level: u8,
        pub profile_path: FixedText<257>,
        pub home_directory: FixedText<257>,
        pub home_directory_drive: FixedText<4>,
        pub session_directory_active: u32,
        pub session_directory_location: FixedText<257>,
        pub session_directory_cluster_name: FixedText<257>,
        pub session_directory_additional_params: FixedText<257>,
        pub session_directory_expose_server_ip: u32,
        pub keep_alive_interval: u32,
        /// As [`UserConfig::shadow`].
        pub shadow: u32,
        pub max_connection_time: u32,
        pub max_disconnection_time: u32,
        pub max_idle_time: u32,
        pub working_directory: FixedText<257>,
        pub initial_program: FixedText<257>,
        pub license_servers: FixedText<1025>,
    }
}
