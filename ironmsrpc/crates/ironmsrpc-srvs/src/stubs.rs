//! The stubs of the srvsvc methods this crate implements ([MS-SRVS] 3.1.4).

use ironmsrpc_core::{DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `srvsvc` v3.0.
pub const SRVSVC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x4B32_4FC8,
        0x1670,
        0x01D3,
        [0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88],
    ),
    3,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "srvsvc";

pub const OPNUM_SHARE_ENUM: u16 = 15;
pub const OPNUM_SHARE_GET_INFO: u16 = 16;
pub const OPNUM_SERVER_GET_INFO: u16 = 21;
pub const OPNUM_REMOTE_TOD: u16 = 28;

/// `shi*_type` values ([MS-SRVS] 2.2.2.4).
pub mod share_type {
    pub const DISKTREE: u32 = 0x0000_0000;
    pub const PRINTQ: u32 = 0x0000_0001;
    pub const DEVICE: u32 = 0x0000_0002;
    pub const IPC: u32 = 0x0000_0003;
    pub const CLUSTER_FS: u32 = 0x0200_0000;
    pub const CLUSTER_SOFS: u32 = 0x0400_0000;
    pub const CLUSTER_DFS: u32 = 0x0800_0000;
    /// An administrative share: `IPC$`, `ADMIN$`, `C$`, ...
    pub const SPECIAL: u32 = 0x8000_0000;
    pub const TEMPORARY: u32 = 0x4000_0000;
    /// The bits of the type itself, without the flags.
    pub const MASK: u32 = 0x0000_00FF;
}

/// The maximum of uses of a share without limit.
pub const UNLIMITED_USES: u32 = u32::MAX;

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const MORE_DATA: u32 = 234;
    pub const INVALID_LEVEL: u32 = 124;
    /// `NERR_NetNameNotFound`.
    pub const NET_NAME_NOT_FOUND: u32 = 2310;
    /// `NERR_DuplicateShare`.
    pub const DUPLICATE_SHARE: u32 = 2118;
    pub const INVALID_PARAMETER: u32 = 87;
    /// `NERR_ClientNameNotFound`: no session matches.
    pub const CLIENT_NAME_NOT_FOUND: u32 = 2312;
    /// `NERR_FileIdNotFound`: the file is no longer open.
    pub const FILE_ID_NOT_FOUND: u32 = 2314;
}

ndr_struct! {
    /// `SHARE_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_2`, which needs administrative rights.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo2 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
        pub permissions: u32,
        pub max_uses: u32,
        pub current_uses: u32,
        pub path: Option<WideString>,
        pub passwd: Option<WideString>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_502_I`, which needs administrative rights.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo502 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
        pub permissions: u32,
        pub max_uses: u32,
        pub current_uses: u32,
        pub path: Option<WideString>,
        pub passwd: Option<WideString>,
        /// `shi502_reserved`: the length of the security descriptor.
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_1_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ShareInfo1>>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_2_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo2Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ShareInfo2>>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_502_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo502Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ShareInfo502>>,
    }
}

ndr_union! {
    /// The arms of `SHARE_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ShareEnumUnion: u32 {
        1 => Level1(Option<ShareInfo1Container>),
        2 => Level2(Option<ShareInfo2Container>),
        502 => Level502(Option<ShareInfo502Container>),
    }
}

impl Default for ShareEnumUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `SHARE_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareEnumStruct {
        pub level: u32,
        pub share_info: ShareEnumUnion,
    }
}

ndr_union! {
    /// The arms of `SHARE_INFO` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ShareInfoUnion: u32 {
        1 => Level1(Option<ShareInfo1>),
        2 => Level2(Option<ShareInfo2>),
        502 => Level502(Option<ShareInfo502>),
    }
}

impl Default for ShareInfoUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `SERVER_INFO_101`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServerInfo101 {
        pub platform_id: u32,
        pub name: Option<WideString>,
        pub version_major: u32,
        pub version_minor: u32,
        pub server_type: u32,
        pub comment: Option<WideString>,
    }
}

ndr_union! {
    /// The arm of `SERVER_INFO` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ServerInfoUnion: u32 {
        101 => Level101(Option<ServerInfo101>),
    }
}

impl Default for ServerInfoUnion {
    fn default() -> Self {
        Self::Level101(None)
    }
}

ndr_struct! {
    /// `TIME_OF_DAY_INFO`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TimeOfDay {
        /// Seconds since 1970-01-01 UTC.
        pub elapsed: u32,
        pub msecs: u32,
        pub hours: u32,
        pub mins: u32,
        pub secs: u32,
        pub hunds: u32,
        /// Minutes west of UTC, or -1 when unknown.
        pub timezone: i32,
        pub tinterval: u32,
        pub day: u32,
        pub month: u32,
        pub year: u32,
        pub weekday: u32,
    }
}

/// A share, from level 1, 2 or 502.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Share {
    pub name: String,
    /// A [`share_type`] with its flags.
    pub share_type: u32,
    pub remark: String,
    /// The local path, current and maximum uses ([`UNLIMITED_USES`] for no limit): levels 2 and 502 only.
    pub path: Option<String>,
    pub current_uses: Option<u32>,
    pub max_uses: Option<u32>,
    /// The self-relative security descriptor, which says who may use the share: level 502 only, and `None` there too if
    /// the server gives none.
    pub security_descriptor: Option<Vec<u8>>,
}

impl Share {
    /// Whether this is an administrative share (`C$`, `ADMIN$`, `IPC$`).
    pub fn is_special(&self) -> bool {
        self.share_type & share_type::SPECIAL != 0
    }

    /// Whether this is a directory, with or without flags: `C$` and `ADMIN$` are too.
    pub fn is_disk(&self) -> bool {
        self.share_type & share_type::MASK == share_type::DISKTREE
    }
}

fn string(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

impl From<ShareInfo1> for Share {
    fn from(s: ShareInfo1) -> Self {
        Self {
            name: string(s.netname),
            share_type: s.share_type,
            remark: string(s.remark),
            ..Self::default()
        }
    }
}

impl From<ShareInfo2> for Share {
    fn from(s: ShareInfo2) -> Self {
        Self {
            name: string(s.netname),
            share_type: s.share_type,
            remark: string(s.remark),
            path: s.path.map(|p| p.0),
            current_uses: Some(s.current_uses),
            max_uses: Some(s.max_uses),
            security_descriptor: None,
        }
    }
}

impl From<ShareInfo502> for Share {
    fn from(s: ShareInfo502) -> Self {
        Self {
            name: string(s.netname),
            share_type: s.share_type,
            remark: string(s.remark),
            path: s.path.map(|p| p.0),
            current_uses: Some(s.current_uses),
            max_uses: Some(s.max_uses),
            security_descriptor: s.security_descriptor,
        }
    }
}

/// `NetrShareEnum` request at level 1, 2 or 502.
pub fn share_enum_stub(
    syntax: NdrSyntax,
    level: u32,
    max_length: u32,
    resume_handle: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let share_info = match level {
        2 => ShareEnumUnion::Level2(Some(ShareInfo2Container::default())),
        502 => ShareEnumUnion::Level502(Some(ShareInfo502Container::default())),
        _ => ShareEnumUnion::Level1(Some(ShareInfo1Container::default())),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&ShareEnumStruct { level, share_info })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// `NetrShareEnum` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareEnumResponse {
    pub shares: Vec<Share>,
    pub total_entries: u32,
    pub resume_handle: Option<u32>,
    /// `ERROR_MORE_DATA` when more shares follow from `resume_handle`.
    pub error: u32,
}

impl ShareEnumResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let info: ShareEnumStruct = d.read_value()?;
        let total_entries = d.read_value()?;
        let resume_handle = d.read_value()?;
        let error = d.read_value()?;
        let shares = match info.share_info {
            ShareEnumUnion::Level1(c) => c
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(Share::from)
                .collect(),
            ShareEnumUnion::Level2(c) => c
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(Share::from)
                .collect(),
            ShareEnumUnion::Level502(c) => c
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(Share::from)
                .collect(),
        };
        Ok(Self {
            shares,
            total_entries,
            resume_handle,
            error,
        })
    }
}

/// `NetrShareGetInfo` request at level 1, 2 or 502.
pub fn share_get_info_stub(syntax: NdrSyntax, name: &str, level: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&WideString::from(name))?;
    e.write_value(&level)?;
    Ok(e.into_inner())
}

/// `NetrShareGetInfo` response: the share, if the server returned one, and the Win32 error.
pub fn share_get_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<Share>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: ShareInfoUnion = d.read_value()?;
    let share = match info {
        ShareInfoUnion::Level1(s) => s.map(Share::from),
        ShareInfoUnion::Level2(s) => s.map(Share::from),
        ShareInfoUnion::Level502(s) => s.map(Share::from),
    };
    Ok((share, d.read_value()?))
}

/// `NetrServerGetInfo` request at level 101.
pub fn server_get_info_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&101u32)?;
    Ok(e.into_inner())
}

/// `NetrServerGetInfo` response.
pub fn server_get_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<ServerInfo101>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let ServerInfoUnion::Level101(info) = d.read_value()?;
    Ok((info, d.read_value()?))
}

/// `NetrRemoteTOD` request.
pub fn remote_tod_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    Ok(e.into_inner())
}

/// `NetrRemoteTOD` response.
pub fn remote_tod_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<TimeOfDay>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

pub const OPNUM_CONNECTION_ENUM: u16 = 8;
pub const OPNUM_SESSION_ENUM: u16 = 12;
pub const OPNUM_FILE_ENUM: u16 = 9;
pub const OPNUM_FILE_CLOSE: u16 = 11;
pub const OPNUM_SESSION_DEL: u16 = 13;
pub const OPNUM_SHARE_ADD: u16 = 14;
pub const OPNUM_SHARE_DEL: u16 = 18;
pub const OPNUM_SHARE_SET_INFO: u16 = 17;

ndr_struct! {
    /// `SESSION_INFO_10`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionInfo10 {
        pub cname: Option<WideString>,
        pub username: Option<WideString>,
        pub time: u32,
        pub idle_time: u32,
    }
}

ndr_struct! {
    /// `SESSION_INFO_502`, which needs administrative rights.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionInfo502 {
        pub cname: Option<WideString>,
        pub username: Option<WideString>,
        pub num_opens: u32,
        pub time: u32,
        pub idle_time: u32,
        pub user_flags: u32,
        pub cltype_name: Option<WideString>,
        pub transport: Option<WideString>,
    }
}

ndr_struct! {
    /// `SESSION_INFO_10_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionInfo10Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<SessionInfo10>>,
    }
}

ndr_struct! {
    /// `SESSION_INFO_502_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionInfo502Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<SessionInfo502>>,
    }
}

ndr_union! {
    /// The arms of `SESSION_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SessionEnumUnion: u32 {
        10 => Level10(Option<SessionInfo10Container>),
        502 => Level502(Option<SessionInfo502Container>),
    }
}

impl Default for SessionEnumUnion {
    fn default() -> Self {
        Self::Level10(None)
    }
}

ndr_struct! {
    /// `SESSION_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionEnumStruct {
        pub level: u32,
        pub session_info: SessionEnumUnion,
    }
}

/// An SMB session on the server, from level 10 or level 502.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    /// The client: its computer name or address (Windows gives SMB2 clients' address bare, as `10.0.0.5`).
    pub client: String,
    /// The user name, without its domain.
    pub user: String,
    /// Seconds since the session started, and since it was last used.
    pub time: u32,
    pub idle_time: u32,
    /// Level 502 only: open files, the client type and the transport (both empty for SMB2 sessions).
    pub num_opens: Option<u32>,
    pub client_type: Option<String>,
    pub transport: Option<String>,
}

impl From<SessionInfo10> for Session {
    fn from(s: SessionInfo10) -> Self {
        Self {
            client: string(s.cname),
            user: string(s.username),
            time: s.time,
            idle_time: s.idle_time,
            ..Self::default()
        }
    }
}

impl From<SessionInfo502> for Session {
    fn from(s: SessionInfo502) -> Self {
        Self {
            client: string(s.cname),
            user: string(s.username),
            time: s.time,
            idle_time: s.idle_time,
            num_opens: Some(s.num_opens),
            client_type: s.cltype_name.map(|s| s.0),
            transport: s.transport.map(|s| s.0),
        }
    }
}

/// `NetrSessionEnum` request at level 10 or 502, for every session (or those of `client` or `user`).
pub fn session_enum_stub(
    syntax: NdrSyntax,
    client: Option<&str>,
    user: Option<&str>,
    level: u32,
    max_length: u32,
    resume_handle: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let session_info = match level {
        502 => SessionEnumUnion::Level502(Some(SessionInfo502Container::default())),
        _ => SessionEnumUnion::Level10(Some(SessionInfo10Container::default())),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&client.map(WideString::from))?;
    e.write_value(&user.map(WideString::from))?;
    e.write_value(&SessionEnumStruct { level, session_info })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// The response of an enumeration: the entries, the total, the resume handle and the Win32 error
/// (`ERROR_MORE_DATA` when more entries follow from the resume handle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumResponse<T> {
    pub entries: Vec<T>,
    pub total_entries: u32,
    pub resume_handle: Option<u32>,
    pub error: u32,
}

fn entries<C, I, T: From<I>>(container: Option<C>, buffer: impl FnOnce(C) -> Option<Vec<I>>) -> Vec<T> {
    container
        .and_then(buffer)
        .unwrap_or_default()
        .into_iter()
        .map(T::from)
        .collect()
}

/// `NetrSessionEnum` response.
pub fn session_enum_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<EnumResponse<Session>> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: SessionEnumStruct = d.read_value()?;
    let entries = match info.session_info {
        SessionEnumUnion::Level10(c) => entries(c, |c| c.buffer),
        SessionEnumUnion::Level502(c) => entries(c, |c| c.buffer),
    };
    Ok(EnumResponse {
        entries,
        total_entries: d.read_value()?,
        resume_handle: d.read_value()?,
        error: d.read_value()?,
    })
}

ndr_struct! {
    /// `CONNECTION_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ConnectionInfo1 {
        pub id: u32,
        /// A [`share_type`].
        pub connection_type: u32,
        pub num_opens: u32,
        pub num_users: u32,
        /// Seconds since the connection was made.
        pub time: u32,
        pub username: Option<WideString>,
        /// The share, or the client when the qualifier names a share.
        pub netname: Option<WideString>,
    }
}

ndr_struct! {
    /// `CONNECT_INFO_1_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ConnectInfo1Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ConnectionInfo1>>,
    }
}

ndr_union! {
    /// The arm of `CONNECT_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ConnectEnumUnion: u32 {
        1 => Level1(Option<ConnectInfo1Container>),
    }
}

impl Default for ConnectEnumUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `CONNECT_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ConnectEnumStruct {
        pub level: u32,
        pub connect_info: ConnectEnumUnion,
    }
}

/// `NetrConnectionEnum` request at level 1: the tree connections to the share `qualifier`, or those of the
/// client `\\computer`.
pub fn connection_enum_stub(
    syntax: NdrSyntax,
    qualifier: &str,
    max_length: u32,
    resume_handle: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&Some(WideString::from(qualifier)))?;
    e.write_value(&ConnectEnumStruct {
        level: 1,
        connect_info: ConnectEnumUnion::Level1(Some(ConnectInfo1Container::default())),
    })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// `NetrConnectionEnum` response.
pub fn connection_enum_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<EnumResponse<ConnectionInfo1>> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: ConnectEnumStruct = d.read_value()?;
    let ConnectEnumUnion::Level1(c) = info.connect_info;
    Ok(EnumResponse {
        entries: entries(c, |c| c.buffer),
        total_entries: d.read_value()?,
        resume_handle: d.read_value()?,
        error: d.read_value()?,
    })
}

/// `fi3_permissions` bits.
pub mod file_permissions {
    pub const READ: u32 = 0x01;
    pub const WRITE: u32 = 0x02;
    pub const CREATE: u32 = 0x04;
}

ndr_struct! {
    /// `FILE_INFO_3`: an open file, device or pipe.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FileInfo3 {
        pub id: u32,
        /// [`file_permissions`] bits.
        pub permissions: u32,
        pub num_locks: u32,
        /// The local path, or `\name` for a pipe opened over SMB2.
        pub pathname: Option<WideString>,
        pub username: Option<WideString>,
    }
}

ndr_struct! {
    /// `FILE_INFO_3_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FileInfo3Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<FileInfo3>>,
    }
}

ndr_union! {
    /// The arm of `FILE_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FileEnumUnion: u32 {
        3 => Level3(Option<FileInfo3Container>),
    }
}

impl Default for FileEnumUnion {
    fn default() -> Self {
        Self::Level3(None)
    }
}

ndr_struct! {
    /// `FILE_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FileEnumStruct {
        pub level: u32,
        pub file_info: FileEnumUnion,
    }
}

/// `NetrFileEnum` request at level 3: the open files under `base_path` and of `user`, when given.
pub fn file_enum_stub(
    syntax: NdrSyntax,
    base_path: Option<&str>,
    user: Option<&str>,
    max_length: u32,
    resume_handle: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&base_path.map(WideString::from))?;
    e.write_value(&user.map(WideString::from))?;
    e.write_value(&FileEnumStruct {
        level: 3,
        file_info: FileEnumUnion::Level3(Some(FileInfo3Container::default())),
    })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// `NetrFileEnum` response.
pub fn file_enum_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<EnumResponse<FileInfo3>> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: FileEnumStruct = d.read_value()?;
    let FileEnumUnion::Level3(c) = info.file_info;
    Ok(EnumResponse {
        entries: entries(c, |c| c.buffer),
        total_entries: d.read_value()?,
        resume_handle: d.read_value()?,
        error: d.read_value()?,
    })
}

/// `NetrShareAdd` request at level 2: a disk share of the local `path`, with no user limit.
pub fn share_add_stub(syntax: NdrSyntax, name: &str, path: &str, remark: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&2u32)?;
    e.write_value(&ShareInfoUnion::Level2(Some(ShareInfo2 {
        netname: Some(WideString::from(name)),
        share_type: share_type::DISKTREE,
        remark: Some(WideString::from(remark)),
        permissions: 0,
        max_uses: UNLIMITED_USES,
        current_uses: 0,
        path: Some(WideString::from(path)),
        passwd: None,
    })))?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// A directory of the server to share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NewShare<'a> {
    pub name: &'a str,
    /// The local path of the directory, which must exist.
    pub path: &'a str,
    pub remark: &'a str,
    /// How many users may connect at once; `None` for no limit.
    pub max_uses: Option<u32>,
    /// Who may use the share, as a self-relative security descriptor; `None` for the default of the server.
    pub security_descriptor: Option<&'a [u8]>,
}

fn length(bytes: &[u8]) -> EncodeResult<u32> {
    u32::try_from(bytes.len())
        .map_err(|_| EncodeError::invalid_field("SecurityDescriptor", "length", "above 32 bits".to_owned()))
}

/// `NetrShareAdd` request at level 502.
pub fn share_add_502_stub(syntax: NdrSyntax, share: &NewShare<'_>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&502u32)?;
    e.write_value(&ShareInfoUnion::Level502(Some(ShareInfo502 {
        netname: Some(WideString::from(share.name)),
        share_type: share_type::DISKTREE,
        remark: Some(WideString::from(share.remark)),
        permissions: 0,
        max_uses: share.max_uses.unwrap_or(UNLIMITED_USES),
        current_uses: 0,
        path: Some(WideString::from(share.path)),
        passwd: None,
        security_descriptor_length: length(share.security_descriptor.unwrap_or_default())?,
        security_descriptor: share.security_descriptor.map(<[u8]>::to_vec),
    })))?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// `NetrShareAdd` response: the index of the invalid parameter, if any, and the Win32 error.
pub fn share_add_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<u32>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `NetrShareDel` request.
pub fn share_del_stub(syntax: NdrSyntax, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&WideString::from(name))?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `NetrFileClose` request.
pub fn file_close_stub(syntax: NdrSyntax, id: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&id)?;
    Ok(e.into_inner())
}

/// `NetrSessionDel` request: the sessions of the `client` (`\\name`) and of `user`, when given.
pub fn session_del_stub(syntax: NdrSyntax, client: Option<&str>, user: Option<&str>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&client.map(WideString::from))?;
    e.write_value(&user.map(WideString::from))?;
    Ok(e.into_inner())
}

/// The response of a method that returns only a Win32 error (`NetrShareDel`, `NetrFileClose`, `NetrSessionDel`).
pub fn error_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

ndr_struct! {
    /// `SHARE_INFO_1004`: a share's remark.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1004 {
        pub remark: Option<WideString>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_1006`: how many users may connect at once.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1006 {
        pub max_uses: u32,
    }
}

ndr_struct! {
    /// `SHARE_INFO_1501_I`: who may use a share.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1501 {
        /// `shi1501_reserved`: the length of the security descriptor.
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
    }
}

ndr_union! {
    /// The arms of `SHARE_INFO` this crate writes with `NetrShareSetInfo`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ShareInfoUpdate: u32 {
        1004 => Remark(Option<ShareInfo1004>),
        1006 => MaxUses(Option<ShareInfo1006>),
        1501 => Security(Option<ShareInfo1501>),
    }
}

impl Default for ShareInfoUpdate {
    fn default() -> Self {
        Self::Remark(None)
    }
}

/// `NetrShareSetInfo` request at level 1004: the share's new remark.
pub fn share_set_remark_stub(syntax: NdrSyntax, name: &str, remark: &str) -> EncodeResult<Vec<u8>> {
    let update = ShareInfoUpdate::Remark(Some(ShareInfo1004 {
        remark: Some(WideString::from(remark)),
    }));
    share_set_info_stub(syntax, name, 1004, &update)
}

/// `NetrShareSetInfo` request at level 1006: how many users may connect at once, [`UNLIMITED_USES`] for no limit.
pub fn share_set_max_uses_stub(syntax: NdrSyntax, name: &str, max_uses: u32) -> EncodeResult<Vec<u8>> {
    let update = ShareInfoUpdate::MaxUses(Some(ShareInfo1006 { max_uses }));
    share_set_info_stub(syntax, name, 1006, &update)
}

/// `NetrShareSetInfo` request at level 1501: the share's new security descriptor, self-relative.
pub fn share_set_security_stub(syntax: NdrSyntax, name: &str, descriptor: &[u8]) -> EncodeResult<Vec<u8>> {
    let update = ShareInfoUpdate::Security(Some(ShareInfo1501 {
        security_descriptor_length: length(descriptor)?,
        security_descriptor: Some(descriptor.to_vec()),
    }));
    share_set_info_stub(syntax, name, 1501, &update)
}

fn share_set_info_stub(syntax: NdrSyntax, name: &str, level: u32, update: &ShareInfoUpdate) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&WideString::from(name))?;
    e.write_value(&level)?;
    e.write_value(update)?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}
