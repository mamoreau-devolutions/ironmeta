//! The stubs of the three shutdown interfaces ([MS-RSP] 3.1.4, 3.2.4, 3.3.4).

use ironmsrpc_core::{DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrDecoder, NdrEncoder, NdrSyntax, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

/// `WindowsShutdown` v1.0, on a dynamic TCP endpoint.
pub const WINDOWS_SHUTDOWN: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xD95A_FE70,
        0xA6D5,
        0x4259,
        [0x82, 0x2E, 0x2C, 0x84, 0xDA, 0x1D, 0xDB, 0x0D],
    ),
    1,
    0,
);
/// The object UUID that Windows registers the endpoints of [`WINDOWS_SHUTDOWN`] with.
pub const WINDOWS_SHUTDOWN_OBJECT: Uuid = Uuid::new(
    0x7652_94BA,
    0x60BC,
    0x48B8,
    [0x92, 0xE9, 0x89, 0xFD, 0x77, 0x76, 0x9D, 0x91],
);
/// `InitShutdown` v1.0, on the named pipe [`INIT_SHUTDOWN_PIPE`].
pub const INIT_SHUTDOWN: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x894D_E0C0,
        0x0D55,
        0x11D3,
        [0xA3, 0x22, 0x00, 0xC0, 0x4F, 0xA3, 0x21, 0xA1],
    ),
    1,
    0,
);
pub const INIT_SHUTDOWN_PIPE: &str = "InitShutdown";
/// `winreg` v1.0, on the named pipe [`REGISTRY_SHUTDOWN_PIPE`]: the shutdown operations of the remote registry, for
/// Windows XP, Windows Server 2003 and what came before.
pub const REGISTRY_SHUTDOWN: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x338C_D001,
        0x2244,
        0x31F1,
        [0xAA, 0xAA, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03],
    ),
    1,
    0,
);
pub const REGISTRY_SHUTDOWN_PIPE: &str = "winreg";

/// Of [`WINDOWS_SHUTDOWN`].
pub const OPNUM_WSDR_INITIATE_SHUTDOWN: u16 = 0;
/// Of [`WINDOWS_SHUTDOWN`].
pub const OPNUM_WSDR_ABORT_SHUTDOWN: u16 = 1;
/// Of [`INIT_SHUTDOWN`].
pub const OPNUM_BASE_ABORT_SHUTDOWN: u16 = 1;
/// Of [`INIT_SHUTDOWN`].
pub const OPNUM_BASE_INITIATE_SHUTDOWN_EX: u16 = 2;
/// Of [`REGISTRY_SHUTDOWN`].
pub const OPNUM_BASE_ABORT_SYSTEM_SHUTDOWN: u16 = 25;
/// Of [`REGISTRY_SHUTDOWN`].
pub const OPNUM_BASE_INITIATE_SYSTEM_SHUTDOWN_EX: u16 = 30;

/// `SHUTDOWN_*`: the flags of `WsdrInitiateShutdown`.
pub mod flags {
    /// Close the applications without asking.
    pub const FORCE_OTHERS: u32 = 0x01;
    /// Not with [`POWER_OFF`] or [`NO_REBOOT`].
    pub const RESTART: u32 = 0x04;
    pub const POWER_OFF: u32 = 0x08;
    /// Shut down, but leave the power on.
    pub const NO_REBOOT: u32 = 0x10;
    /// Do not wait for the delay of a shutdown already in progress.
    pub const GRACE_OVERRIDE: u32 = 0x20;
    /// Install the pending updates first.
    pub const INSTALL_UPDATES: u32 = 0x40;
    /// Restart, then start again the applications that registered for it.
    pub const RESTART_APPS: u32 = 0x80;
}

/// `SHTDN_REASON_*` ([MS-RSP] 2.3): one major reason, one minor reason and the flags.
pub mod reason {
    pub const MAJOR_OTHER: u32 = 0;
    pub const MAJOR_HARDWARE: u32 = 0x0001_0000;
    pub const MAJOR_OPERATING_SYSTEM: u32 = 0x0002_0000;
    pub const MAJOR_SOFTWARE: u32 = 0x0003_0000;
    pub const MAJOR_APPLICATION: u32 = 0x0004_0000;
    pub const MAJOR_SYSTEM: u32 = 0x0005_0000;
    pub const MAJOR_POWER: u32 = 0x0006_0000;
    pub const MAJOR_LEGACY_API: u32 = 0x0007_0000;
    pub const MINOR_OTHER: u32 = 0;
    pub const MINOR_MAINTENANCE: u32 = 0x01;
    pub const MINOR_INSTALLATION: u32 = 0x02;
    pub const MINOR_UPGRADE: u32 = 0x03;
    pub const MINOR_RECONFIGURATION: u32 = 0x04;
    pub const MINOR_HUNG: u32 = 0x05;
    pub const MINOR_UNSTABLE: u32 = 0x06;
    pub const MINOR_SERVICE_PACK: u32 = 0x10;
    pub const MINOR_HOTFIX: u32 = 0x11;
    pub const MINOR_SECURITY_FIX: u32 = 0x12;
    pub const MINOR_SECURITY: u32 = 0x13;
    pub const USER_DEFINED: u32 = 0x4000_0000;
    pub const PLANNED: u32 = 0x8000_0000;
}

/// The Win32 errors that the methods commonly return.
pub mod error {
    /// The caller may not shut the computer down (the named pipes).
    pub const ACCESS_DENIED: u32 = 5;
    /// No user is logged on (some versions of Windows).
    pub const NOT_READY: u32 = 21;
    /// The caller may not shut the computer down (`WindowsShutdown`).
    pub const BAD_NETPATH: u32 = 53;
    pub const SHUTDOWN_IN_PROGRESS: u32 = 1115;
    pub const NO_SHUTDOWN_IN_PROGRESS: u32 = 1116;
    /// Other users are logged on, and the applications are not forced to close.
    pub const SHUTDOWN_USERS_LOGGED_ON: u32 = 1191;
}

ndr_struct! {
    /// `REG_UNICODE_STRING` ([MS-RSP] 2.2.2) as Windows sends it: the maximum length has room for a terminator, which
    /// the length does not count and which is not transmitted.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RegUnicodeString {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: Option<ConformantVaryingArray<u16>>,
    }
}

impl RegUnicodeString {
    pub fn new(text: &str) -> EncodeResult<Self> {
        let items: Vec<u16> = text.encode_utf16().collect();
        let too_long = |_| EncodeError::invalid_field("REG_UNICODE_STRING", "MaximumLength", "the string is too long");
        Ok(Self {
            length: u16::try_from(items.len() * 2).map_err(too_long)?,
            maximum_length: u16::try_from((items.len() + 1) * 2).map_err(too_long)?,
            buffer: Some(ConformantVaryingArray {
                max_count: items.len() + 1,
                offset: 0,
                items,
            }),
        })
    }

    pub fn to_string_lossy(&self) -> String {
        let units = self.buffer.as_ref().map_or(&[][..], |b| &b.items);
        String::from_utf16_lossy(units.get(..usize::from(self.length / 2)).unwrap_or(units))
    }
}

fn string(text: Option<&str>) -> EncodeResult<Option<RegUnicodeString>> {
    text.map(RegUnicodeString::new).transpose()
}

/// How to shut a computer down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShutdownOptions<'a> {
    /// What to tell the users until then.
    pub message: Option<&'a str>,
    /// How many seconds to wait first, while the shutdown can be aborted: with 0, it starts at once.
    pub delay: u32,
    /// Close the applications without asking, which loses the changes that are not saved. Without it, a computer may
    /// refuse while users are logged on ([`error::SHUTDOWN_USERS_LOGGED_ON`]).
    pub force_apps_closed: bool,
    /// Start the computer again, rather than turn it off.
    pub restart: bool,
    /// [`reason`] bits, for the event log of the computer.
    pub reason: u32,
}

/// `WsdrInitiateShutdown` request. `flags` are [`flags`] bits, and `client_hint` is the program that the computer logs
/// as asking for it.
pub fn wsdr_initiate_shutdown_stub(
    syntax: NdrSyntax,
    message: Option<&str>,
    grace_period: u32,
    flags: u32,
    reason: u32,
    client_hint: Option<&str>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&string(message)?)?;
    e.write_value(&grace_period)?;
    e.write_value(&flags)?;
    e.write_value(&reason)?;
    e.write_value(&string(client_hint)?)?;
    Ok(e.into_inner())
}

/// `WsdrAbortShutdown` request.
pub fn wsdr_abort_shutdown_stub(syntax: NdrSyntax, client_hint: Option<&str>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&string(client_hint)?)?;
    Ok(e.into_inner())
}

/// `BaseInitiateShutdownEx` and `BaseInitiateSystemShutdownEx` request, without a server name.
pub fn base_initiate_shutdown_ex_stub(syntax: NdrSyntax, options: &ShutdownOptions<'_>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<u16>)?;
    e.write_value(&string(options.message)?)?;
    e.write_value(&options.delay)?;
    e.write_value(&options.force_apps_closed)?;
    e.write_value(&options.restart)?;
    e.write_value(&options.reason)?;
    Ok(e.into_inner())
}

/// `BaseAbortShutdown` and `BaseAbortSystemShutdown` request, without a server name.
pub fn base_abort_shutdown_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<u16>)?;
    Ok(e.into_inner())
}

/// The Win32 status, which is all that every method returns.
pub fn status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    NdrDecoder::new(syntax, stub).read_value()
}
