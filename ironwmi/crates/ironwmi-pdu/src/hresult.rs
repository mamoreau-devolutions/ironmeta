//! `HRESULT`s for failures that did not come with one, as Windows' own client gives them.

use std::io;

/// `HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE)`: the server cannot be reached, or refuses the connection.
pub const SERVER_UNAVAILABLE: u32 = 0x8007_06BA;
/// `HRESULT_FROM_WIN32(RPC_S_CALL_FAILED)`: the connection was lost.
pub const CALL_FAILED: u32 = 0x8007_06BE;
/// `HRESULT_FROM_WIN32(RPC_S_PROTOCOL_ERROR)`.
pub const PROTOCOL_ERROR: u32 = 0x8007_06C0;
/// `HRESULT_FROM_WIN32(EPT_S_NOT_REGISTERED)`: the server has no endpoint for the interface.
pub const ENDPOINT_NOT_REGISTERED: u32 = 0x8007_06D9;
/// `HRESULT_FROM_WIN32(RPC_S_UNKNOWN_IF)`: the server does not have the interface.
pub const UNKNOWN_INTERFACE: u32 = 0x8007_06B5;
/// `HRESULT_FROM_WIN32(RPC_X_BAD_STUB_DATA)`: a message cannot be decoded.
pub const BAD_STUB_DATA: u32 = 0x8007_06F7;
/// `E_ACCESSDENIED`: also for a wrong user name or password, as in Windows.
pub const ACCESS_DENIED: u32 = 0x8007_0005;
/// `HRESULT_FROM_WIN32(ERROR_INVALID_DATA)`: the server answered something else than what it should.
pub const INVALID_DATA: u32 = 0x8007_000D;
/// `E_INVALIDARG`.
pub const INVALID_ARGUMENT: u32 = 0x8007_0057;
/// `HRESULT_FROM_WIN32(ERROR_TIMEOUT)`: the server did not answer a request in time.
pub const TIMEOUT: u32 = 0x8007_05B4;
/// `SEC_E_CERT_UNKNOWN`: the certificate of the server was refused.
pub const CERTIFICATE_REFUSED: u32 = 0x8009_0327;
/// `E_FAIL`.
pub const FAIL: u32 = 0x8000_4005;

/// `HRESULT_FROM_WIN32`: a Win32 error as an `HRESULT`, and an `HRESULT` as it is.
pub const fn from_win32(code: u32) -> u32 {
    if code == 0 || code > 0xFFFF {
        code
    } else {
        0x8007_0000 | code
    }
}

/// An `HRESULT` as the `MessageId` of Windows' CIM errors: `HRESULT 0x80041010`.
pub fn message_id(hresult: u32) -> String {
    format!("HRESULT {hresult:#010x}")
}

/// The status of an RPC fault: an `HRESULT`, a Win32 error, or an `nca_s_*` code, which Windows gives its callers as the
/// matching Win32 error.
pub const fn from_rpc_status(status: u32) -> u32 {
    from_win32(match status {
        0x1C01_0002 => 1745,               // nca_s_op_rng_error: RPC_S_PROCNUM_OUT_OF_RANGE
        0x1C01_0003 => 1717,               // nca_s_unk_if: RPC_S_UNKNOWN_IF
        0x1C01_0014 => 1723,               // nca_s_server_too_busy: RPC_S_SERVER_TOO_BUSY
        0x1C01_000B | 0x1C00_001C => 1728, // nca_s_proto_error, nca_s_invalid_pres_context_id: RPC_S_PROTOCOL_ERROR
        0x1C01_0017 => 1732,               // nca_s_unsupported_type: RPC_S_UNSUPPORTED_TYPE
        0x1C00_0001 => 1767,               // nca_s_fault_int_div_by_zero: RPC_S_ZERO_DIVIDE
        0x1C00_0002 => 1768,               // nca_s_fault_addr_error: RPC_S_ADDRESS_ERROR
        0x1C00_0006 => 1733,               // nca_s_fault_invalid_tag: RPC_S_INVALID_TAG
        0x1C00_0007 => 1734,               // nca_s_fault_invalid_bound: RPC_S_INVALID_BOUND
        0x1C00_000D => 1818,               // nca_s_fault_cancel: RPC_S_CALL_CANCELLED
        0x1C00_001A => 6,                  // nca_s_fault_context_mismatch: ERROR_INVALID_HANDLE
        0x1C00_001B => 14,                 // nca_s_fault_remote_no_memory: ERROR_OUTOFMEMORY
        0x1C00_001D => 1821,               // nca_s_unsupported_authn_level: RPC_S_UNSUPPORTED_AUTHN_LEVEL
        0x1C00_001F => 1825,               // nca_s_invalid_checksum: RPC_S_SEC_PKG_ERROR
        0x1C00_0000..=0x1C01_FFFF => 1726, // RPC_S_CALL_FAILED
        other => other,
    })
}

/// A failure of the stream: [`CALL_FAILED`] when an open connection was lost, otherwise [`SERVER_UNAVAILABLE`].
pub fn from_io(error: &io::Error) -> u32 {
    match error.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::WriteZero
        | io::ErrorKind::UnexpectedEof => CALL_FAILED,
        io::ErrorKind::InvalidData => INVALID_DATA,
        io::ErrorKind::InvalidInput => INVALID_ARGUMENT,
        _ => SERVER_UNAVAILABLE,
    }
}

/// A status of a security package (`SEC_E_*`): [`ACCESS_DENIED`] when it says that the logon was refused.
pub const fn from_security_status(status: u32) -> u32 {
    match status {
        0x8009_030C..=0x8009_030E => ACCESS_DENIED, // SEC_E_LOGON_DENIED, UNKNOWN_CREDENTIALS, NO_CREDENTIALS
        0 => FAIL,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(from_win32(5), ACCESS_DENIED);
        assert_eq!(from_win32(0x8004_1002), 0x8004_1002);
        assert_eq!(message_id(0x8004_100E), "HRESULT 0x8004100e");
        assert_eq!(from_rpc_status(5), ACCESS_DENIED);
        assert_eq!(from_rpc_status(0x1C01_0003), UNKNOWN_INTERFACE);
        assert_eq!(from_rpc_status(0x1C01_0009), CALL_FAILED);
        assert_eq!(from_rpc_status(0x8001_0108), 0x8001_0108);
        assert_eq!(from_security_status(0x8009_030C), ACCESS_DENIED);
        assert_eq!(from_security_status(0x8009_0311), 0x8009_0311);
        for (kind, code) in [
            (io::ErrorKind::ConnectionRefused, SERVER_UNAVAILABLE),
            (io::ErrorKind::TimedOut, SERVER_UNAVAILABLE),
            (io::ErrorKind::ConnectionReset, CALL_FAILED),
            (io::ErrorKind::UnexpectedEof, CALL_FAILED),
        ] {
            assert_eq!(from_io(&io::Error::from(kind)), code, "{kind}");
        }
    }
}
