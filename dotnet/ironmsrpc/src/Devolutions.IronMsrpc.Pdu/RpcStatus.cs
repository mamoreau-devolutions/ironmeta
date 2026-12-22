namespace Devolutions.IronMsrpc.Pdu;

/// <summary>
/// Fault status codes (<c>nca_s_*</c>, C706 appendix E) and the Win32 errors servers commonly send.
/// </summary>
public static class RpcStatus
{
    /// <summary>The server does not implement the operation number.</summary>
    public const uint NcaSOpRngError = 0x1C01_0002;

    /// <summary>The server does not implement the interface.</summary>
    public const uint NcaSUnkIf = 0x1C01_0003;
    public const uint NcaSWrongBootTime = 0x1C01_0006;
    public const uint NcaSYouCrashed = 0x1C01_0009;
    public const uint NcaSProtoError = 0x1C01_000B;
    public const uint NcaSOutArgsTooBig = 0x1C01_0013;
    public const uint NcaSServerTooBusy = 0x1C01_0014;
    public const uint NcaSUnsupportedType = 0x1C01_0017;
    public const uint NcaSFaultIntDivByZero = 0x1C00_0001;
    public const uint NcaSFaultAddrError = 0x1C00_0002;
    public const uint NcaSFaultInvalidTag = 0x1C00_0006;
    public const uint NcaSFaultInvalidBound = 0x1C00_0007;
    public const uint NcaSFaultCancel = 0x1C00_000D;
    public const uint NcaSFaultIllInst = 0x1C00_000E;
    public const uint NcaSFaultUnspec = 0x1C00_0012;

    /// <summary>The context handle does not name live server state.</summary>
    public const uint NcaSFaultContextMismatch = 0x1C00_001A;
    public const uint NcaSFaultRemoteNoMemory = 0x1C00_001B;
    public const uint NcaSInvalidPresContextId = 0x1C00_001C;
    public const uint NcaSUnsupportedAuthnLevel = 0x1C00_001D;
    public const uint NcaSInvalidChecksum = 0x1C00_001F;

    /// <summary>ERROR_ACCESS_DENIED.</summary>
    public const uint ErrorAccessDenied = 0x0000_0005;

    /// <summary>RPC_S_SERVER_UNAVAILABLE.</summary>
    public const uint RpcSServerUnavailable = 0x0000_06BA;

    /// <summary>RPC_X_BAD_STUB_DATA: the server could not unmarshal the request.</summary>
    public const uint RpcXBadStubData = 0x0000_06F7;

    /// <summary>The name of a status code for messages, or null when it is not known.</summary>
    public static string? Name(uint status) => status switch
    {
        NcaSOpRngError => "nca_s_op_rng_error",
        NcaSUnkIf => "nca_s_unk_if",
        NcaSWrongBootTime => "nca_s_wrong_boot_time",
        NcaSYouCrashed => "nca_s_you_crashed",
        NcaSProtoError => "nca_s_proto_error",
        NcaSOutArgsTooBig => "nca_s_out_args_too_big",
        NcaSServerTooBusy => "nca_s_server_too_busy",
        NcaSUnsupportedType => "nca_s_unsupported_type",
        NcaSFaultIntDivByZero => "nca_s_fault_int_div_by_zero",
        NcaSFaultAddrError => "nca_s_fault_addr_error",
        NcaSFaultInvalidTag => "nca_s_fault_invalid_tag",
        NcaSFaultInvalidBound => "nca_s_fault_invalid_bound",
        NcaSFaultCancel => "nca_s_fault_cancel",
        NcaSFaultIllInst => "nca_s_fault_ill_inst",
        NcaSFaultUnspec => "nca_s_fault_unspec",
        NcaSFaultContextMismatch => "nca_s_fault_context_mismatch",
        NcaSFaultRemoteNoMemory => "nca_s_fault_remote_no_memory",
        NcaSInvalidPresContextId => "nca_s_invalid_pres_context_id",
        NcaSUnsupportedAuthnLevel => "nca_s_unsupported_authn_level",
        NcaSInvalidChecksum => "nca_s_invalid_checksum",
        ErrorAccessDenied => "ERROR_ACCESS_DENIED",
        RpcSServerUnavailable => "RPC_S_SERVER_UNAVAILABLE",
        RpcXBadStubData => "RPC_X_BAD_STUB_DATA",
        _ => null,
    };
}
