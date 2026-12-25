using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// The operations of <c>logon</c> that open a secure channel (MS-NRPC 3.5.4.4), and that check a login over it
/// (3.5.4.5.1). The statuses are <c>NTSTATUS</c> values.
/// </summary>
internal static class SecureChannelService
{
    public const uint AccessDenied = 0xC000_0022;
    public const uint InvalidLevel = 0xC000_0148;
    public const uint NoTrustAccount = 0xC000_018B;
    public const uint DowngradeDetected = 0xC000_0388;

    private static readonly NdrType<byte[]> Credential = FixedBytes(NetlogonCryptography.CredentialSize);

    /// <summary><c>NetrServerReqChallenge</c>.</summary>
    public static readonly RpcOperation<
        (string? Server, string Computer, byte[] Challenge), (byte[] Challenge, uint Status)> RequestChallenge = new(
        NetlogonService.Interface,
        4,
        "NetrServerReqChallenge",
        Parameters(Unique(WideString), WideString, Credential),
        Parameters(Credential, U32));

    /// <summary><c>NetrServerAuthenticate3</c>.</summary>
    public static readonly RpcOperation<
        (string? Server, string Account, ushort Type, string Computer, byte[] Credential, uint Flags),
        (byte[] Credential, uint Flags, uint AccountRid, uint Status)> Authenticate = new(
        NetlogonService.Interface,
        26,
        "NetrServerAuthenticate3",
        Parameters(Unique(WideString), WideString, Enum16, WideString, Credential, U32),
        Parameters(Credential, U32, U32, U32));

    /// <summary><c>NetrLogonGetCapabilities</c>.</summary>
    public static readonly RpcOperation<
        (string Server, string? Computer, NetlogonAuthenticator Authenticator, NetlogonAuthenticator Return, uint Level),
        (NetlogonAuthenticator Return, NetlogonCapabilities Capabilities, uint Status)> GetCapabilities = new(
        NetlogonService.Interface,
        21,
        "NetrLogonGetCapabilities",
        Parameters(WideString, Unique(WideString), NetlogonAuthenticator.Ndr, NetlogonAuthenticator.Ndr, U32),
        Parameters(NetlogonAuthenticator.Ndr, NetlogonCapabilities.Ndr, U32));

    /// <summary><c>NetrLogonSamLogonEx</c>.</summary>
    public static readonly RpcOperation<
        (string? Server, string? Computer, ushort Level, LogonLevel Logon, ushort ValidationLevel, uint Flags),
        (LogonValidationBuffer Validation, byte IsAuthoritative, uint Flags, uint Status)> LogOn = new(
        NetlogonService.Interface,
        39,
        "NetrLogonSamLogonEx",
        Parameters(Unique(WideString), Unique(WideString), Enum16, LogonLevel.Ndr, Enum16, U32),
        Parameters(LogonValidationBuffer.Ndr, U8, U32, U32));
}
