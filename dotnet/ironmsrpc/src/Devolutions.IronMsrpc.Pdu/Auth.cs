namespace Devolutions.IronMsrpc.Pdu;

/// <summary><c>auth_type</c>: the security provider (MS-RPCE 2.2.1.1.7).</summary>
public enum AuthType : byte
{
    None = 0x00,

    /// <summary>SPNEGO (Kerberos or NTLM).</summary>
    GssNegotiate = 0x09,

    /// <summary>NTLM.</summary>
    WinNt = 0x0A,
    GssSchannel = 0x0E,
    GssKerberos = 0x10,

    /// <summary>Netlogon secure channel (MS-NRPC).</summary>
    Netlogon = 0x44,
    Default = 0xFF,
}

/// <summary><c>auth_level</c> (MS-RPCE 2.2.1.1.8), in increasing order of protection.</summary>
public enum AuthLevel : byte
{
    Default = 0x00,
    None = 0x01,
    Connect = 0x02,
    Call = 0x03,
    Packet = 0x04,
    PacketIntegrity = 0x05,
    PacketPrivacy = 0x06,
}

/// <summary>
/// The authentication part of a PDU: the <c>sec_trailer</c> and the token that follows it (C706 13.2.6.1, MS-RPCE
/// 2.2.2.11). It starts at offset <c>frag_length - auth_length - 8</c>. The <see cref="PadLength"/> padding octets in front
/// of it align it to 16 bytes from the start of the stub data. In request, response and fault PDUs those octets are part of
/// the stub data (they are protected along with it); in the other PDUs the encoder writes them as zeros and the decoder
/// skips them.
/// </summary>
public sealed class AuthVerifier
{
    public AuthType AuthType { get; init; }

    public AuthLevel AuthLevel { get; init; }

    /// <summary><c>auth_pad_length</c>.</summary>
    public byte PadLength { get; init; }

    /// <summary><c>auth_context_id</c>: the security context, when several share the connection.</summary>
    public uint ContextId { get; init; }

    /// <summary>The token of the security provider (<c>auth_length</c> bytes).</summary>
    public byte[] Token { get; init; } = [];

    /// <summary>
    /// The number of padding octets that align the <c>sec_trailer</c> after <paramref name="stubLength"/> bytes of stub
    /// data.
    /// </summary>
    public static byte PadLengthFor(int stubLength) => (byte)(-stubLength & (PduHeader.AuthPadAlignment - 1));
}
