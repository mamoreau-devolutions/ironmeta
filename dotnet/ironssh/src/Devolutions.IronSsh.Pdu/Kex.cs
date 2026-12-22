using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>Names listed among the key exchange algorithms that are not algorithms.</summary>
public static class KexPseudoAlgorithm
{
    /// <summary>A client's request for <see cref="ExtInfo"/> (RFC 8308 section 2.1).</summary>
    public const string ExtInfoClient = "ext-info-c";

    /// <summary>A server's request for <see cref="ExtInfo"/>.</summary>
    public const string ExtInfoServer = "ext-info-s";

    /// <summary>OpenSSH's strict key exchange, the countermeasure to Terrapin, on the client side.</summary>
    public const string StrictClient = "kex-strict-c-v00@openssh.com";

    /// <summary>OpenSSH's strict key exchange on the server side.</summary>
    public const string StrictServer = "kex-strict-s-v00@openssh.com";
}

/// <summary>
/// <c>SSH_MSG_KEXINIT</c>: the algorithms a side supports, in order of preference. The exchange hash covers both payloads
/// exactly as sent: keep the peer's bytes rather than encoding this again.
/// </summary>
public sealed record KexInit : Message
{
    public const int CookieLength = 16;

    /// <summary>16 random bytes.</summary>
    public byte[] Cookie { get; init; } = new byte[CookieLength];

    public NameList KexAlgorithms { get; init; } = [];

    public NameList ServerHostKeyAlgorithms { get; init; } = [];

    public NameList EncryptionClientToServer { get; init; } = [];

    public NameList EncryptionServerToClient { get; init; } = [];

    public NameList MacClientToServer { get; init; } = [];

    public NameList MacServerToClient { get; init; } = [];

    public NameList CompressionClientToServer { get; init; } = [];

    public NameList CompressionServerToClient { get; init; } = [];

    public NameList LanguagesClientToServer { get; init; } = [];

    public NameList LanguagesServerToClient { get; init; } = [];

    /// <summary>Whether a guessed key exchange packet follows.</summary>
    public bool FirstKexPacketFollows { get; init; }

    /// <summary>Reserved, 0.</summary>
    public uint Reserved { get; init; }

    public override byte Number => MessageNumber.KexInit;

    internal static KexInit Read(ref WireReader reader) => new()
    {
        Cookie = reader.ReadBytes(CookieLength).ToArray(),
        KexAlgorithms = reader.ReadNameList(),
        ServerHostKeyAlgorithms = reader.ReadNameList(),
        EncryptionClientToServer = reader.ReadNameList(),
        EncryptionServerToClient = reader.ReadNameList(),
        MacClientToServer = reader.ReadNameList(),
        MacServerToClient = reader.ReadNameList(),
        CompressionClientToServer = reader.ReadNameList(),
        CompressionServerToClient = reader.ReadNameList(),
        LanguagesClientToServer = reader.ReadNameList(),
        LanguagesServerToClient = reader.ReadNameList(),
        FirstKexPacketFollows = reader.ReadSshBoolean(),
        Reserved = reader.ReadUInt32BigEndian(),
    };

    private protected override void WriteFields(WireWriter writer)
    {
        if (Cookie.Length != CookieLength)
        {
            throw new InvalidOperationException("the KEXINIT cookie is 16 bytes");
        }

        writer.WriteBytes(Cookie);
        writer.WriteNameList(KexAlgorithms);
        writer.WriteNameList(ServerHostKeyAlgorithms);
        writer.WriteNameList(EncryptionClientToServer);
        writer.WriteNameList(EncryptionServerToClient);
        writer.WriteNameList(MacClientToServer);
        writer.WriteNameList(MacServerToClient);
        writer.WriteNameList(CompressionClientToServer);
        writer.WriteNameList(CompressionServerToClient);
        writer.WriteNameList(LanguagesClientToServer);
        writer.WriteNameList(LanguagesServerToClient);
        writer.WriteSshBoolean(FirstKexPacketFollows);
        writer.WriteUInt32BigEndian(Reserved);
    }
}

/// <summary><c>SSH_MSG_NEWKEYS</c>.</summary>
public sealed record NewKeys : Message
{
    public override byte Number => MessageNumber.NewKeys;
}

/// <summary><c>SSH_MSG_KEXDH_INIT</c> (finite field Diffie-Hellman, RFC 4253 section 8).</summary>
/// <param name="E">The client's public value.</param>
public sealed record KexDhInit(Mpint E) : Message
{
    public override byte Number => MessageNumber.KexDhInit;

    public static new KexDhInit Decode(ReadOnlySpan<byte> payload) =>
        DecodeAs(payload, MessageNumber.KexDhInit, static (ref WireReader r) => new KexDhInit(r.ReadMpint()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteMpint(E);
}

/// <summary><c>SSH_MSG_KEXDH_REPLY</c>.</summary>
/// <param name="HostKey">The server's public host key, <c>K_S</c>.</param>
/// <param name="F">The server's public value.</param>
/// <param name="Signature">The signature of the exchange hash.</param>
public sealed record KexDhReply(byte[] HostKey, Mpint F, byte[] Signature) : Message
{
    public override byte Number => MessageNumber.KexDhReply;

    public static new KexDhReply Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexDhReply,
        static (ref WireReader r) =>
            new KexDhReply(r.ReadSshBytes().ToArray(), r.ReadMpint(), r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshBytes(HostKey);
        writer.WriteMpint(F);
        writer.WriteSshBytes(Signature);
    }
}

/// <summary>
/// <c>SSH_MSG_KEX_ECDH_INIT</c> (RFC 5656 section 4), also the layout of curve25519 (RFC 8731) and of the post-quantum
/// hybrid methods (<c>SSH_MSG_KEX_HYBRID_INIT</c>).
/// </summary>
/// <param name="ClientPublicKey">The client's ephemeral public key: <c>Q_C</c>, or <c>C_INIT</c> for the hybrids.</param>
public sealed record KexEcdhInit(byte[] ClientPublicKey) : Message
{
    public override byte Number => MessageNumber.KexEcdhInit;

    public static new KexEcdhInit Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexEcdhInit,
        static (ref WireReader r) => new KexEcdhInit(r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(ClientPublicKey);
}

/// <summary><c>SSH_MSG_KEX_ECDH_REPLY</c> and <c>SSH_MSG_KEX_HYBRID_REPLY</c>.</summary>
/// <param name="HostKey">The server's public host key, <c>K_S</c>.</param>
/// <param name="ServerPublicKey">The server's ephemeral public key: <c>Q_S</c>, or <c>S_REPLY</c> for the hybrids.</param>
/// <param name="Signature">The signature of the exchange hash.</param>
public sealed record KexEcdhReply(byte[] HostKey, byte[] ServerPublicKey, byte[] Signature) : Message
{
    public override byte Number => MessageNumber.KexEcdhReply;

    public static new KexEcdhReply Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexEcdhReply,
        static (ref WireReader r) => new KexEcdhReply(
            r.ReadSshBytes().ToArray(),
            r.ReadSshBytes().ToArray(),
            r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshBytes(HostKey);
        writer.WriteSshBytes(ServerPublicKey);
        writer.WriteSshBytes(Signature);
    }
}

/// <summary><c>SSH_MSG_KEY_DH_GEX_REQUEST</c> (RFC 4419 section 3): the sizes of the group, in bits.</summary>
/// <param name="Min">The smallest that the client accepts.</param>
/// <param name="Preferred">The size it would like.</param>
/// <param name="Max">The largest it accepts.</param>
public sealed record KexDhGexRequest(uint Min, uint Preferred, uint Max) : Message
{
    public override byte Number => MessageNumber.KexDhGexRequest;

    public static new KexDhGexRequest Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexDhGexRequest,
        static (ref WireReader r) =>
            new KexDhGexRequest(r.ReadUInt32BigEndian(), r.ReadUInt32BigEndian(), r.ReadUInt32BigEndian()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(Min);
        writer.WriteUInt32BigEndian(Preferred);
        writer.WriteUInt32BigEndian(Max);
    }
}

/// <summary><c>SSH_MSG_KEX_DH_GEX_GROUP</c>.</summary>
/// <param name="Prime">The safe prime, <c>p</c>.</param>
/// <param name="Generator">The generator, <c>g</c>.</param>
public sealed record KexDhGexGroup(Mpint Prime, Mpint Generator) : Message
{
    public override byte Number => MessageNumber.KexDhGexGroup;

    public static new KexDhGexGroup Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexDhGexGroup,
        static (ref WireReader r) => new KexDhGexGroup(r.ReadMpint(), r.ReadMpint()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteMpint(Prime);
        writer.WriteMpint(Generator);
    }
}

/// <summary><c>SSH_MSG_KEX_DH_GEX_INIT</c>.</summary>
/// <param name="E">The content of the <c>mpint</c> of the client's public value.</param>
public sealed record KexDhGexInit(byte[] E) : Message
{
    public override byte Number => MessageNumber.KexDhGexInit;

    public static new KexDhGexInit Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexDhGexInit,
        static (ref WireReader r) => new KexDhGexInit(r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(E);
}

/// <summary><c>SSH_MSG_KEX_DH_GEX_REPLY</c>.</summary>
/// <param name="HostKey">The server's public host key, <c>K_S</c>.</param>
/// <param name="F">The content of the <c>mpint</c> of the server's public value.</param>
/// <param name="Signature">The signature of the exchange hash.</param>
public sealed record KexDhGexReply(byte[] HostKey, byte[] F, byte[] Signature) : Message
{
    public override byte Number => MessageNumber.KexDhGexReply;

    public static new KexDhGexReply Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.KexDhGexReply,
        static (ref WireReader r) => new KexDhGexReply(
            r.ReadSshBytes().ToArray(), r.ReadSshBytes().ToArray(), r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshBytes(HostKey);
        writer.WriteSshBytes(F);
        writer.WriteSshBytes(Signature);
    }
}
