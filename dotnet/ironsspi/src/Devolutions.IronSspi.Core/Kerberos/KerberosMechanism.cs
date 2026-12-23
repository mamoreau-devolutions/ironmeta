using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>What the client and the server of Kerberos have in common: all that follows the authentication.</summary>
internal abstract class KerberosMechanism : Mechanism
{
    /// <summary>The type of the checksum that has the flags and the channel binding (RFC 4121 4.1.1).</summary>
    protected const int GssChecksumType = 0x8003;

    /// <summary>Its length: that of the binding, the binding and the flags. A credential may follow.</summary>
    protected const int GssChecksumLength = 24;

    private KerberosProtection? _protection;

    [Flags]
    protected enum GssFlags
    {
        Mutual = 0x2,
        Replay = 0x4,
        Sequence = 0x8,
        Confidentiality = 0x10,
        Integrity = 0x20,
        DceStyle = 0x1000,
    }

    internal override string PackageName => "Kerberos";

    internal override SecuritySizes Sizes => Protection.Sizes;

    /// <summary>The keys and the numbers of the messages, which exist once both sides know them.</summary>
    protected KerberosProtection Protection
    {
        get => _protection ?? throw new InvalidOperationException("the authentication is not complete");
        set => _protection = value;
    }

    internal override byte[] GetSessionKey() => Protection.GetSessionKey();

    internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix) =>
        Protection.Seal(prefix, data, suffix);

    internal override void Unseal(
        ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token) =>
        Protection.Unseal(prefix, data, suffix, token);

    internal override byte[] Sign(ReadOnlySpan<byte> data) => Protection.Sign(data);

    internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
        Protection.VerifySignature(data, token);

    internal override byte[] Wrap(ReadOnlySpan<byte> data) => Protection.Wrap(data);

    internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => Protection.Unwrap(token, out encrypted);

    internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => Protection.Sign(list);

    internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
        Protection.VerifyMechanismList(list, signature);

    public override void Dispose() => _protection?.Dispose();

    /// <summary>The number of the first message that this side is to send.</summary>
    protected static uint CreateSequenceNumber() =>
        BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(sizeof(uint)));

    /// <summary>Decrypts the proof of the other side, an AP-REP.</summary>
    protected static ApplicationReplyPart Open(EncryptedData reply, KerberosKey sessionKey)
    {
        var clear = reply.Decrypt(sessionKey, KeyUsage.ApplicationReply);
        try
        {
            return ApplicationReplyPart.Decode(clear);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }
}
