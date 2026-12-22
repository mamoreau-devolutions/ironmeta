using System.Formats.Asn1;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// The anonymous login: the NTLM exchange of a client without a name or a password ([MS-NLMP] 3.2.5.1.2), inside
/// SPNEGO. Its messages say nothing and depend on nothing the server sends, so it needs no security package, and works
/// alike on every platform.
/// </summary>
internal sealed class AnonymousContext : ISecurityContext
{
    private const string SpnegoOid = "1.3.6.1.5.5.2";
    private const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";

    /// <summary>
    /// Unicode, request target, NTLM, always sign, extended session security and 128-bit keys: a server's policy may
    /// refuse less, even from a client that will use none of it.
    /// </summary>
    private const uint NegotiateFlags = 0x2008_8205;

    /// <summary><c>NTLMSSP_NEGOTIATE_ANONYMOUS</c>.</summary>
    private const uint AnonymousFlag = 0x0800;

    private const int VersionSize = 8;

    private int _steps;

    public bool IsComplete => _steps == 2;

    public string PackageName => "NTLM";

    public string? ClientName => null;

    public bool? IsChannelBound => false;

    public SecuritySizes Sizes => throw NoProtection();

    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ++_steps switch
        {
            1 => ValueTask.FromResult(new SecurityStep(EncodeInit(), false)),
            2 => ValueTask.FromResult(new SecurityStep(EncodeResponse(), true)),
            _ => throw new InvalidOperationException("the authentication is complete"),
        };
    }

    // The key of an anonymous session is all zeros, which protects nothing ([MS-NLMP] 5.1): there is none to ask for.
    public byte[] GetSessionKey() => throw NoProtection();

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
        throw NoProtection();

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix,
        Span<byte> data,
        ReadOnlySpan<byte> signedSuffix,
        ReadOnlySpan<byte> token) => throw NoProtection();

    public byte[] Sign(ReadOnlySpan<byte> data) => throw NoProtection();

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => throw NoProtection();

    public byte[] Wrap(ReadOnlySpan<byte> data) => throw NoProtection();

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw NoProtection();

    public void Dispose()
    {
    }

    private static NotSupportedException NoProtection() => new("an anonymous session has no keys");

    /// <summary>A <c>NegTokenInit</c> (RFC 4178 4.2.1) that offers NTLM only, with its first message.</summary>
    private static byte[] EncodeInit()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true)))
        {
            writer.WriteObjectIdentifier(SpnegoOid);
            using (writer.PushSequence(Tag(0)))
            using (writer.PushSequence())
            {
                using (writer.PushSequence(Tag(0)))
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(NtlmOid);
                }

                using (writer.PushSequence(Tag(2)))
                {
                    writer.WriteOctetString(EncodeNegotiate());
                }
            }
        }

        return writer.Encode();
    }

    /// <summary>A <c>NegTokenResp</c> (RFC 4178 4.2.2) with the last message.</summary>
    private static byte[] EncodeResponse()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Tag(1)))
        using (writer.PushSequence())
        using (writer.PushSequence(Tag(2)))
        {
            writer.WriteOctetString(EncodeAuthenticate());
        }

        return writer.Encode();
    }

    /// <summary>A NEGOTIATE_MESSAGE ([MS-NLMP] 2.2.1.1), without a domain or a workstation.</summary>
    private static byte[] EncodeNegotiate()
    {
        var writer = StartMessage(1);
        writer.WriteUInt32LittleEndian(NegotiateFlags);
        writer.WriteZeros(2 * sizeof(ulong));
        return writer.ToArray();
    }

    /// <summary>
    /// The AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3) of a null session: no user, no NT response, and an LM response of
    /// one zero byte.
    /// </summary>
    private static byte[] EncodeAuthenticate()
    {
        // The signature and the type, six fields, the flags, and the version: Windows refuses a message without room
        // for that one, even though the flags say that there is none.
        const uint PayloadOffset = 12 + (6 * 8) + 4 + VersionSize;
        var writer = StartMessage(3);
        foreach (var length in new ushort[] { 1, 0, 0, 0, 0, 0 })
        {
            writer.WriteUInt16LittleEndian(length);
            writer.WriteUInt16LittleEndian(length);
            writer.WriteUInt32LittleEndian(PayloadOffset + (length == 0 ? 1u : 0u));
        }

        writer.WriteUInt32LittleEndian(NegotiateFlags | AnonymousFlag);
        writer.WriteZeros(VersionSize);
        writer.WriteByte(0);
        return writer.ToArray();
    }

    private static WireWriter StartMessage(uint type)
    {
        var writer = new WireWriter();
        writer.WriteBytes("NTLMSSP\0"u8);
        writer.WriteUInt32LittleEndian(type);
        return writer;
    }

    private static Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);
}
