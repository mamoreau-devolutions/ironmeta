using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Kerberos.Pkinit;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>The part of <see cref="TestKdc"/> for logons with a certificate (RFC 4556).</summary>
/// <param name="certificate">That of the KDC, with its key.</param>
/// <param name="client">The only certificate that it accepts.</param>
internal sealed class PkinitKdc(X509Certificate2 certificate, X509Certificate2 client)
{
    private const int NotTrusted = 62;
    private const int KeyParametersNotAccepted = 65;

    private ECDiffieHellman? _clientKey;
    private byte[]? _clientNonce;

    /// <summary>The names of the curves that it accepts.</summary>
    internal string[] Curves { get; init; } = ["nistP256", "nistP384", "nistP521"];

    /// <summary>What the client is to sign with its request.</summary>
    internal byte[]? FreshnessToken { get; init; }

    /// <summary>The curves that the client tried.</summary>
    internal List<string> Attempts { get; } = [];

    /// <summary>Changes what the KDC signs: the public key and the number of the request.</summary>
    internal Func<KdcPublicKey, KdcPublicKey> AlterKey { get; init; } = static key => key;

    /// <summary>Changes the signed data after the signature.</summary>
    internal Func<byte[], byte[]> AlterSigned { get; init; } = static signed => signed;

    /// <summary>Changes the answer around the signed data.</summary>
    internal Func<byte[], byte[]> AlterAnswer { get; init; } = static answer => answer;

    internal string ContentType { get; init; } = KdcPublicKey.ContentType;

    /// <summary>What the KDC signs with; null for what goes with its key.</summary>
    internal SignatureAlgorithm? Algorithm { get; init; }

    /// <summary>Checks the request, and returns the error for it, or null.</summary>
    internal int? Accept(byte[] request, ReadOnlyMemory<byte> body, uint nonce, DateTimeOffset now)
    {
        var fields = KerberosAsn.ReadSequence(request);
        var signed = fields.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0));
        fields.ThrowIfNotEmpty();
        using var data = CmsSignedData.Verify(signed, AuthPack.ContentType);
        if (!data.Signer.RawDataMemory.Span.SequenceEqual(client.RawDataMemory.Span))
        {
            return NotTrusted;
        }

        var pack = KerberosAsn.ReadSequence(data.Content);
        var authenticator = pack.EnterSequence(0);

        // Some write the number with zeros in front.
        var microseconds = 0;
        foreach (var next in authenticator.EnterRequired(0).PeekContentBytes().Span)
        {
            microseconds = checked((microseconds << 8) | next);
        }

        Assert.InRange(microseconds, 0, 999_999);
        var time = authenticator.ReadTime(1).AddTicks(microseconds * TimeSpan.TicksPerMicrosecond);
        if ((time - now).Duration() > TimeSpan.FromMinutes(5))
        {
            return KerberosErrorCode.TimeSkew;
        }

        Assert.Equal(nonce, authenticator.ReadUInt32(2));
        Assert.Equal(SHA1.HashData(body.Span), authenticator.ReadOctets(3));
        Assert.Equal(FreshnessToken, authenticator.ReadOptionalOctets(4));
        if (authenticator.Enter(5) is { } field)
        {
            var checksum = KerberosAsn.ReadOnly(field);
            Assert.Equal(SHA256.HashData(body.Span), checksum.ReadOctets(0));
            Assert.Equal("2.16.840.1.101.3.4.2.1", KerberosAsn.ReadOnly(checksum.EnterRequired(1)).ReadObjectIdentifier());
        }

        authenticator.ThrowIfNotEmpty();
        _clientKey?.Dispose();
        _clientKey = ECDiffieHellman.Create();
        _clientKey.ImportSubjectPublicKeyInfo(pack.EnterRequired(1).ReadEncodedValue().Span, out _);
        pack.Skip(2);
        _clientNonce = pack.ReadOptionalOctets(3);
        var curve = $"nistP{_clientKey.KeySize}";
        Attempts.Add(curve);
        return Curves.Contains(curve) ? null : KeyParametersNotAccepted;
    }

    /// <summary>The answer, and the key for the reply.</summary>
    internal KerberosKey Answer(uint nonce, EncryptionType type, out byte[] answer)
    {
        using var key = ECDiffieHellman.Create(_clientKey!.ExportParameters(false).Curve);
        using var other = _clientKey.PublicKey;
        var secret = key.DeriveRawSecretAgreement(other);
        var point = key.ExportParameters(false).Q;
        var signed = CmsSignedData.Sign(
            ContentType, AlterKey(new KdcPublicKey([4, .. point.X!, .. point.Y!], nonce)).Encode(), certificate, Algorithm);
        var serverNonce = _clientNonce is null ? null : RandomNumberGenerator.GetBytes(_clientNonce.Length);
        answer = AlterAnswer(Encode(AlterSigned(signed), serverNonce));
        return type.DeriveAgreedKey([.. secret, .. _clientNonce ?? [], .. serverNonce ?? []]);
    }

    /// <summary>The <c>PA-PK-AS-REP</c>.</summary>
    internal static byte[] Encode(byte[] signed, byte[]? nonce = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteField(0, () =>
        {
            using (writer.PushSequence())
            {
                writer.WriteOctetString(signed, new Asn1Tag(TagClass.ContextSpecific, 0));
                if (nonce is not null)
                {
                    writer.WriteOctets(1, nonce);
                }
            }
        });
        return writer.Encode();
    }
}
