using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public sealed class ChannelBindingsTests
{
    [Theory]
    [InlineData("RSA", "SHA256", 32)]
    [InlineData("RSA", "SHA384", 48)]
    [InlineData("RSA", "SHA512", 64)]
    [InlineData("PSS", "SHA256", 32)]
    [InlineData("PSS", "SHA384", 48)]
    [InlineData("PSS", "SHA512", 64)]
    [InlineData("ECDSA", "SHA256", 32)]
    [InlineData("ECDSA", "SHA384", 48)]
    [InlineData("ECDSA", "SHA512", 64)]
    public void HashesTheCertificateAsItWasSigned(string algorithm, string hash, int length)
    {
        using var certificate = CreateCertificate(algorithm, hash);
        var expected = length switch
        {
            48 => SHA384.HashData(certificate.RawData),
            64 => SHA512.HashData(certificate.RawData),
            _ => SHA256.HashData(certificate.RawData),
        };
        Assert.Equal([.. "tls-server-end-point:"u8, .. expected], ChannelBindings.TlsServerEndPoint(certificate));
    }

    /// <summary>.NET makes no such certificates, so the algorithm of another is changed: nothing checks the signature.</summary>
    [Fact]
    public void ReplacesSha1AndRefusesSha224()
    {
        using var certificate = CreateCertificate("RSA", "SHA256");
        var sha1 = WithAlgorithm(5);
        Assert.Equal([.. "tls-server-end-point:"u8, .. SHA256.HashData(sha1)], ChannelBindings.TlsServerEndPoint(sha1));
        var sha224 = WithAlgorithm(14);
        Assert.Throws<NotSupportedException>(() => ChannelBindings.TlsServerEndPoint(sha224));

        // 1.2.840.113549.1.1 and the last arc, in the signed part and after it.
        byte[] WithAlgorithm(byte arc)
        {
            ReadOnlySpan<byte> pkcs1 = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 11];
            var der = certificate.RawData;
            for (var i = der.AsSpan().LastIndexOf(pkcs1); i >= 0; i = der.AsSpan(0, i).LastIndexOf(pkcs1))
            {
                der[i + 8] = arc;
            }

            return der;
        }
    }

    /// <summary>
    /// The signatures with SHA-3 and the short forms of SHA-512, which other implementations hash the certificate with too.
    /// </summary>
    [Theory]
    [InlineData("1.2.840.113549.1.1.15")]
    [InlineData("1.2.840.113549.1.1.16")]
    [InlineData("2.16.840.1.101.3.4.3.1")]
    [InlineData("2.16.840.1.101.3.4.3.5")]
    [InlineData("2.16.840.1.101.3.4.3.8")]
    [InlineData("2.16.840.1.101.3.4.3.9")]
    [InlineData("2.16.840.1.101.3.4.3.11")]
    [InlineData("2.16.840.1.101.3.4.3.16")]
    [InlineData("1.2.840.113549.1.1.10", "2.16.840.1.101.3.4.2.6")]
    [InlineData("1.2.840.113549.1.1.10", "2.16.840.1.101.3.4.2.9")]
    public void RefusesTheHashFunctionsThatItDoesNotHave(string signature, string? hash = null)
    {
        var certificate = Unsigned(signature, hash);
        Assert.Throws<NotSupportedException>(() => ChannelBindings.TlsServerEndPoint(certificate));
    }

    /// <summary>DSA, from SHA-256 to SHA-512, then Ed25519 and Ed448, which name no hash function.</summary>
    [Theory]
    [InlineData("2.16.840.1.101.3.4.3.2", 32)]
    [InlineData("2.16.840.1.101.3.4.3.3", 48)]
    [InlineData("2.16.840.1.101.3.4.3.4", 64)]
    [InlineData("1.3.101.112", 32)]
    [InlineData("1.3.101.113", 32)]
    public void KnowsTheOtherSignatures(string signature, int length)
    {
        var binding = ChannelBindings.TlsServerEndPoint(Unsigned(signature, null));
        Assert.Equal(length, binding.Length - "tls-server-end-point:".Length);
    }

    /// <summary>As much of a certificate as tells its signature.</summary>
    private static byte[] Unsigned(string signature, string? hash)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
            }

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(signature);
                if (hash is not null)
                {
                    using (writer.PushSequence())
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(hash);
                    }
                }
            }
        }

        return writer.Encode();
    }

    [Fact]
    public void FallsBackToSha256ForWhatItCannotRead()
    {
        byte[] garbage = [0x30, 0x03, 0x02, 0x01];
        Assert.Equal([.. "tls-server-end-point:"u8, .. SHA256.HashData(garbage)], ChannelBindings.TlsServerEndPoint(garbage));
    }

    /// <summary>The TLS library of the system computes its own binding: Schannel's on Windows.</summary>
    [Theory]
    [InlineData("RSA", "SHA256")]
    [InlineData("RSA", "SHA384")]
    [InlineData("RSA", "SHA512")]
    [InlineData("ECDSA", "SHA384")]
    public async Task AgreesWithTheSystem(string algorithm, string hash)
    {
        using var created = CreateCertificate(algorithm, hash);
        using var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new TcpClient();
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using var accepted = await listener.AcceptTcpClientAsync();
        await using var clientTls = new SslStream(client.GetStream());
        await using var serverTls = new SslStream(accepted.GetStream());
        await Task.WhenAll(
            serverTls.AuthenticateAsServerAsync(certificate),
            clientTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "server.example.com",
                RemoteCertificateValidationCallback = (_, peer, _, _) =>
                    peer!.GetRawCertData().AsSpan().SequenceEqual(certificate.RawData),
            }));

        using var binding = clientTls.TransportContext.GetChannelBinding(ChannelBindingKind.Endpoint);
        Assert.NotNull(binding);
        var native = new byte[binding.Size];
        Marshal.Copy(binding.DangerousGetHandle(), native, 0, native.Length);

        // It comes as a whole SEC_CHANNEL_BINDINGS, with the application data after the header.
        Assert.Equal(native[32..], ChannelBindings.TlsServerEndPoint(certificate));
        Assert.Equal(native, NativeChannelBindings.Encode(ChannelBindings.TlsServerEndPoint(certificate)));
    }

    private static X509Certificate2 CreateCertificate(string algorithm, string hash)
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = new X500DistinguishedName("CN=server.example.com");
        var hashName = new HashAlgorithmName(hash);
        var request = algorithm switch
        {
            "ECDSA" => new CertificateRequest(name, ecdsa, hashName),
            "PSS" => new CertificateRequest(name, rsa, hashName, RSASignaturePadding.Pss),
            _ => new CertificateRequest(name, rsa, hashName, RSASignaturePadding.Pkcs1),
        };
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }
}
