using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Xunit;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests.Crypto;

/// <summary>Well-formed keys and public values with numbers that make no sense, and files with one byte changed:
/// only <see cref="WireFormatException"/> may come out.</summary>
public class HostileKeyTests
{
    private static readonly KexTranscript Transcript = new([1], [2], [20], [20]);

    private static readonly byte[][] Numbers =
    [
        [], [1], [2], [3], [4], [0xff], [1, 0, 0], [1, 0, 1], Repeat(0xff, 5), Repeat(0xff, 9), Repeat(0xff, 32),
        Repeat(0xff, 48), Repeat(0xff, 66), Repeat(0xff, 128), [.. Repeat(0xff, 127), 0xfe], Repeat(0x55, 129),
        Repeat(0xff, 256), Repeat(0xff, 2048),
    ];

    [Fact]
    public void RsaPublicKeys()
    {
        foreach (var exponent in Numbers)
        {
            foreach (var modulus in Numbers)
            {
                Tolerate(() => HostKey.Parse(Blob("ssh-rsa", exponent, modulus)).Verify(
                    "rsa-sha2-256", "data"u8, HostKey.EncodeSignature("rsa-sha2-256", Repeat(1, modulus.Length))));
            }
        }
    }

    [Fact]
    public void RsaPrivateKeys()
    {
        using var rsa = RSA.Create(1024);
        var good = rsa.ExportParameters(true);
        byte[][] fields = [good.Modulus!, good.Exponent!, good.D!, good.InverseQ!, good.P!, good.Q!];
        for (var i = 0; i < fields.Length; i++)
        {
            foreach (var number in Numbers)
            {
                var changed = (byte[][])fields.Clone();
                changed[i] = number;
                Tolerate(() => UseKey("ssh-rsa", changed));
            }
        }
    }

    [Theory]
    [InlineData("nistp256", 32)]
    [InlineData("nistp384", 48)]
    [InlineData("nistp521", 66)]
    public void EcdsaKeys(string curve, int length)
    {
        var name = $"ecdsa-sha2-{curve}";
        using var valid = new UserKey(SshAlgorithms.Default.FindKeyType(name)!.Generate());
        var signature = valid.Sign(name, "data"u8);
        foreach (var x in new byte[] { 0, 1, 0x7f, 0xff })
        {
            foreach (var y in new byte[] { 0, 1, 0x7f, 0xff })
            {
                byte[] point = [4, .. Repeat(x, length), .. Repeat(y, length)];
                Refuse(() => HostKey.Parse(Write(w =>
                {
                    w.WriteSshString(name);
                    w.WriteSshString(curve);
                    w.WriteSshBytes(point);
                })).Verify(name, "data"u8, signature));

                foreach (var kex in SshAlgorithms.Default.KexMethods.Where(kex => kex.Name == $"ecdh-sha2-{curve}"))
                {
                    Refuse(() => kex.Respond(Transcript, new KexEcdhInit(point), [], hash => hash));
                }
            }
        }

        foreach (var scalar in Numbers)
        {
            Tolerate(() => UserKey.Parse(KeyFile("none", "none", [], Write(w =>
            {
                w.WriteBytes(new byte[8]);
                w.WriteSshString(name);
                w.WriteBytes(valid.PublicKeyBlob.AsSpan(4 + name.Length));
                w.WriteMpint(Mpint.FromUnsigned(scalar));
                w.WriteSshString("");
            }))).Sign(name, "data"u8));
        }

        foreach (var r in Numbers)
        {
            foreach (var s in Numbers)
            {
                Refuse(() => HostKey.Parse(valid.PublicKeyBlob).Verify(name, "data"u8, HostKey.EncodeSignature(
                    name, Write(w =>
                    {
                        w.WriteMpint(Mpint.FromUnsigned(r));
                        w.WriteMpint(Mpint.FromUnsigned(s));
                    }))));
            }
        }
    }

    /// <summary>Every kind of private key file, damaged at random places.</summary>
    [Fact]
    public void DamagedFiles()
    {
        using var rsa = RSA.Create(1024);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes128Cbc, HashAlgorithmName.SHA256, 1);
        var random = new Random(4);
        foreach (var (label, data) in new[]
        {
            ("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey()),
            ("PRIVATE KEY", rsa.ExportPkcs8PrivateKey()),
            ("ENCRYPTED PRIVATE KEY", rsa.ExportEncryptedPkcs8PrivateKey("secret", pbe)),
            ("EC PRIVATE KEY", ec.ExportECPrivateKey()),
            ("PRIVATE KEY", ec.ExportPkcs8PrivateKey()),
            ("ENCRYPTED PRIVATE KEY", ec.ExportEncryptedPkcs8PrivateKey("secret", pbe)),
        })
        {
            using (UserKey.Parse(PemEncoding.WriteString(label, data), "secret"))
            {
            }

            // The structure is at the start.
            for (var i = 0; i < 600; i++)
            {
                var damaged = Damage(random, data, i % 2 == 0 ? Math.Min(data.Length, 100) : data.Length);
                Tolerate(() =>
                {
                    using var key = UserKey.Parse(PemEncoding.WriteString(label, damaged), "secret");
                    key.Sign(key.KeyType.SignatureAlgorithms[0], "data"u8);
                    key.ExportOpenSsh();
                });
            }
        }
    }

    /// <summary>A file may name a curve that the system does not know, or spell its parameters out.</summary>
    [Fact]
    public void OtherCurves()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var unknown = key.ExportECPrivateKey();
        byte[] oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        unknown[unknown.AsSpan().IndexOf(oid) + 7] = 0x55;
        Fails(SshCryptoError.Unsupported, () => UserKey.Parse(PemEncoding.WriteString("EC PRIVATE KEY", unknown)));

        using var spelledOut = ECDsa.Create(key.ExportExplicitParameters(true));
        foreach (var (label, data) in new[]
        {
            ("EC PRIVATE KEY", spelledOut.ExportECPrivateKey()), ("PRIVATE KEY", spelledOut.ExportPkcs8PrivateKey()),
        })
        {
            Fails(SshCryptoError.Unsupported, () => UserKey.Parse(PemEncoding.WriteString(label, data)));
        }
    }

    [Fact]
    public void DamagedPublicKeys()
    {
        var random = new Random(5);
        var algorithms = NativeAlgorithms.IsSupported ? NativeAlgorithms.Default : SshAlgorithms.Default;
        foreach (var type in algorithms.KeyTypes)
        {
            using var key = new UserKey(type.Generate());
            var name = type.SignatureAlgorithms[0];
            var signature = key.Sign(name, "data"u8);
            var certificate = Convert.FromBase64String(key.SignUserCertificate(
                HostKey.Parse(key.PublicKeyBlob, algorithms),
                UserCertificateOptions.Create("id", ["a", "b"], TimeSpan.FromHours(1)) with { ForceCommand = "x" })
                .Split(' ')[1]);
            HostKey.Parse(certificate, algorithms);
            for (var i = 0; i < 300; i++)
            {
                Refuse(() => HostKey.Parse(key.PublicKeyBlob, algorithms).Verify(
                    name, "data"u8, Damage(random, signature, signature.Length)));
                Refuse(() => HostKey.Parse(Damage(random, key.PublicKeyBlob, key.PublicKeyBlob.Length), algorithms)
                    .Verify(name, "data"u8, signature));
                Refuse(() => HostKey.Parse(Damage(random, certificate, certificate.Length), algorithms));
            }
        }
    }

    /// <summary>Certificates inside certificates, as many as a packet holds, are refused at the first.</summary>
    [Fact]
    public void NestedCertificates()
    {
        using var key = UserKey.Generate();
        var name = key.KeyType.Name;
        var blob = key.PublicKeyBlob;
        while (blob.Length < 250_000)
        {
            blob = Write(w =>
            {
                w.WriteSshString(name + KeyType.CertificateSuffix);
                w.WriteSshBytes([]);
                w.WriteBytes(key.PublicKeyBlob.AsSpan(4 + name.Length));
                w.WriteUInt64BigEndian(0);
                w.WriteUInt32BigEndian(2);
                w.WriteSshBytes([]);
                w.WriteSshBytes([]);
                w.WriteUInt64BigEndian(0);
                w.WriteUInt64BigEndian(ulong.MaxValue);
                w.WriteSshBytes([]);
                w.WriteSshBytes([]);
                w.WriteSshBytes([]);
                w.WriteSshBytes(blob);
                w.WriteSshBytes([]);
            });
        }

        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(blob));
    }

    private static void UseKey(string name, byte[][] fields)
    {
        using var key = UserKey.Parse(KeyFile("none", "none", [], Write(w =>
        {
            w.WriteBytes(new byte[8]);
            w.WriteBytes(Blob(name, fields));
            w.WriteSshString("");
        })));
        key.Sign(key.KeyType.SignatureAlgorithms[0], "data"u8);
    }

    private static byte[] Blob(string name, params byte[][] numbers) => Write(w =>
    {
        w.WriteSshString(name);
        foreach (var number in numbers)
        {
            w.WriteMpint(Mpint.FromUnsigned(number));
        }
    });

    private static byte[] Repeat(byte value, int count) => [.. Enumerable.Repeat(value, count)];

    private static byte[] Damage(Random random, byte[] data, int within)
    {
        var damaged = (byte[])data.Clone();
        damaged[random.Next(within)] ^= (byte)random.Next(1, 256);
        return random.Next(4) == 0 ? damaged[..random.Next(data.Length)] : damaged;
    }

    private static void Tolerate(Action action)
    {
        try
        {
            action();
        }
        catch (WireFormatException)
        {
        }
    }

    private static void Refuse(Action action) => Assert.ThrowsAny<WireFormatException>(action);
}
