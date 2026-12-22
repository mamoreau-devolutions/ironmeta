using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Crypto;

public class KeyTests
{
    public static TheoryData<string> Types => new(SshAlgorithms.Default.KeyTypes.Select(type => type.Name));

    [Theory]
    [MemberData(nameof(Types))]
    public void SignaturesVerify(string name)
    {
        using var key = Generate(name);
        var publicKey = HostKey.Parse(key.PublicKeyBlob);
        Assert.Equal(name, publicKey.KeyType.Name);
        Assert.Equal(key.Fingerprint, publicKey.Fingerprint);
        foreach (var algorithm in key.KeyType.SignatureAlgorithms)
        {
            // Enough signatures for components that start with zeros.
            for (var i = 0; i < (name == "ssh-rsa" ? 3 : 100); i++)
            {
                var signature = key.Sign(algorithm, "data"u8);
                publicKey.Verify(algorithm, "data"u8, signature);
                Fails(SshCryptoError.BadSignature, () => publicKey.Verify(algorithm, "other"u8, signature));
            }

            Fails(SshCryptoError.Unsupported, () => publicKey.Verify(algorithm + KeyType.CertificateSuffix, [], []));
        }

        Fails(SshCryptoError.Unsupported, () => key.Sign("ssh-ed25519", []));
        Fails(SshCryptoError.Unsupported, () => publicKey.Verify("x", [], HostKey.EncodeSignature("x", [])));
        Assert.DoesNotContain("PRIVATE", key.ToString());
    }

    /// <summary>SHA-1 is only for those who ask for it, and never for a certificate.</summary>
    [Fact]
    public void RsaWithSha1()
    {
        var legacy = SshAlgorithms.Default.WithLegacy();
        using var key = UserKey.Generate(KeyType.Rsa);
        Assert.Equal("rsa-sha2-256", key.SignatureAlgorithm(null));
        Assert.Equal("ssh-rsa", key.SignatureAlgorithm(null, legacy));
        Assert.Equal("rsa-sha2-512", key.SignatureAlgorithm(legacy.SignatureAlgorithms, legacy));
        Fails(SshCryptoError.Unsupported, () => key.Sign("ssh-rsa", "data"u8));
        var signature = key.Sign("ssh-rsa", "data"u8, legacy);
        HostKey.Parse(key.PublicKeyBlob, legacy).Verify("ssh-rsa", "data"u8, signature);
        Fails(SshCryptoError.Unsupported, () => HostKey.Parse(key.PublicKeyBlob).Verify("ssh-rsa", "data"u8, signature));
        Assert.Equal(legacy.Ciphers.Select(c => c.Name), legacy.WithLegacy().Ciphers.Select(c => c.Name));
        Assert.DoesNotContain(SshAlgorithms.Default.Ciphers, cipher => cipher.Name.Contains("cbc"));
        Assert.DoesNotContain(SshAlgorithms.Default.Macs, mac => mac.Name.Contains("sha1"));
    }

    [Fact]
    public void KnownRsaSignatures()
    {
        var key = HostKey.Parse(RsaBlob(Hex.Bytes(RsaModulus)));
        Assert.Equal(2048, key.RsaBits);
        foreach (var (algorithm, signature) in new[]
        {
            ("rsa-sha2-256", RsaSha256Signature), ("rsa-sha2-512", RsaSha512Signature),
        })
        {
            var blob = HostKey.EncodeSignature(algorithm, Hex.Bytes(signature));
            key.Verify(algorithm, "ironssh exchange hash"u8, blob);
            Fails(SshCryptoError.BadSignature, () => key.Verify(algorithm, "other"u8, blob));
        }

        // Under the name of the other hash, then SHA-1, then another algorithm than the negotiated one.
        var sha256 = Hex.Bytes(RsaSha256Signature);
        Fails(SshCryptoError.BadSignature, () => key.Verify(
            "rsa-sha2-512", "ironssh exchange hash"u8, HostKey.EncodeSignature("rsa-sha2-512", sha256)));
        Fails(SshCryptoError.Unsupported, () => key.Verify("ssh-rsa", [], HostKey.EncodeSignature("ssh-rsa", sha256)));
        Fails(SshCryptoError.InvalidSignature, () => key.Verify(
            "rsa-sha2-256", [], HostKey.EncodeSignature("rsa-sha2-512", sha256)));
    }

    /// <summary>Round 6 bug: an RSA signature whose leading zero byte the signer dropped was refused.</summary>
    [Fact]
    public void AShortRsaSignature()
    {
        var key = HostKey.Parse(RsaBlob(Hex.Bytes(ShortModulus)));
        var signature = Hex.Bytes(ShortSignature);
        Assert.Equal((128, 0), (signature.Length, signature[0]));
        foreach (var form in new[] { signature, signature[1..] })
        {
            var blob = HostKey.EncodeSignature("rsa-sha2-256", form);
            key.Verify("rsa-sha2-256", "message 35"u8, blob);
            Fails(SshCryptoError.BadSignature, () => key.Verify("rsa-sha2-256", "message 36"u8, blob));
        }
    }

    [Fact]
    public void MalformedPublicKeys()
    {
        using var ecdsa = Generate("ecdsa-sha2-nistp256");
        var blob = ecdsa.PublicKeyBlob;
        for (var length = 0; length < blob.Length; length++)
        {
            Assert.ThrowsAny<WireFormatException>(() => HostKey.Parse(blob.AsSpan(0, length)));
        }

        Assert.ThrowsAny<WireFormatException>(() => HostKey.Parse([.. blob, 0]));
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(RsaBlob([.. Enumerable.Repeat((byte)0xc5, 64)])));
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(RsaBlob([.. Enumerable.Repeat((byte)0xc5, 4096)])));
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(RsaBlob([])));
        Fails(SshCryptoError.Unsupported, () => HostKey.Parse(Write(w => w.WriteSshString("ssh-dss"))));

        // Another curve's name, and a point that is not on the curve.
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Write(w =>
        {
            w.WriteSshString("ecdsa-sha2-nistp256");
            w.WriteSshString("nistp384");
            w.WriteSshBytes([]);
        })));
        blob[^1] ^= 1;
        Assert.ThrowsAny<SshCryptoException>(() => HostKey.Parse(blob).Verify(
            "ecdsa-sha2-nistp256", "data"u8, ecdsa.Sign("ecdsa-sha2-nistp256", "data"u8)));
    }

    [Fact]
    public void MalformedEcdsaSignatures()
    {
        using var key = Generate("ecdsa-sha2-nistp256");
        var publicKey = HostKey.Parse(key.PublicKeyBlob);
        foreach (var components in new[]
        {
            Write(w => { }),
            Write(w => w.WriteMpint(Mpint.FromUnsigned([1]))),
            Write(w =>
            {
                w.WriteMpint(Mpint.FromUnsigned(new byte[33].Select(_ => (byte)1).ToArray()));
                w.WriteMpint(Mpint.FromUnsigned([1]));
            }),
            Write(w =>
            {
                w.WriteSshBytes([0x80]);
                w.WriteMpint(Mpint.FromUnsigned([1]));
            }),
            Write(w =>
            {
                w.WriteMpint(Mpint.FromUnsigned([1]));
                w.WriteMpint(Mpint.FromUnsigned([1]));
                w.WriteByte(0);
            }),
        })
        {
            Assert.ThrowsAny<WireFormatException>(() => publicKey.Verify(
                key.KeyType.Name, [], HostKey.EncodeSignature(key.KeyType.Name, components)));
        }

        // Well formed, and zero.
        Fails(SshCryptoError.BadSignature, () => publicKey.Verify(
            key.KeyType.Name,
            [],
            HostKey.EncodeSignature(key.KeyType.Name, Write(w =>
            {
                w.WriteMpint(Mpint.FromUnsigned([]));
                w.WriteMpint(Mpint.FromUnsigned([]));
            }))));
    }

    [Theory]
    [MemberData(nameof(Types))]
    public void PrivateKeyFiles(string name)
    {
        using var key = new UserKey(SshAlgorithms.Default.FindKeyType(name)!.Generate(), "a comment");
        var text = key.ExportOpenSsh();
        foreach (var form in new[] { text, text.Replace("\n", "\r\n"), $"\n\n{text}\n" })
        {
            using var read = UserKey.Parse(form);
            Assert.Equal(key.AuthorizedKeyLine, read.AuthorizedKeyLine);
            Assert.EndsWith(" a comment", read.AuthorizedKeyLine);
            var algorithm = read.SignatureAlgorithm(null);
            HostKey.Parse(key.PublicKeyBlob).Verify(algorithm, "data"u8, read.Sign(algorithm, "data"u8));
        }
    }

    [Fact]
    public void PemPrivateKeyFiles()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);
        var old = new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 1000);
        foreach (var (type, text, passphrase) in new[]
        {
            ("ssh-rsa", rsa.ExportRSAPrivateKeyPem(), null),
            ("ssh-rsa", rsa.ExportPkcs8PrivateKeyPem(), null),
            ("ssh-rsa", rsa.ExportEncryptedPkcs8PrivateKeyPem("secret", pbe), "secret"),
            ("ssh-rsa", rsa.ExportEncryptedPkcs8PrivateKeyPem("secret", old), "secret"),
            ("ecdsa-sha2-nistp384", ecdsa.ExportEncryptedPkcs8PrivateKeyPem("secret", old), "secret"),
            ("ecdsa-sha2-nistp384", ecdsa.ExportECPrivateKeyPem(), null),
            ("ecdsa-sha2-nistp384", ecdsa.ExportPkcs8PrivateKeyPem(), null),
            ("ecdsa-sha2-nistp384", ecdsa.ExportEncryptedPkcs8PrivateKeyPem("secret", pbe), "secret"),
        })
        {
            using var key = UserKey.Parse(text, passphrase);
            Assert.Equal(type, key.KeyType.Name);
            var algorithm = key.SignatureAlgorithm(null);
            HostKey.Parse(key.PublicKeyBlob).Verify(algorithm, "data"u8, key.Sign(algorithm, "data"u8));
            if (passphrase is not null)
            {
                Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text));
                Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "wrong"));
            }
        }
    }

    /// <summary>A file of OpenSSL 4.1, <c>openssl ec -aes128</c>, made for this test.</summary>
    private const string EncryptedEcKey = """
        -----BEGIN EC PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,788BB4A36AB48217F9688194F4CEBE8D

        lJXpZWFcwkGUUDGDGPscycmT7adtc011CmW+zluZHszcNQgu/3ysSwXJL4orCDD9
        USRiegcZolKkjRa5XhPqBIO9e8565mlZWoU+8q5yHId9g/YNa4nzwtSiS7pc7gX2
        eHdRQi7KsuPVNEj2bjRJT2F5htUc4eh/Q80JzelxMrk=
        -----END EC PRIVATE KEY-----
        """;

    [Fact]
    public void OldEncryptedPemFiles()
    {
        foreach (var form in new[] { EncryptedEcKey, EncryptedEcKey.ReplaceLineEndings("\r\n"), $"\n{EncryptedEcKey}\n" })
        {
            using var key = UserKey.Parse(form, "secret");
            Assert.Equal("ecdsa-sha2-nistp256", key.KeyType.Name);
            HostKey.Parse(key.PublicKeyBlob).Verify(key.KeyType.Name, "data"u8, key.Sign(key.KeyType.Name, "data"u8));
        }

        Assert.Contains("passphrase", Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(EncryptedEcKey)).Message);
        foreach (var wrong in Enumerable.Range(0, 300))
        {
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(EncryptedEcKey, $"wrong {wrong}"));
        }

        var error = Fails(
            SshCryptoError.Unsupported, () => UserKey.Parse(EncryptedEcKey.Replace("AES-128-CBC", "DES-CBC"), "secret"));
        Assert.Contains("DES-CBC", error.Message);
        error = Fails(
            SshCryptoError.Unsupported, () => UserKey.Parse(EncryptedEcKey.Replace("EC PRIVATE", "DSA PRIVATE"), "secret"));
        Assert.Contains("DSA PRIVATE KEY", error.Message);

        // Damaged in any place: refused, or, in the last blocks, still a key.
        for (var at = 0; at < EncryptedEcKey.Length; at++)
        {
            foreach (var damaged in new[] { EncryptedEcKey[..at], EncryptedEcKey.Remove(at, 1), EncryptedEcKey.Insert(at, "=") })
            {
                try
                {
                    UserKey.Parse(damaged, "secret").Dispose();
                }
                catch (SshCryptoException)
                {
                }
            }
        }
    }

    /// <summary>The same from <c>ssh-keygen</c>, whose public keys tell what they hold.</summary>
    [SkippableFact]
    public void OldPemFilesOfOpenSsh()
    {
        using var keygen = new Keygen();
        foreach (var (type, bits) in new[] { ("rsa", "2048"), ("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521") })
        {
            foreach (var (passphrase, format) in new[] { ("", "PEM"), ("pass phrase", "PEM"), ("", "PKCS8"), ("pass phrase", "PKCS8") })
            {
                var name = $"{type}{bits}{format}{passphrase.Length}";
                keygen.Run("-q", "-t", type, "-b", bits, "-m", format, "-N", passphrase, "-f", name);
                using var key = UserKey.Parse(keygen.Read(name), "pass phrase");
                Assert.StartsWith(key.AuthorizedKeyLine, keygen.Read(name + ".pub"));
            }
        }
    }

    /// <summary>
    /// The private number of this key, made for this test by a build of <c>ssh-keygen</c> that leaves its leading zeros out,
    /// has 65 bytes, and .NET wants 66.
    /// </summary>
    [Fact]
    public void ShortPrivateNumbers()
    {
        const string text = """
            -----BEGIN EC PRIVATE KEY-----
            MIHbAgEBBEGzcNolGwb2XsCa4mbWlBIlcPkzRoK6E+RROq0gKaeLj3PF6KNvUZ4m
            2/5c9ji+sLQC3GVAXnPFlkSJimM84SJW5qAHBgUrgQQAI6GBiQOBhgAEAKFU0Ti9
            0O5x0KbmuHuEsoYMzaUoR5kn814fGQKp0aYYbazCepSsEFUT2HwCMe876jXNLsrz
            jtttSxjqkYzP3EuKAIkBl4zw51atoEjzkXJWXWudJUG7y0TGY6kfQS+CID8pzsZ6
            VEEC9nMxq+TCelwHUyuYbTEPnOA0v5v0Smhbk7/W
            -----END EC PRIVATE KEY-----
            """;
        using var key = UserKey.Parse(text);
        HostKey.Parse(key.PublicKeyBlob).Verify(key.KeyType.Name, "data"u8, key.Sign(key.KeyType.Name, "data"u8));

        // The same in PKCS#8, where the key need not repeat the curve.
        var file = new AsnReader(Convert.FromBase64String(string.Concat(text.Split('\n')[1..^1])), AsnEncodingRules.DER)
            .ReadSequence();
        file.ReadInteger();
        var number = file.ReadOctetString();
        var inner = new AsnWriter(AsnEncodingRules.DER);
        using (inner.PushSequence())
        {
            inner.WriteInteger(1);
            inner.WriteOctetString(number);
            file.ReadEncodedValue();
            inner.WriteEncodedValue(file.ReadEncodedValue().Span);
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                writer.WriteObjectIdentifier("1.3.132.0.35");
            }

            writer.WriteOctetString(inner.Encode());
        }

        using var pkcs8 = UserKey.Parse(PemEncoding.WriteString("PRIVATE KEY", writer.Encode()));
        Assert.Equal(key.PublicKeyBlob, pkcs8.PublicKeyBlob);
        HostKey.Parse(key.PublicKeyBlob).Verify(key.KeyType.Name, "data"u8, pkcs8.Sign(key.KeyType.Name, "data"u8));
    }

    /// <summary>What <c>openssl ecparam -genkey</c> writes, and a passphrase for a key without one.</summary>
    [Fact]
    public void WhatAFileDoesNotNeedIsIgnored()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const string parameters = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
        using var key = UserKey.Parse(parameters + ecdsa.ExportECPrivateKeyPem());
        foreach (var text in new[] { ecdsa.ExportECPrivateKeyPem(), ecdsa.ExportPkcs8PrivateKeyPem(), key.ExportOpenSsh() })
        {
            using var read = UserKey.Parse(text, "not needed");
            Assert.Equal(key.PublicKeyBlob, read.PublicKeyBlob);
        }

        Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(parameters));
    }

    [Fact]
    public void RsaAlgorithmFollowsServerSigAlgs()
    {
        using var key = Generate("ssh-rsa");
        Assert.Equal("rsa-sha2-256", key.SignatureAlgorithm(null));
        Assert.Equal("rsa-sha2-512", key.SignatureAlgorithm(NameList.Create(["rsa-sha2-256", "rsa-sha2-512"])));
        Assert.Equal("rsa-sha2-256", key.SignatureAlgorithm(NameList.Create(["ssh-ed25519"])));
    }

    /// <summary>The CRT exponents, which OpenSSH's files do not hold, are those that .NET computes.</summary>
    [Fact]
    public void CrtExponents()
    {
        foreach (var bits in new[] { 1024, 2048, 3072 })
        {
            using var rsa = RSA.Create(bits);
            var parameters = rsa.ExportParameters(true);
            Assert.Equal(parameters.DP, PrivateKeyFields.ModMinusOne(parameters.D, parameters.P));
            Assert.Equal(parameters.DQ, PrivateKeyFields.ModMinusOne(parameters.D, parameters.Q));
        }

        // Every size around a limb, against BigInteger.
        var random = new Random(1);
        for (var length = 1; length < 40; length++)
        {
            var (value, prime) = (new byte[length * 2], new byte[length]);
            random.NextBytes(value);
            random.NextBytes(prime);
            prime[^1] |= 1;
            prime[0] |= 0x80;
            var expected = Unsigned(value) % (Unsigned(prime) - 1);
            Assert.Equal(expected, Unsigned(PrivateKeyFields.ModMinusOne(value, prime)));
        }

        static System.Numerics.BigInteger Unsigned(byte[] bytes) => new(bytes, isUnsigned: true, isBigEndian: true);
    }

    /// <summary>Round 11 bugs: these private key files made the parser crash, or allocate gigabytes.</summary>
    [Fact]
    public void DamagedPrivateKeyFiles()
    {
        foreach (var cipher in new[] { "aes128-ctr", "aes128-cbc", "aes192-ctr", "aes256-gcm@openssh.com" })
        {
            var file = KeyFile(cipher, "bcrypt", KdfOptions(1), new byte[64]);
            var error = Fails(SshCryptoError.Unsupported, () => UserKey.Parse(file, "secret"));
            Assert.Contains(cipher, error.Message);
        }

        var hugeLength = Write(w =>
        {
            w.WriteBytes([1, 2, 3, 4, 1, 2, 3, 4]);
            w.WriteSshString("ssh-rsa");
            w.WriteUInt32BigEndian(uint.MaxValue);
            w.WriteBytes(new byte[100]);
        });
        Assert.ThrowsAny<WireFormatException>(() => UserKey.Parse(KeyFile("none", "none", [], hugeLength)));

        // Any damage is an error, or leaves a key that works or is caught when signing.
        foreach (var type in SshAlgorithms.Default.KeyTypes)
        {
            using var key = new UserKey(type.Generate());
            var data = Convert.FromBase64String(string.Concat(key.ExportOpenSsh().Split('\n')[1..^2]));
            var random = new Random(2);
            for (var i = 0; i < 300; i++)
            {
                var damaged = (byte[])data.Clone();
                damaged[random.Next(damaged.Length)] ^= (byte)random.Next(1, 256);
                var cut = i % 3 == 0 ? damaged[..random.Next(damaged.Length)] : damaged;
                try
                {
                    UserKey.Parse(PemEncoding.WriteString("OPENSSH PRIVATE KEY", cut)).Dispose();
                }
                catch (WireFormatException)
                {
                }
            }
        }

        // A round count that would never end.
        foreach (var rounds in new uint[] { 0, uint.MaxValue })
        {
            var file = KeyFile("aes256-ctr", "bcrypt", KdfOptions(rounds), new byte[64]);
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(file, "secret"));
        }

        foreach (var text in new[] { "", "ssh-rsa AAAA", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" })
        {
            Assert.ThrowsAny<SshCryptoException>(() => UserKey.Parse(text));
        }
    }

    internal static byte[] KdfOptions(uint rounds) => Write(w =>
    {
        w.WriteSshBytes([7, 7]);
        w.WriteUInt32BigEndian(rounds);
    });

    internal static string KeyFile(string cipher, string kdf, byte[] kdfOptions, byte[] secret) =>
        PemEncoding.WriteString("OPENSSH PRIVATE KEY", Write(w =>
        {
            w.WriteBytes([.. "openssh-key-v1"u8, 0]);
            w.WriteSshString(cipher);
            w.WriteSshString(kdf);
            w.WriteSshBytes(kdfOptions);
            w.WriteUInt32BigEndian(1);
            w.WriteSshBytes([]);
            w.WriteSshBytes(secret);
        }));

    private static UserKey Generate(string name) => new(SshAlgorithms.Default.FindKeyType(name)!.Generate());

    private static byte[] RsaBlob(byte[] modulus) => Write(w =>
    {
        w.WriteSshString("ssh-rsa");
        w.WriteMpint(Mpint.FromUnsigned([1, 0, 1]));
        w.WriteMpint(Mpint.FromUnsigned(modulus));
    });

    internal static byte[] Write(Action<WireWriter> write)
    {
        var writer = new WireWriter();
        write(writer);
        return writer.ToArray();
    }

    internal static SshCryptoException Fails(SshCryptoError error, Action action)
    {
        var exception = Assert.Throws<SshCryptoException>(action);
        Assert.Equal(error, exception.Error);
        return exception;
    }

    private const string RsaModulus =
        "ebfc2a47118cd68997d3d1114bae327737cd0c14983a0aa49ecb24bacc569a332dc1e13704a1e3ffa0729e19f91f9170" +
        "072f3ff38b838ce403b9eb1c9ef84dc9ea9fe949fce1cd8734d9a1e3ec7288e79b3b41a62db1f2ebcf3a2414cebb6af7" +
        "3a2ff6bfdca20c14361542205d69d65d5bdf995dd64df3eac2b2e82faffe79a178d1cd1802bd4e5447df5d37cef9f8f9" +
        "7adb78f6636cd0d02917919d659e2263eefc48329338c05a91cf749d168e1eb735e5c5cffb31189902e67c78a564e3eb" +
        "93dbe422f6de3b3bf6207ac8f192a0d80ad6bce9f5d5f1cffe47569f4c4bcf86bd65af4d4fc143a72b00db40e343f76c" +
        "a44421e87ea725cdcfab728a0cfda32d";

    private const string RsaSha256Signature =
        "03c7de86629e7d767fb226d09555b6920c65ff87904963922885d9aaffdb708f48b08f620516023e90e6794b881c2ff0" +
        "66fa918fc33a41ba7f5d685b30b1f464c166d64296aee2947f72fdae1dd71ed6dbf91e13f01f8bc7857fbaf85ea11015" +
        "c572327bffb8b76fb52723df3a7dfcdc20a3d77f1ab5b5e642d39b406ae0ff23cec924816c75dd9f4c21279ff0efa6b0" +
        "65840ab2bdf08303157809151f098565553600ed644672c9fdfc21e42d5e5161993933ac260ca3ec2630111f9f3572a5" +
        "31932b521e4b7ce1fc656420a763be2b8e6cab1f46514b12bd496957f6039886a397357cfb5c4790940cfe55555f3b98" +
        "09421ac8a5627010de1cbd8346252174";

    private const string RsaSha512Signature =
        "159c058e66057f056c0b06761b099232fb197f8e66f7feaabced6500c44185dabdf26694c0434fc6e0f1f1960cd55fa9" +
        "18bada9b854fcfb3619168513ead8cf185fce18fe35384cd8968768d3e701cb0d82fd63f1cf24f652dbdf9dfb3070a23" +
        "16cf7580dd275ac24749a67c1048749c8104fad7bfbf3020a65b76a8cce0bff0b40a6d313d5c29a62b6f5b7328137975" +
        "c116f3959f4a0eaa97ef6bc53549bb682eadaabb62306f4d5b52acd332f3a350c0470cbd9ba16d0ac0b42af48dc43219" +
        "5a455f6e925bbf3ff5dbd3afb4e1facfde43f55c7570fe9e0042f583d1d2cb3d3e3720103d7ff0d9b20e115b5d2b0f0a" +
        "64a8a600424ff40e13c2cd6148885001";

    private const string ShortModulus =
        "ba05a92331b5297f4bfde9c680f97e7920250fcca65843f529bfcc2fd6adb53a9f1b65b27f2d7d44f40a56d24d141d91" +
        "1f11302d4fc7bec91e8cbc95502efc602a09111ac7dcd64b4e27d10140fa733cd928408266d5f11fab9ee2c61522d32d" +
        "a197d9a9deefa30b2843e19637dbb7f98f8632c970692fe488ece002ada8e961";

    private const string ShortSignature =
        "00b0bb0082cc51a0d0806cba12d753e74e4afba45c6a13f34ad3d79d4c895d9babcee41acff988de63e27ecdc9846f95" +
        "ff8fdc109144da6e942a10509c61edd279af6b44f2638f8d399e4d8164b54ac00b63d674c1dbdaae2b138206801267c6" +
        "96f42bc53c3a07d3a79dbb9ec76bdd0a4144d5470dbab87ce848a87901766988";
}
