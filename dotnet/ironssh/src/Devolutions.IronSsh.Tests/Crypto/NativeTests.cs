using System.Diagnostics;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Tests.Client;
using Devolutions.Picky;
using Xunit;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests.Crypto;

public class NativeTests
{
    private static readonly string[] s_rustPuttyFiles =
    [
        """
        PuTTY-User-Key-File-3: ssh-ed25519
        Encryption: aes256-cbc
        Comment: Argon2id
        Public-Lines: 2
        AAAAC3NzaC1lZDI1NTE5AAAAIBOgw1b+zvmjbjWLc1cCAgpxQ1UGmXsEWDch3mfi
        wQ8X
        Key-Derivation: Argon2id
        Argon2-Memory: 64
        Argon2-Passes: 3
        Argon2-Parallelism: 2
        Argon2-Salt: 0102030405060708090a0b0c0d0e0f10
        Private-Lines: 1
        74SmSXcjaaHg5do965q8WHP0Kya/vKH0NnPlvMWJKJhN/XHTO1jHwVLwXZ88v2Si
        Private-MAC: e0f85063b91cfb9fdc67f6d46efc99dd595b8bb2454d9523c6ccfe04759434ea
        """,
        """
        PuTTY-User-Key-File-3: ssh-ed25519
        Encryption: aes256-cbc
        Comment: Argon2i
        Public-Lines: 2
        AAAAC3NzaC1lZDI1NTE5AAAAIPybzzJ2WiMsXR4/hQieM4AfGDjExsmMX4CAe5ap
        ncah
        Key-Derivation: Argon2i
        Argon2-Memory: 64
        Argon2-Passes: 3
        Argon2-Parallelism: 2
        Argon2-Salt: 0102030405060708090a0b0c0d0e0f10
        Private-Lines: 1
        WjhsSa+xvVMv56fg3avsvyfH//Ng1JSo/2Ff82mUcXSxRJ0swJYqRO/y1btuWVsR
        Private-MAC: 6131bc44d9aa8024d0fab7938714cb971660eca1e2790da48bbe3bdddf5a4cea
        """,
        """
        PuTTY-User-Key-File-3: ssh-ed25519
        Encryption: aes256-cbc
        Comment: Argon2d
        Public-Lines: 2
        AAAAC3NzaC1lZDI1NTE5AAAAIDM9/sKrJI+9xXJ4bV5Y4jaSh0gYJzvzq+Tha5MD
        YC2l
        Key-Derivation: Argon2d
        Argon2-Memory: 64
        Argon2-Passes: 3
        Argon2-Parallelism: 2
        Argon2-Salt: 0102030405060708090a0b0c0d0e0f10
        Private-Lines: 1
        itTaO7sKKTWcyHGHZg1Q8IDXhLkcm6gwLVeYei06SSmWZDQvp4GGYEkfZqWZkQYR
        Private-MAC: 4ae17a137ba332e6d812dce3fe7b68c5007ca37117dab9db90c6b589ef412cd3
        """,
    ];

    private static readonly SshAlgorithms Algorithms = NativeAlgorithms.Default;

    /// <summary>The systems that the tests run on have the libraries: a failure to load them must not pass for one.</summary>
    [Fact]
    public void Available()
    {
        Assert.True(NativeAlgorithms.IsSupported);
        Assert.Equal("ssh-ed25519", Algorithms.SignatureAlgorithms[0]);
        Assert.NotNull(Algorithms.FindKexMethod("curve25519-sha256"));
        Assert.Equal(MLKem.IsSupported, Algorithms.FindKexMethod("mlkem768x25519-sha256") is not null);
    }

    /// <summary>RFC 7748 section 6.1, through the same steps as an exchange.</summary>
    [Fact]
    public void X25519Vector()
    {
        var header = new byte[] { 0x0d, 0x0c, 1, 0 };
        var secret = Cryptography.Managed.MixKeyExchange(
            [.. header, 1, 0, 1, 0, .. Hex.Bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")],
            [.. header, 2, 0, 1, 0, .. Hex.Bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")]);
        Assert.Equal(Hex.Bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"), secret);
    }

    [Fact]
    public void X25519()
    {
        using var ours = NativeAlgorithms.X25519.Generate();
        foreach (var agreement in new[] { NativeAlgorithms.X25519, KeyAgreement.SystemX25519 }.Where(a => a.IsSupported))
        {
            for (var i = 0; i < 50; i++)
            {
                using var theirs = agreement.Generate();
                Assert.Equal(theirs.DeriveSecret(ours.PublicKey), ours.DeriveSecret(theirs.PublicKey));
            }
        }

        foreach (var point in new[]
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "00",
            "",
        })
        {
            Fails(SshCryptoError.InvalidPublicKey, () => ours.DeriveSecret(Hex.Bytes(point)));
        }
    }

    /// <summary>RFC 8032 section 7.1, tests 2 and 3.</summary>
    [Theory]
    [InlineData(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
    [InlineData(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
    public void Ed25519Vectors(string seed, string publicKey, string message, string signature)
    {
        using var key = ReadEd25519(Hex.Bytes(publicKey), [.. Hex.Bytes(seed), .. Hex.Bytes(publicKey)]);
        var blob = key.Sign("ssh-ed25519", Hex.Bytes(message));
        Assert.Equal(HostKey.EncodeSignature("ssh-ed25519", Hex.Bytes(signature)), blob);
        var verifier = HostKey.Parse(key.PublicKeyBlob, Algorithms);
        verifier.Verify("ssh-ed25519", Hex.Bytes(message), blob);
        Fails(SshCryptoError.BadSignature, () => verifier.Verify("ssh-ed25519", "other"u8, blob));
        blob[^40] ^= 1;
        Fails(SshCryptoError.BadSignature, () => verifier.Verify("ssh-ed25519", Hex.Bytes(message), blob));

        // Of another length, and over nothing.
        var shorter = HostKey.EncodeSignature("ssh-ed25519", new byte[63]);
        Fails(SshCryptoError.InvalidSignature, () => verifier.Verify("ssh-ed25519", "data"u8, shorter));
        Fails(SshCryptoError.BadSignature, () => verifier.Verify("ssh-ed25519", [], blob));

        // The public key of the file must be that of the secret one.
        var other = Hex.Bytes(publicKey);
        other[0] ^= 1;
        Assert.ThrowsAny<SshCryptoException>(() => ReadEd25519(other, [.. Hex.Bytes(seed), .. other]));
        Assert.ThrowsAny<SshCryptoException>(
            () => ReadEd25519(Hex.Bytes(publicKey), [.. Hex.Bytes(seed), .. other]));
        Assert.ThrowsAny<SshCryptoException>(() => ReadEd25519(Hex.Bytes(publicKey), Hex.Bytes(seed)));
    }

    [Fact]
    public void InvalidEd25519PublicKeys()
    {
        foreach (var key in new[] { new byte[31], new byte[33], [] })
        {
            Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Blob(key), Algorithms));
        }

        // Not a point of the curve.
        var signature = HostKey.EncodeSignature("ssh-ed25519", new byte[64]);
        Assert.ThrowsAny<SshCryptoException>(() => HostKey.Parse(
            Blob([.. Enumerable.Repeat((byte)0xff, 32)]), Algorithms).Verify("ssh-ed25519", "data"u8, signature));
        Fails(SshCryptoError.Unsupported, () => HostKey.Parse(Blob(new byte[32]), SshAlgorithms.Default));

        static byte[] Blob(byte[] key) => Write(w =>
        {
            w.WriteSshString("ssh-ed25519");
            w.WriteSshBytes(key);
        });
    }

    [Fact]
    public void Ed25519PrivateKeyFiles()
    {
        using var key = new UserKey(NativeAlgorithms.Ed25519.Generate(), "a comment");
        using var openSsh = UserKey.Parse(key.ExportOpenSsh(), null, Algorithms);
        Assert.Equal(key.AuthorizedKeyLine, openSsh.AuthorizedKeyLine);

        using var generated = PrivateKey.GenerateEd(EdAlgorithm.Ed25519, false);
        using var pem = generated.ToPem();
        using var pkcs8 = UserKey.Parse(pem.ToRepr(), null, Algorithms);
        using var expected = SshPrivateKey.FromKey(generated);
        var publicKey = expected.ToPublicKey();
        Assert.StartsWith(pkcs8.AuthorizedKeyLine, publicKey.ToRepr());
        Fails(SshCryptoError.Unsupported, () => UserKey.Parse(pem.ToRepr()));
    }

    /// <summary>
    /// Files of OpenSSL 4.1, made for this test: <c>genpkey -algorithm ed25519 -aes256</c>, and
    /// <c>pkcs8 -topk8 -v2 des3 -v2prf hmacWithSHA1</c>.
    /// </summary>
    [Theory]
    [InlineData(
        """
        MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDeNUP5qK1aBGRV0NoG
        9BMKAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQ2fzVSqZvZMI5aSCS
        cHITxARAbgAOhS/BJj5ppw8TTXTBis7fNWQgfLjOeH/qFgiKI0QfMCpHYy2DrTSw
        W02rWHGRe/48wu1f8/AlKGEH/o0xSw==
        """)]
    [InlineData(
        """
        MIGEMEgGCSqGSIb3DQEFDTA7MCMGCSqGSIb3DQEFDDAWBBBlSzL9Hr0gRECLrF9s
        Q3otAgIIADAUBggqhkiG9w0DBwQIt+9FTjICCgkEOEOw9+5+JSmPSuos19Hdcfro
        W3BrFWWaPsbMkbBg9yiS0VN08HBMylQrdVKdeH6NfKAmRVjsiBKH
        """)]
    public void EncryptedEd25519Pkcs8Files(string base64)
    {
        var file = Convert.FromBase64String(base64);
        var text = System.Security.Cryptography.PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", file);
        using var key = UserKey.Parse(text, "secret", Algorithms);
        Assert.Equal("ssh-ed25519", key.KeyType.Name);
        HostKey.Parse(key.PublicKeyBlob, Algorithms).Verify("ssh-ed25519", "data"u8, key.Sign("ssh-ed25519", "data"u8));
        Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "wrong", Algorithms));
        Fails(SshCryptoError.Unsupported, () => UserKey.Parse(text, "secret"));
        for (var at = 0; at < file.Length; at++)
        {
            foreach (var value in new byte[] { 0, 0x7f, 0xff, (byte)(file[at] ^ 1) })
            {
                var damaged = (byte[])file.Clone();
                damaged[at] = value;
                try
                {
                    UserKey.Parse(
                        System.Security.Cryptography.PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", damaged), "secret", Algorithms)
                        .Dispose();
                }
                catch (SshCryptoException)
                {
                }
            }
        }
    }

    [Theory]
    [InlineData("ssh-ed25519")]
    [InlineData("ssh-rsa")]
    [InlineData("ecdsa-sha2-nistp256")]
    [InlineData("ecdsa-sha2-nistp384")]
    [InlineData("ecdsa-sha2-nistp521")]
    public void PuttyPrivateKeyFiles(string type)
    {
        using var key = new UserKey(Algorithms.FindKeyType(type)!.Generate(), "a comment");
        using var pem = Pem.Parse(key.ExportOpenSsh());
        using var openSsh = SshPrivateKey.FromPem(pem, "");
        foreach (var version in new[] { PuttyPpkVersion.V2, PuttyPpkVersion.V3 })
        {
            using var latest = PuttyPpk.FromOpenssh(openSsh);
            using var converted = latest.ToVersion(version);

            // Picky's ToVersion keeps the MAC of the other version; changing the comment computes it again.
            using var file = converted.WithComment("a comment");
            var text = file.ToRepr();
            foreach (var form in new[] { text, text.ReplaceLineEndings("\r\n"), "\n" + text })
            {
                using var read = UserKey.Parse(form, null, Algorithms);
                Assert.Equal(key.AuthorizedKeyLine, read.AuthorizedKeyLine);
                var algorithm = read.SignatureAlgorithm(null);
                HostKey.Parse(key.PublicKeyBlob, Algorithms).Verify(algorithm, "data"u8, read.Sign(algorithm, "data"u8));
            }

            var builder = PuttyPpkEncryptionConfig.Builder();
            var config = builder.Build();
            using var encrypted = file.Encrypt("pässphrase", config);
            using var decrypted = UserKey.Parse(encrypted.ToRepr(), "pässphrase", Algorithms);
            Assert.Equal(key.AuthorizedKeyLine, decrypted.AuthorizedKeyLine);
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(encrypted.ToRepr(), "wrong", Algorithms));
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(encrypted.ToRepr(), null, Algorithms));
            Fails(SshCryptoError.Unsupported, () => UserKey.Parse(text));
        }
    }

    /// <summary>Version 3 with each kind of Argon2, as the Rust library writes it.</summary>
    [Fact]
    public void PuttyFilesOfRust()
    {
        foreach (var text in s_rustPuttyFiles)
        {
            using var key = UserKey.Parse(text, "pass phrase é", Algorithms);
            Assert.Contains($"Key-Derivation: {key.Comment}\n", text.ReplaceLineEndings("\n"));
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "wrong", Algorithms));
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text[..^1] + "x", "pass phrase é", Algorithms));
            foreach (var (from, to) in new[]
            {
                ("Memory: 64", "Memory: 262145"), ("Memory: 64", "Memory: 4294967295"), ("Passes: 3", "Passes: 131073"),
                ("Passes: 3", "Passes: 4294967295"), ("Parallelism: 2", "Parallelism: 65"),
            })
            {
                var error = Fails(
                    SshCryptoError.Unsupported,
                    () => UserKey.Parse(text.Replace(from, to, StringComparison.Ordinal), "pass phrase é", Algorithms));
                Assert.Contains("KiB", error.Message);
            }
        }
    }

    /// <summary>Files with a passphrase, of every type, cipher and kind of passphrase, from OpenSSH.</summary>
    [SkippableFact]
    public void OpenSshPassphrases()
    {
        using var keygen = new Keygen();
        (string Type, string Bits, string Cipher, string Passphrase)[] cases =
        [
            ("ed25519", "256", "aes256-ctr", "secret"), ("rsa", "2048", "aes256-ctr", "secret"),
            ("ecdsa", "256", "aes256-ctr", "secret"), ("ecdsa", "384", "aes256-ctr", "secret"),
            ("ecdsa", "521", "aes256-ctr", "secret"), ("ed25519", "256", "aes256-cbc", "secret"),
            ("rsa", "3072", "aes256-cbc", "pass phrase"), ("ed25519", "256", "aes256-ctr", new string('x', 300)),
            ("ed25519", "256", "aes128-ctr", "secret"), ("ed25519", "256", "aes128-cbc", "secret"),
            ("ed25519", "256", "aes256-gcm@openssh.com", "secret"),
        ];
        foreach (var (i, (type, bits, cipher, passphrase)) in cases.Index())
        {
            var name = $"key{i}";
            keygen.Run(
                "-q", "-t", type, "-b", bits, "-Z", cipher, "-a", "4", "-N", passphrase, "-C", "a comment", "-f", name);
            var text = keygen.Read(name);
            if (!cipher.StartsWith("aes256-c", StringComparison.Ordinal))
            {
                var error = Fails(SshCryptoError.Unsupported, () => UserKey.Parse(text, passphrase, Algorithms));
                Assert.Contains(cipher, error.Message);
                continue;
            }

            using var key = UserKey.Parse(text, passphrase, Algorithms);
            Assert.Equal(keygen.Read(name + ".pub").Trim(), key.AuthorizedKeyLine);
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "wrong", Algorithms));
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "", Algorithms));
            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, null, Algorithms));
            Fails(SshCryptoError.Unsupported, () => UserKey.Parse(text, passphrase));
        }
    }

    /// <summary>Every type of key in every format, with and without a passphrase, and what cannot be written.</summary>
    [Fact]
    public void WrittenFiles()
    {
        foreach (var key in GenerateKeys())
        {
            using (key)
            {
                foreach (var format in Enum.GetValues<KeyFileFormat>())
                {
                    foreach (var passphrase in new[] { "", "pass phrase é" })
                    {
                        if ((format, key.KeyType.Name) == (KeyFileFormat.Pem, "ssh-ed25519")
                            || (format, passphrase) == (KeyFileFormat.Putty3, ""))
                        {
                            Fails(SshCryptoError.Unsupported, () => key.Export(format, passphrase, null, Algorithms));
                            continue;
                        }

                        int? rounds = format is KeyFileFormat.Pkcs8 ? 200 : null;
                        var text = key.Export(format, passphrase, rounds, Algorithms);
                        using var read = UserKey.Parse(text, passphrase.Length == 0 ? null : passphrase, Algorithms);
                        Assert.Equal(key.PublicKeyBlob, read.PublicKeyBlob);
                        Assert.Equal(format is KeyFileFormat.Pkcs8 or KeyFileFormat.Pem ? "" : key.Comment, read.Comment);
                        if (passphrase.Length > 0)
                        {
                            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, null, Algorithms));
                            Fails(SshCryptoError.InvalidUserKey, () => UserKey.Parse(text, "wrong", Algorithms));
                        }
                    }
                }

                Fails(SshCryptoError.Unsupported, () => key.Export(KeyFileFormat.OpenSsh, "secret"));
                Fails(SshCryptoError.Unsupported, () => key.Export(KeyFileFormat.OpenSsh, "secret", 24, Algorithms));
                Fails(SshCryptoError.Unsupported, () => key.Export(KeyFileFormat.Pkcs8, "secret", 0));
            }
        }

        Fails(SshCryptoError.Unsupported, () => UserKey.GenerateRsa(1024));
    }

    /// <summary>What <c>ssh-keygen</c> and <c>openssl</c> find in the files that we write.</summary>
    [SkippableFact]
    public async Task WrittenFilesWithOpenSsh()
    {
        Skip.If(OperatingSystem.IsWindows(), "ssh-keygen wants access rights that only its own files get here");
        using var keygen = new Keygen();
        var openssl = Environment.GetEnvironmentVariable("IRONSSH_TEST_OPENSSL");
        foreach (var key in GenerateKeys().Append(UserKey.GenerateRsa(4096)))
        {
            using (key)
            {
                foreach (var format in new[] { KeyFileFormat.OpenSsh, KeyFileFormat.Pkcs8, KeyFileFormat.Pem })
                {
                    var isEd25519 = key.KeyType.Name == "ssh-ed25519";
                    if (isEd25519 && format is KeyFileFormat.Pem)
                    {
                        continue;
                    }

                    foreach (var passphrase in new[] { "", "pass phrase" })
                    {
                        var name = $"{key.KeyType}-{key.PublicKeyBlob.Length}-{format}-{passphrase.Length}";
                        OpenSshServer.Save(keygen.GetPath(name), key.Export(format, passphrase, null, Algorithms));

                        // ssh-keygen only reads Ed25519 keys in PKCS#8 when it was built for that.
                        if (!isEd25519 || format is KeyFileFormat.OpenSsh)
                        {
                            Assert.Equal(
                                key.PublicKeyBlob,
                                Convert.FromBase64String(keygen.Run("-y", "-P", passphrase, "-f", name).Split(' ')[1].Trim()));
                        }

                        if (!string.IsNullOrEmpty(openssl) && format is not KeyFileFormat.OpenSsh)
                        {
                            using var process = Process.Start(
                                openssl,
                                ["pkey", "-check", "-in", keygen.GetPath(name), "-passin", $"pass:{passphrase}", "-out", keygen.GetPath("plain")]);
                            await process.WaitForExitAsync();
                            Assert.Equal(0, process.ExitCode);
                            using var read = UserKey.Parse(keygen.Read("plain"), null, Algorithms);
                            Assert.Equal(key.PublicKeyBlob, read.PublicKeyBlob);
                        }
                    }
                }
            }
        }
    }

    [Fact]
    public void PublicFiles()
    {
        byte[] blob = [0, 0, 0, 11, .. "ssh-ed25519"u8, 0, 0, 0, 32, .. Enumerable.Repeat((byte)7, 32)];
        var key = HostKey.Parse(blob, Algorithms);
        const string Encoded = "AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        Assert.Equal($"ssh-ed25519 {Encoded}BwcH a b\n", key.Export(PublicKeyFormat.OpenSsh, "a\nb"));
        Assert.Equal(
            $"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"{new string('é', 30)}\\\n{new string('é', 10)}\"\n{Encoded}\nBwcH\n"
                + "---- END SSH2 PUBLIC KEY ----\n",
            key.Export(PublicKeyFormat.Rfc4716, new string('é', 40)));
        Assert.Equal(
            "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEABwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n-----END PUBLIC KEY-----\n",
            key.Export(PublicKeyFormat.Pem, "x"));
    }

    [SkippableFact]
    public void PublicFilesWithOpenSsh()
    {
        using var keygen = new Keygen();
        foreach (var key in GenerateKeys())
        {
            using (key)
            {
                var plain = HostKey.Parse(key.PublicKeyBlob, Algorithms);
                foreach (var (format, name) in new[] { (PublicKeyFormat.Rfc4716, "RFC4716"), (PublicKeyFormat.Pem, "PKCS8") })
                {
                    // ssh-keygen only reads Ed25519 keys in PEM when it was built for that, and the one of Windows not even its own.
                    if (format != PublicKeyFormat.Pem || (key.KeyType.Name != "ssh-ed25519" && !OperatingSystem.IsWindows()))
                    {
                        keygen.Write("public", plain.Export(format, string.Concat(Enumerable.Repeat("a comment, ", 9))));
                        var line = keygen.Run("-i", "-m", name, "-f", "public");
                        Assert.Equal(key.PublicKeyBlob, Convert.FromBase64String(line.Split(' ')[1].Trim()));
                    }
                }

                keygen.Write("public", plain.Export(PublicKeyFormat.OpenSsh));
                Assert.Equal(plain.Sha1Fingerprint, keygen.Run("-l", "-E", "sha1", "-f", "public").Split(' ')[1]);
            }
        }
    }

    private static IEnumerable<UserKey> GenerateKeys() =>
        Algorithms.KeyTypes.Select(type => type.Name == "ssh-rsa"
            ? UserKey.GenerateRsa(2048, "a comment: with a colon")
            : UserKey.Generate(type, "a comment: with a colon"));

    /// <summary>
    /// Damaged files go to native code, where a panic would end the process: this checks that none gets that far.
    /// </summary>
    [Fact]
    public void DamagedFiles()
    {
        using var key = new UserKey(NativeAlgorithms.Ed25519.Generate(), "a comment");
        using var pem = Pem.Parse(key.ExportOpenSsh());
        using var openSsh = SshPrivateKey.FromPem(pem, "");
        using var putty = PuttyPpk.FromOpenssh(openSsh);
        using var inner = openSsh.InnerKey();
        using var pkcs8 = inner!.ToPem();
        using var protectedKey = SshPrivateKey.GenerateEd25519("secret", "a comment");
        var random = new Random(3);
        foreach (var (text, count) in new[] { (putty.ToRepr(), 500), (pkcs8.ToRepr(), 500), (protectedKey.ToRepr(), 40) })
        {
            using (UserKey.Parse(text, "secret", Algorithms))
            {
            }

            for (var i = 0; i < count; i++)
            {
                var damaged = text.ToCharArray();
                damaged[random.Next(damaged.Length)] = "A9+/=z \n:0"[random.Next(10)];
                var cut = new string(damaged)[..(i % 4 == 0 ? random.Next(damaged.Length) : damaged.Length)];
                try
                {
                    UserKey.Parse(cut, "secret", Algorithms).Dispose();
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    private static UserKey ReadEd25519(byte[] publicKey, byte[] pair)
    {
        var reader = new WireReader(Write(w =>
        {
            w.WriteSshBytes(publicKey);
            w.WriteSshBytes(pair);
        }));
        return new UserKey(NativeAlgorithms.Ed25519.ReadPrivateKey(ref reader));
    }
}
