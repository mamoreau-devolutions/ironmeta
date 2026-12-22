using System.Diagnostics;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using Xunit;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests.Crypto;

public class CertificateTests
{
    private const string Suffix = KeyType.CertificateSuffix;

    [Fact]
    public void IssuedUserCertificates()
    {
        foreach (var authorityType in SshAlgorithms.Default.KeyTypes)
        {
            using var authority = UserKey.Generate(authorityType);
            using var key = UserKey.Generate();
            var options = UserCertificateOptions.Create("an id", ["alice", "bob"], TimeSpan.FromHours(1)) with
            {
                Serial = 5,
                ForceCommand = "ls",
                SourceAddress = "10.0.0.0/8",
            };
            var line = authority.SignUserCertificate(HostKey.Parse(key.PublicKeyBlob), options);
            var certified = key.WithCertificate(line + " comment");
            var parsed = HostKey.Parse(certified.AuthenticationBlob);
            var certificate = parsed.Certificate!;
            Assert.False(certificate.IsHost);
            Assert.Equal(authority.PublicKeyBlob, certificate.AuthorityKey);
            Assert.Equal(("an id", 5ul), (certificate.KeyId, certificate.Serial));
            Assert.Equal(["alice", "bob"], certificate.Principals);
            Assert.Equal(["force-command", "source-address"], certificate.CriticalOptions.Select(option => option.Name));
            Assert.Equal(Write(w => w.WriteSshString("ls")), certificate.CriticalOptions[0].Data);
            Assert.Contains("permit-pty", certificate.Extensions);
            Assert.True(certificate.IsValidAt(DateTimeOffset.UtcNow));
            Assert.False(certificate.IsValidAt(DateTimeOffset.UtcNow.AddHours(2)));
            Assert.False(certificate.IsValidAt(DateTimeOffset.UtcNow.AddHours(-1)));
            Assert.Equal(key.PublicKeyBlob, parsed.PublicKeyBlob);
            Assert.Equal(key.Fingerprint, parsed.Fingerprint);

            // The negotiated name is the certificate's, the signature's is the plain one.
            var name = key.KeyType.Name;
            Assert.Equal(name + Suffix, certified.AuthenticationAlgorithm(name));
            var signature = certified.Sign(name, "data"u8);
            parsed.Verify(name + Suffix, "data"u8, signature);
            Fails(SshCryptoError.Unsupported, () => parsed.Verify(name, "data"u8, signature));

            // The authority signs all of it.
            for (var at = certified.AuthenticationBlob.Length - 1; at >= 0; at -= 7)
            {
                var tampered = (byte[])certified.AuthenticationBlob.Clone();
                tampered[at] ^= 1;
                Assert.ThrowsAny<WireFormatException>(() => HostKey.Parse(tampered));
            }

            using var other = UserKey.Generate();
            Fails(SshCryptoError.InvalidUserKey, () => other.WithCertificate(line));
        }
    }

    [Fact]
    public void HostCertificates()
    {
        using var key = UserKey.Generate();
        var host = HostKey.Parse(Certificate(key, 2));
        Assert.True(host.Certificate!.IsHost);
        Assert.Equal(ulong.MaxValue, host.Certificate.ValidBefore);
        var line = $"x {Convert.ToBase64String(host.Blob)}";
        Fails(SshCryptoError.InvalidUserKey, () => key.WithCertificate(line));

        // No critical option is defined for hosts: one voids the certificate.
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Certificate(key, 2, options: ["mine@example.com"])));
    }

    /// <summary>Round 3 bug: any certificate type but 2 passed for a user certificate.</summary>
    [Fact]
    public void UnknownCertificateTypes()
    {
        using var key = UserKey.Generate();
        HostKey.Parse(Certificate(key, 1));
        foreach (var kind in new uint[] { 0, 3, uint.MaxValue })
        {
            Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Certificate(key, kind)));
        }
    }

    /// <summary>Round 11 bug: a certificate with options that OpenSSH does not define could not be attached.</summary>
    [Fact]
    public void OtherOptions()
    {
        using var key = UserKey.Generate();
        var blob = Certificate(key, 1, options: ["mine@example.com"]);
        var certified = key.WithCertificate($"x {Convert.ToBase64String(blob)}");
        Assert.Equal(["mine@example.com"], certified.Certificate!.Certificate!.CriticalOptions.Select(o => o.Name));
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Certificate(key, 1, options: ["a", "a"])));
    }

    [Fact]
    public void ACertificateDoesNotCertify()
    {
        using var key = UserKey.Generate();
        var authority = Certificate(key, 1);
        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(Certificate(key, 1, authority: authority)));

        // Nor does a deep chain of them take the stack.
        for (var i = 0; i < 20; i++)
        {
            authority = Certificate(key, 1, authority: authority);
        }

        Fails(SshCryptoError.InvalidHostKey, () => HostKey.Parse(authority));
    }

    [Theory]
    [InlineData("")]
    [InlineData("ecdsa-sha2-nistp256-cert-v01@openssh.com")]
    [InlineData("ecdsa-sha2-nistp256-cert-v01@openssh.com !!!")]
    [InlineData("ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA")]
    public void MalformedCertificateLines(string line)
    {
        using var key = UserKey.Generate();
        Assert.ThrowsAny<WireFormatException>(() => key.WithCertificate(line));
    }

    /// <summary>
    /// Keys and certificates of OpenSSH's <c>ssh-keygen</c>, whose path is in <c>IRONSSH_TEST_SSH_KEYGEN</c>.
    /// </summary>
    [SkippableFact]
    public void SshKeygen()
    {
        var program = Environment.GetEnvironmentVariable("IRONSSH_TEST_SSH_KEYGEN");
        Skip.If(string.IsNullOrEmpty(program), "IRONSSH_TEST_SSH_KEYGEN is not set");
        var directory = Directory.CreateTempSubdirectory("ironssh-keys-");
        try
        {
            string[][] types =
            [
                ["rsa", "1024"], ["rsa", "2048"], ["rsa", "2049"], ["rsa", "3072"], ["ecdsa", "256"], ["ecdsa", "384"],
                ["ecdsa", "521"],
            ];
            using var authority = UserKey.Generate(KeyType.EcdsaNistP384);
            File.WriteAllText(Path.Combine(directory.FullName, "ca.pub"), authority.AuthorizedKeyLine);
            foreach (var type in types)
            {
                var name = string.Concat(type);
                Run("-q", "-t", type[0], "-b", type[1], "-N", "", "-C", "it's a comment", "-f", name);
                using var key = UserKey.Parse(Read(name));
                Assert.Equal(Read(name + ".pub").Trim(), key.AuthorizedKeyLine);
                Assert.Contains(key.Fingerprint, Run("-l", "-f", name));
                foreach (var algorithm in key.KeyType.SignatureAlgorithms)
                {
                    HostKey.Parse(key.PublicKeyBlob).Verify(algorithm, "data"u8, key.Sign(algorithm, "data"u8));
                }

                // OpenSSH reads what this writes, in its own file, whose permissions it accepts.
                File.WriteAllText(Path.Combine(directory.FullName, name), key.ExportOpenSsh());
                Assert.Equal(key.AuthorizedKeyLine, Run("-y", "-f", name).Trim());

                // Certificates, both ways: signed by an OpenSSH authority, and read by OpenSSH.
                Run("-q", "-s", name, "-I", "id", "-n", "alice,bob", "-V", "-1h:+1h", "-O", "force-command=ls -l", name + ".pub");
                var certified = key.WithCertificate(Read(name + "-cert.pub"));
                var certificate = HostKey.Parse(certified.AuthenticationBlob).Certificate!;
                Assert.Equal(["alice", "bob"], certificate.Principals);
                Assert.Equal(Write(w => w.WriteSshString("ls -l")), certificate.CriticalOptions.Single().Data);
                Assert.True(certificate.IsValidAt(DateTimeOffset.UtcNow));

                var issued = authority.SignUserCertificate(
                    HostKey.Parse(key.PublicKeyBlob),
                    UserCertificateOptions.Create("my id", ["carol"], TimeSpan.FromHours(1)) with { SourceAddress = "10.0.0.1/32" });
                File.WriteAllText(Path.Combine(directory.FullName, name + "i-cert.pub"), issued + "\n");
                var shown = Run("-L", "-f", name + "i-cert.pub");
                foreach (var expected in new[]
                {
                    authority.Fingerprint, "\"my id\"", "carol", "source-address 10.0.0.1/32", "permit-user-rc",
                })
                {
                    Assert.Contains(expected, shown);
                }
            }
        }
        finally
        {
            directory.Delete(true);
        }

        string Read(string name) => File.ReadAllText(Path.Combine(directory.FullName, name));

        string Run(params string[] arguments)
        {
            using var process = Process.Start(new ProcessStartInfo(program!, arguments)
            {
                WorkingDirectory = directory.FullName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
            })!;
            process.StandardInput.Close();
            var error = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"{string.Join(' ', arguments)}: {error.Result}");
            return output;
        }
    }

    private static byte[] Certificate(UserKey key, uint kind, string[]? options = null, byte[]? authority = null)
    {
        var writer = new WireWriter();
        writer.WriteSshString(key.KeyType.Name + Suffix);
        writer.WriteSshBytes(new byte[32]);
        writer.WriteBytes(key.PublicKeyBlob.AsSpan(4 + key.KeyType.Name.Length));
        writer.WriteUInt64BigEndian(1);
        writer.WriteUInt32BigEndian(kind);
        writer.WriteSshString("id");
        writer.WriteSshBytes([]);
        writer.WriteUInt64BigEndian(0);
        writer.WriteUInt64BigEndian(ulong.MaxValue);
        writer.WriteSshBytes(Write(w =>
        {
            foreach (var option in options ?? [])
            {
                w.WriteSshString(option);
                w.WriteSshBytes([]);
            }
        }));
        writer.WriteSshBytes([]);
        writer.WriteSshBytes([]);
        writer.WriteSshBytes(authority ?? key.PublicKeyBlob);
        writer.WriteSshBytes(key.Sign(key.KeyType.Name, writer.ToArray()));
        return writer.ToArray();
    }
}
