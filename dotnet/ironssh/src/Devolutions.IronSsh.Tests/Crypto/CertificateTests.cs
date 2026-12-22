using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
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

    /// <summary>Keys and certificates, both from OpenSSH and given to it.</summary>
    [SkippableTheory]
    [InlineData("rsa", "1024")]
    [InlineData("rsa", "2049")]
    [InlineData("rsa", "3072")]
    [InlineData("ecdsa", "256")]
    [InlineData("ecdsa", "384")]
    [InlineData("ecdsa", "521")]
    [InlineData("ed25519", "256")]
    public void OpenSshKeygen(string type, string bits)
    {
        using var keygen = new Keygen();
        Skip.If(type == "ed25519" && !NativeAlgorithms.IsSupported, "no Ed25519 here");
        var algorithms = NativeAlgorithms.Default;
        keygen.Run("-q", "-t", type, "-b", bits, "-N", "", "-C", "it's a comment", "-f", "key");
        using var key = UserKey.Parse(keygen.Read("key"), null, algorithms);
        var publicKey = HostKey.Parse(key.PublicKeyBlob, algorithms);
        Assert.Equal(keygen.Read("key.pub").Trim(), key.AuthorizedKeyLine);
        Assert.Contains(key.Fingerprint, keygen.Run("-l", "-f", "key"));
        foreach (var algorithm in key.KeyType.SignatureAlgorithms)
        {
            publicKey.Verify(algorithm, "data"u8, key.Sign(algorithm, "data"u8));
        }

        // OpenSSH reads what this writes, in its own file, whose permissions it accepts, and signs with it.
        keygen.Write("key", key.ExportOpenSsh());
        Assert.Equal(key.AuthorizedKeyLine, keygen.Run("-y", "-f", "key").Trim());
        keygen.Run("-q", "-s", "key", "-I", "id", "-n", "alice,bob", "-V", "-1h:+1h", "-O", "force-command=ls -l", "key.pub");
        var certified = key.WithCertificate(keygen.Read("key-cert.pub"), algorithms);
        var certificate = HostKey.Parse(certified.AuthenticationBlob, algorithms).Certificate!;
        Assert.Equal(["alice", "bob"], certificate.Principals);
        Assert.Equal(Write(w => w.WriteSshString("ls -l")), certificate.CriticalOptions.Single().Data);
        Assert.True(certificate.IsValidAt(DateTimeOffset.UtcNow));

        // And it reads a certificate that this key signed.
        var options = UserCertificateOptions.Create("my id", ["carol"], TimeSpan.FromHours(1)) with
        {
            SourceAddress = "10.0.0.1/32",
        };
        keygen.Write("issued-cert.pub", key.SignUserCertificate(publicKey, options) + "\n");
        var shown = keygen.Run("-L", "-f", "issued-cert.pub");
        foreach (var expected in new[] { key.Fingerprint, "\"my id\"", "carol", "source-address 10.0.0.1/32", "permit-user-rc" })
        {
            Assert.Contains(expected, shown);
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
