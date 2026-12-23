using System.Security.Cryptography;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Xunit;
using static Devolutions.IronSsh.Connector.KnownHosts;
using static Devolutions.IronSsh.Connector.KnownHostStatus;

namespace Devolutions.IronSsh.Tests.Connector;

public class KnownHostsTests
{
    // Made with ssh-keygen: two throwaway authorities and a host key (public parts only). The host certificates are for
    // `server.example` and `10.0.0.1`, the user certificate for `server.example`; all are valid from 2020-01-01 to 2030-01-01.
    private const string Authority =
        "AAAAC3NzaC1lZDI1NTE5AAAAICCUuBJw6pDNXiCfXNbKLe1N1uXfrlR95MPlxzkuKVHY";

    private const string Authority2 =
        "AAAAC3NzaC1lZDI1NTE5AAAAINJh3jafXpE1ksbVrHoX3YD6B6IqJqEKu2rQDR9OJNTP";

    private const string PlainKey =
        "AAAAC3NzaC1lZDI1NTE5AAAAILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/";

    private const string HostCertificate =
        "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDHX4KiGTAI/yJGvuiZrVuo8l2X4zn11CWS+ORE4DIScAAAA"
        + "ILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAACAAAACXRlc3QtaG9zdAAAAB4AAAAOc2VydmVyLmV4"
        + "YW1wbGUAAAAIMTAuMC4wLjEAAAAAXgwnUAAAAABw3B7QAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAglLgScOqQ"
        + "zV4gn1zWyi3tTdbl365UfeTD5cc5LilR2AAAAFMAAAALc3NoLWVkMjU1MTkAAABAx4lA3ZZxiqMDFZLvN33NbcZjKBqChw+sBh5t"
        + "/Bz8zy0uIvnWYdLwP3zWZT0ZRFXZd7JjvyXgdh5qcOQOjqnMBQ==";

    private const string UserCertificate =
        "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIORSM2iX9w42YY9sfYwEDontrqB0dbzDGVRMvsgvzNRvAAAA"
        + "ILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAABAAAACXRlc3QtdXNlcgAAABIAAAAOc2VydmVyLmV4"
        + "YW1wbGUAAAAAXgwnUAAAAABw3B7QAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAglLgScOqQzV4gn1zWyi3tTdbl"
        + "365UfeTD5cc5LilR2AAAAFMAAAALc3NoLWVkMjU1MTkAAABAHTBjo9RZchfMYu3uJcwTJADhKlr9hgMRO//EMlh495ZgPtouoX4x"
        + "iPDj2qXc9ZAGGCuYMDgo9Ak4ayiPOFFbBw==";

    private const string HostCertificate2 =
        "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIK8gjnjWCH+eZTXu/pkTmm3GrEikL8J8z3n82s0tVWOPAAAA"
        + "ILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAACAAAACG90aGVyLWNhAAAAEgAAAA5zZXJ2ZXIuZXhh"
        + "bXBsZQAAAABeDCdQAAAAAHDcHtAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAINJh3jafXpE1ksbVrHoX3YD6B6Iq"
        + "JqEKu2rQDR9OJNTPAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBqZvx3Z/9VnZKMf1TqGe8UMIOP4egfFz503Lch1rc0zvwb7kwVf2kD"
        + "Xx+UStRsnG9hjUOTGiRSNL1ZcvkDTSsL";

    private const long In2023 = 1_700_000_000;
    private static readonly SshAlgorithms Algorithms = NativeAlgorithms.Default;

    [Fact]
    public void PlainPatternsPortsAndStatus()
    {
        var (key, other) = (Ed25519(1), Ed25519(2));
        var known = Parse($"""
            # comment
            {FormatLine("server", key)}
            {FormatLine(HostName("server", 2222), other)}
            bad line
            *.example.com,!evil.example.com ssh-ed25519 {Convert.ToBase64String(key.Blob)}
            """);
        Assert.Equal(1, known.SkippedLines);
        Assert.Equal(Trusted, known.Check("server", key));
        Assert.Equal(Trusted, known.Check("SERVER", key));
        Assert.Equal(Changed, known.Check("server", other));
        Assert.Equal(Trusted, known.Check("[server]:2222", other));
        Assert.Equal(Changed, known.Check("[server]:2222", key));
        Assert.Equal(Unknown, known.Check("unknown", key));
        Assert.Equal(Trusted, known.Check("a.example.com", key));
        Assert.Equal(Unknown, known.Check("evil.example.com", key));
        Assert.Equal(["ssh-ed25519"], known.KeyTypes("server"));
        Assert.Equal("h", HostName("h", 22));
    }

    [Fact]
    public void HashedEntriesAndRevocation()
    {
        var (key, revoked) = (Ed25519(3), Ed25519(4));
        var salt = "0123456789abcdef0123"u8.ToArray();
#pragma warning disable CA5350 // The format of the file.
        var hash = HMACSHA1.HashData(salt, "hidden.example"u8);
#pragma warning restore CA5350
        var known = Parse($"""
            |1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)} ssh-ed25519 {Convert.ToBase64String(key.Blob)}
            @revoked {FormatLine("*", revoked)}
            """);
        Assert.Equal(0, known.SkippedLines);
        Assert.Equal(Trusted, known.Check("hidden.example", key));
        Assert.Equal(Unknown, known.Check("other.example", key));
        Assert.Equal(Revoked, known.Check("hidden.example", revoked));
        Assert.Equal(Revoked, known.Check("anything", revoked));
    }

    /// <summary>Some clients list an RSA key under the algorithm of its signatures.</summary>
    [Theory]
    [InlineData("rsa-sha2-256")]
    [InlineData("rsa-sha2-512")]
    public void SignatureAlgorithmsForKeyTypes(string type)
    {
        using var rsa = UserKey.Generate(KeyType.Rsa);
        using var otherRsa = UserKey.Generate(KeyType.Rsa);
        var (key, other) = (HostKey.Parse(rsa.PublicKeyBlob), HostKey.Parse(otherRsa.PublicKeyBlob));
        var text = $"server {type} {Convert.ToBase64String(key.Blob)}\n";
        var known = Parse(text);
        Assert.Equal(0, known.SkippedLines);
        Assert.Equal(Trusted, known.Check("server", key));
        Assert.Equal(Changed, known.Check("server", other));
        Assert.Equal(["ssh-rsa"], known.KeyTypes("server"));
        Assert.Equal(text, Remember(text, "server", key));
        Assert.Equal(FormatLine("server", other) + "\n", Remember(text, "server", other));
        Assert.Equal(1, Parse($"server {type} {Convert.ToBase64String(Ed25519(5).Blob)}").SkippedLines);
    }

    /// <summary>
    /// Some Windows programs write a byte order mark at the start of a file in UTF-8. The host of the first line was unknown
    /// then, and a changed key passed for that of a new host.
    /// </summary>
    [Fact]
    public void AByteOrderMarkHidesNoHost()
    {
        var (key, other) = (Ed25519(1), Ed25519(2));
        var text = "\uFEFF" + FormatLine("server", key) + "\n";
        var known = Parse(text);
        Assert.Equal(Trusted, known.Check("server", key));
        Assert.Equal(Changed, known.Check("server", other));
        Assert.Equal(FormatLine("server", other) + "\n", Remember(text, "server", other));
        Assert.Equal(Revoked, Parse("\uFEFF@revoked " + FormatLine("*", key)).Check("server", key));
    }

    [Theory]
    [InlineData("server ssh-rsa KEY")]
    [InlineData("server ssh-ed25519 !!!!")]
    [InlineData("server ssh-ed25519")]
    [InlineData("@other server ssh-ed25519 KEY")]
    [InlineData("@revoked")]
    [InlineData("|1|AAAA ssh-ed25519 KEY")]
    [InlineData("|1|*|AAAA ssh-ed25519 KEY")]
    public void BadLinesAreSkipped(string line) =>
        Assert.Equal(1, Parse(line.Replace("KEY", Convert.ToBase64String(Ed25519(5).Blob))).SkippedLines);

    [Theory]
    [InlineData("*", "anything", true)]
    [InlineData("*", "", true)]
    [InlineData("a?c", "abc", true)]
    [InlineData("a?c", "abbc", false)]
    [InlineData("*.b.*", "x.b.y", true)]
    [InlineData("*.b", "x.c", false)]
    [InlineData("10.0.*", "10.0.0.1", true)]
    [InlineData("a*b*c", "aXbXbXc", true)]
    public void Wildcards(string pattern, string text, bool expected) =>
        Assert.Equal(expected, WildcardMatch(pattern, text));

    [Fact]
    public void CertificateAuthorities()
    {
        var known = Parse($"@cert-authority *.example,[10.0.0.*]:2222 ssh-ed25519 {Authority}");
        var certificate = Key(HostCertificate);
        Assert.True(known.HasAuthority("server.example"));
        Assert.False(known.HasAuthority("other.org"));
        Assert.Equal(Trusted, CheckAt(known, "server.example", certificate));
        Assert.Equal(Trusted, CheckAt(known, "[10.0.0.1]:2222", certificate));

        // Not a principal, expired, not yet valid, a user certificate.
        Assert.Equal(InvalidCertificate, CheckAt(known, "other.example", certificate));
        Assert.Equal(InvalidCertificate, CheckAt(known, "server.example", certificate, 1_900_000_000));
        Assert.Equal(InvalidCertificate, CheckAt(known, "server.example", certificate, 1_500_000_000));
        Assert.Equal(InvalidCertificate, CheckAt(known, "server.example", Key(UserCertificate)));

        // Another authority is not trusted; nor is the plain key, which no line lists.
        Assert.Equal(Unknown, CheckAt(known, "server.example", Key(HostCertificate2)));
        Assert.Equal(Unknown, CheckAt(known, "server.example", Key(PlainKey)));
    }

    [Fact]
    public void CertificatesAndPlainLines()
    {
        // A certificate from an unknown authority still passes when its key is listed; a revoked authority or key does not.
        var certificate = Key(HostCertificate);
        var plain = Parse($"server.example ssh-ed25519 {PlainKey}");
        Assert.Equal(Trusted, CheckAt(plain, "server.example", Key(HostCertificate2)));
        foreach (var revoked in new[] { Authority, PlainKey })
        {
            var known = Parse($"@cert-authority * ssh-ed25519 {Authority}\n@revoked * ssh-ed25519 {revoked}\n");
            Assert.Equal(Revoked, CheckAt(known, "server.example", certificate));
        }

        // Lines are written for the certified key.
        Assert.Equal($"server.example ssh-ed25519 {PlainKey}", FormatLine("server.example", certificate));
        Assert.Equal(
            $"@cert-authority *.example ssh-ed25519 {Authority2}", FormatAuthorityLine("*.example", Key(Authority2)));
        Assert.Equal("h", BareHost("[h]:22"));
        Assert.Equal("h", BareHost("h"));
    }

    /// <summary>
    /// Round 6 bug: a host on another port was only looked up as <c>[host]:port</c>, so one known on port 22, or covered by
    /// the pattern of an authority, was unknown there.
    /// </summary>
    [Fact]
    public void AnotherPortFallsBackToTheHost()
    {
        var (key, other, revoked) = (Ed25519(1), Ed25519(2), Ed25519(3));
        var known = Parse($"{FormatLine("server", key)}\n@revoked {FormatLine("server", revoked)}\n");
        var name = HostName("server", 2222);
        Assert.Equal(Trusted, known.Check(name, key));
        Assert.Equal(Revoked, known.Check(name, revoked));

        // The server on port 22 does not say which key the one on 2222 has.
        Assert.Equal(Unknown, known.Check(name, other));
        Assert.Equal(["ssh-ed25519"], known.KeyTypes(name));
        Assert.Equal(Unknown, known.Check(HostName("other", 2222), key));

        known = Parse($"@cert-authority *.example ssh-ed25519 {Authority}\n");
        name = HostName("server.example", 2222);
        Assert.True(known.HasAuthority(name));
        Assert.Equal(Trusted, CheckAt(known, name, Key(HostCertificate)));
    }

    /// <summary>A host known by a key that this side cannot check must not look like a new one.</summary>
    [Fact]
    public void KeysOfOtherTypesStillCount()
    {
        const string SecurityKey = "sk-ssh-ed25519@openssh.com";
        var blob = Crypto.KeyTests.Write(w =>
        {
            w.WriteSshString(SecurityKey);
            w.WriteSshBytes(new byte[32]);
            w.WriteSshString("ssh:");
        });
        var known = Parse($"server {SecurityKey} {Convert.ToBase64String(blob)}");
        Assert.Equal(0, known.SkippedLines);
        Assert.Equal(Changed, known.Check("server", Ed25519(1)));
    }

    /// <summary>A host certificate made for a pattern, as OpenSSH allows (round 6 bug).</summary>
    [Fact]
    public void AHostCertificateForAPattern()
    {
        using var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var host = UserKey.Generate(NativeAlgorithms.Ed25519);
        var certificate = HostKey.Parse(
            TestCertificate.Create(host, authority, TestCertificate.Host, ["*.Example.test"]), Algorithms);
        var known = Parse(FormatAuthorityLine("*", HostKey.Parse(authority.PublicKeyBlob, Algorithms)));
        Assert.Equal(Trusted, known.Check("a.example.test", certificate));
        Assert.Equal(InvalidCertificate, known.Check("a.example.org", certificate));
    }

    private static KnownHosts Parse(string text) => KnownHosts.Parse(text, Algorithms);

    private static KnownHostStatus CheckAt(KnownHosts known, string name, HostKey key, long now = In2023) =>
        known.Check(name, key, DateTimeOffset.FromUnixTimeSeconds(now));

    private static HostKey Key(string base64) => HostKey.Parse(Convert.FromBase64String(base64), Algorithms);

    private static HostKey Ed25519(byte value) => HostKey.Parse(
        Crypto.KeyTests.Write(w =>
        {
            w.WriteSshString("ssh-ed25519");
            w.WriteSshBytes(Enumerable.Repeat(value, 32).ToArray());
        }),
        Algorithms);

    /// <summary>What a program keeps once the user accepted a key, first with a new host, then with a changed key.</summary>
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void RememberedKeys(string newLine)
    {
        var (first, second) = (UserKey.Generate(NativeAlgorithms.Ed25519), UserKey.Generate(NativeAlgorithms.Ed25519));
        var other = UserKey.Generate(KeyType.EcdsaNistP256);
        HostKey Public(UserKey key) => HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default);
        KnownHostStatus Check(string text, string name, UserKey key) =>
            KnownHosts.Parse(text, NativeAlgorithms.Default).Check(name, Public(key));

        const string Name = "[server.example]:2222";
        var text = Remember("", Name, Public(first));
        Assert.Equal(FormatLine(Name, Public(first)) + "\n", text);
        Assert.Equal(text, Remember(text, Name, Public(first)));

        // Hashed as ssh-keygen -H does, for "hashed.example".
        var salt = Convert.ToBase64String(new byte[20]);
#pragma warning disable CA5350 // The format of the file.
        var hash = Convert.ToBase64String(HMACSHA1.HashData(new byte[20], "hashed.example"u8));
#pragma warning restore CA5350
        text = string.Join(newLine,
            "# comment",
            FormatLine($"Server.example,{Name},alias.example", Public(first)) + " a comment",
            FormatLine(Name, Public(other)),
            FormatLine("*.wild.example,!no.wild.example", Public(first)),
            "@revoked " + FormatLine("*", Public(other)),
            FormatLine($"|1|{salt}|{hash}", Public(first)),
            "not a line",
            "",
            "");
        var changed = Remember(text, Name, Public(second));
        Assert.Equal(
            text[..^newLine.Length].Replace($"Server.example,{Name},alias", "Server.example,alias", StringComparison.Ordinal)
                + FormatLine(Name, Public(second)) + newLine,
            changed);
        Assert.Equal(Trusted, Check(changed, Name, second));
        Assert.Equal(Changed, Check(changed, Name, first));
        Assert.Equal(Trusted, Check(changed, "server.example", first));
        Assert.Equal(Trusted, Check(changed, "alias.example", first));

        changed = Remember(changed, "hashed.example", Public(second));
        Assert.DoesNotContain("|1|", changed);
        Assert.Equal((Trusted, Changed), (Check(changed, "hashed.example", second), Check(changed, "hashed.example", first)));
        changed = Remember(changed, "a.wild.example", Public(second));
        Assert.Equal((Trusted, Trusted), (Check(changed, "a.wild.example", second), Check(changed, "b.wild.example", first)));
    }

    [Theory]
    [InlineData("a b")]
    [InlineData("a,b")]
    [InlineData("*")]
    [InlineData("a\n@cert-authority")]
    [InlineData("")]
    public void NamesThatALineCannotHold(string name) => Assert.ThrowsAny<ArgumentException>(
        () => Remember("", name, HostKey.Parse(Convert.FromBase64String(PlainKey), NativeAlgorithms.Default)));
}
