using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Kerberos.Pkinit;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>Logons with a certificate, at a KDC in memory.</summary>
public sealed class PkinitTests
{
    private const uint UntrustedKdc = 0x80090359;

    /// <summary>RFC 4556, appendix B.</summary>
    [Theory]
    [InlineData(256, 0, "5EE50D675C809FE59E4A7762C54B65837547EAFB159BD8CDC75FFCA5911E4C41")]
    [InlineData(128, 0, "ACF7707C08973DDFDB27CD361442CCFBA355C8884CB472F37DA636D07D56787E")]
    [InlineData(128, 17, "C442DA585FCB80E43B47946F254093E37329D99001380DB78371DB3ACF5C797E")]
    [InlineData(77, 17, "0053953B84C896F4EB385C3F2E751C4A590ED6FFADCA6FF64F47EBEB8D780FFC")]
    public void DerivesTheAgreedKey(int length, int modulus, string expected)
    {
        // Zeros, or the bytes from 0 to 16 again and again.
        var secret = Enumerable.Range(0, length).Select(i => (byte)(modulus == 0 ? 0 : i % modulus)).ToArray();
        var value = Convert.FromHexString(expected);
        foreach (var type in EncryptionType.All)
        {
            using var key = type.DeriveAgreedKey(secret);
            Assert.Equal(value[..type.KeyLength], key.Value.ToArray());
        }
    }

    [Theory]
    [InlineData("nistP256", "nistP256", 18, SecurityPackage.Kerberos)]
    [InlineData("nistP384", "rsa", 17, SecurityPackage.Negotiate)]
    [InlineData("nistP521", "nistP384", 20, SecurityPackage.Kerberos)]
    [InlineData("rsa", "nistP521", 19, SecurityPackage.Negotiate)]
    [InlineData("rsa", "rsa", 18, SecurityPackage.Kerberos)]
    public async Task LogsOn(string userKey, string kdcKey, int type, SecurityPackage package)
    {
        using var user = TestPki.IssueUser(userKey);
        using var certificate = TestPki.Issue(kdcKey, static names => names.AddDnsName("EXAMPLE.com"));
        var pkinit = new PkinitKdc(certificate, user);
        var kdc = new TestKdc { Pkinit = pkinit, AccountKeyType = EncryptionType.Find(type)! };
        using var client = Create(kdc, user, package: package);
        using var server = SspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = TestKdc.Service });
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Peers.ExchangeMessages(client, server);
        Assert.Equal(2, kdc.Authentications);
        Assert.Equal(["nistP256"], pkinit.Attempts);
    }

    /// <summary>KDCs have their own mind about the digest, and old ones know only SHA-1.</summary>
    [Theory]
    [InlineData("rsa", "SHA1")]
    [InlineData("rsa", "SHA384")]
    [InlineData("rsa", "SHA512")]
    [InlineData("nistP256", "SHA1")]
    [InlineData("nistP384", "SHA512")]
    public async Task TakesTheSignaturesOfKdcs(string key, string digest)
    {
        using var certificate = TestPki.Issue(key, static names => names.AddDnsName("example.com"));
        var algorithm = new SignatureAlgorithm(
            key == "rsa",
            new[] { DigestAlgorithm.Sha1, DigestAlgorithm.Sha384, DigestAlgorithm.Sha512 }.Single(one => one.Name.Name == digest));
        using var client = Create(
            new TestKdc { Pkinit = new PkinitKdc(certificate, TestPki.User) { Algorithm = algorithm } }, TestPki.User);
        await client.StepAsync(default);
    }

    /// <summary>The account is that of the certificate, unless the caller names one.</summary>
    [Theory]
    [InlineData("", "", "alice@example.com")]
    [InlineData("alice", "EXAMPLE", null)]
    [InlineData("alice@example.com", "", null)]
    public async Task KnowsTheAccount(string user, string domain, string? name)
    {
        using var certificate = TestPki.IssueUser("nistP256", name);
        var kdc = new TestKdc { Pkinit = new PkinitKdc(TestPki.Kdc, certificate) };
        using var client = Create(kdc, certificate, new NetworkCredential(user, string.Empty, domain));
        await client.StepAsync(default);
        Assert.All(kdc.Requests, static request => Assert.Equal(TestKdc.Realm, request.Realm));
    }

    [Theory]
    [InlineData("nistP384", 2)]
    [InlineData("nistP521", 3)]
    [InlineData("none", 3)]
    public async Task GoesOnToACurveThatTheKdcAccepts(string curve, int attempts)
    {
        var pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User) { Curves = [curve] };
        using var client = Create(new TestKdc { Pkinit = pkinit }, TestPki.User);
        if (curve == "none")
        {
            var error = await RefusesAsync(client, SecurityError.Other);
            Assert.Contains("(Kerberos error 65)", error.Message, StringComparison.Ordinal);
        }
        else
        {
            await client.StepAsync(default);
        }

        Assert.Equal(attempts, pkinit.Attempts.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignsWhatTheKdcGives(bool isEmpty)
    {
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User) { FreshnessToken = isEmpty ? [] : [1, 2, 3, 4] },
        };
        using var client = Create(kdc, TestPki.User);
        await client.StepAsync(default);
    }

    [Fact]
    public async Task TakesTheTimeOfTheKdc()
    {
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User),
            ClockOffset = TimeSpan.FromHours(3),
        };
        using var client = Create(kdc, TestPki.User);
        await client.StepAsync(default);
        Assert.Equal(3, kdc.Authentications);
    }

    /// <summary>The error with the time of the KDC is not signed: it must not make an old certificate valid again.</summary>
    [Fact]
    public async Task ChecksTheCertificateAtItsOwnTime()
    {
        using var certificate = TestPki.Issue(names: static names => names.AddDnsName("example.com"), end: -1 / 24.0);
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(certificate, TestPki.User),
            ClockOffset = TimeSpan.FromHours(-3),
        };
        using var client = Create(kdc, TestPki.User);
        var error = await RefusesAsync(client, SecurityError.Other);
        Assert.Equal(UntrustedKdc, error.Status);
    }

    /// <summary>
    /// The KDC gives a ticket for the password of the account to anyone, or says that it has no key for the account, as
    /// Windows Server 2016 does.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignsWhateverTheFirstAnswerIs(bool isError)
    {
        var requests = 0;
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User),
            RequiresPreAuthentication = false,
            Refuse = type => type == KdcRequest.Authentication && requests++ == 0 && isError
                ? KerberosErrorCode.EncryptionTypeUnsupported
                : null,
        };
        using var client = Create(kdc, TestPki.User);
        await client.StepAsync(default);
        Assert.Equal(2, requests);
    }

    public static TheoryData<string, bool> KdcCertificates => new()
    {
        { "realm", true },
        { "principal", true },
        { "principal of another service", false },
        { "principal of another realm", false },
        { "principal without the purpose", false },
        { "other name", false },
        { "no name", false },
        { "host name, not told", false },
        { "host name", true },
        { "host name of another", false },
        { "host name without the purpose", false },
        { "not for signatures", false },
        { "expired", false },
        { "other authority", false },
        { "no authority", false },
    };

    /// <summary>Not every certificate of a trusted authority is one of the KDC.</summary>
    [Theory]
    [MemberData(nameof(KdcCertificates))]
    public async Task KnowsTheCertificatesOfAKdc(string kind, bool isAccepted)
    {
        const string clientPurpose = "1.3.6.1.5.5.7.3.2";
        const string serverPurpose = KdcCertificate.ServerPurpose;
        using var other = TestPki.CreateAuthority("CN=Another root");
        using var certificate = kind switch
        {
            "principal" => TestPki.Issue(principal: "krbtgt/EXAMPLE.COM"),
            "principal of another service" => TestPki.Issue(principal: "host/EXAMPLE.COM"),
            "principal of another realm" => TestPki.Issue(principal: "krbtgt/OTHER.COM"),
            "principal without the purpose" => TestPki.Issue(principal: "krbtgt/EXAMPLE.COM", purposes: [serverPurpose]),
            "other name" => TestPki.Issue(names: static names => names.AddDnsName("other.example.com")),
            "no name" => TestPki.Issue(),
            "host name of another" =>
                TestPki.Issue(names: static names => names.AddDnsName("www.example.com"), purposes: [serverPurpose]),
            "host name without the purpose" =>
                TestPki.Issue(names: static names => names.AddDnsName(TestPki.KdcHostName), purposes: [clientPurpose]),
            _ when kind.StartsWith("host name", StringComparison.Ordinal) =>
                TestPki.Issue(names: static names => names.AddDnsName(TestPki.KdcHostName), purposes: [serverPurpose]),
            _ => TestPki.Issue(
                names: static names => names.AddDnsName("example.com"),
                usage: kind == "not for signatures" ? X509KeyUsageFlags.KeyEncipherment : X509KeyUsageFlags.DigitalSignature,
                issuer: kind == "other authority" ? other : null,
                end: kind == "expired" ? -1 : 30),
        };
        using var client = Create(
            new TestKdc { Pkinit = new PkinitKdc(certificate, TestPki.User) },
            TestPki.User,
            hostName: kind.StartsWith("host name", StringComparison.Ordinal) && kind != "host name, not told"
                ? TestPki.KdcHostName
                : null,
            authorities: kind == "no authority" ? null : [TestPki.Authority]);
        if (isAccepted)
        {
            await client.StepAsync(default);
            return;
        }

        var error = await RefusesAsync(client, SecurityError.Other);
        Assert.Equal(UntrustedKdc, error.Status);
    }

    /// <summary>A KDC that the caller named may have the certificate of any server.</summary>
    [Theory]
    [InlineData("tcp://kdc.example.com", true)]
    [InlineData("udp://KDC.example.com:88", true)]
    [InlineData("https://kdc.example.com/KdcProxy", false)]
    [InlineData("tcp://192.0.2.1", false)]
    public async Task KnowsTheKdcOfTheUrl(string url, bool isAccepted)
    {
        using var certificate = TestPki.Issue(
            names: static names => names.AddDnsName(TestPki.KdcHostName), purposes: [KdcCertificate.ServerPurpose]);
        using var client = Create(
            new TestKdc { Pkinit = new PkinitKdc(certificate, TestPki.User) }, TestPki.User, url: new Uri(url));
        if (isAccepted)
        {
            await client.StepAsync(default);
        }
        else
        {
            await RefusesAsync(client, SecurityError.Other);
        }
    }

    /// <summary>The KDC sends the certificates that lead to the root, if they are for that.</summary>
    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    public async Task FollowsTheCertificatesInBetween(bool isAuthority, bool isSent, bool isAccepted)
    {
        using var between = TestPki.CreateAuthority($"CN=Between {isAuthority} {isSent}", TestPki.Authority, isAuthority);
        using var certificate = TestPki.Issue(names: static names => names.AddDnsName("example.com"), issuer: between);
        var pkinit = new PkinitKdc(certificate, TestPki.User)
        {
            AlterSigned = signed => isSent ? AddCertificate(signed, between.RawData) : signed,
        };
        using var client = Create(new TestKdc { Pkinit = pkinit }, TestPki.User);
        if (isAccepted)
        {
            await client.StepAsync(default);
        }
        else
        {
            await RefusesAsync(client, SecurityError.Other);
        }
    }

    /// <summary>Certificates that could all have signed each other lead to no end of ways, of which few are looked at.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    public async Task IsNotKeptBusyByCertificates(int names)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issued = TestPki.IssueWith(key, "CN=Test KDC", "CN=Loop 0", isAuthority: false);
        using var certificate = issued.CopyWithPrivateKey(key);
        var others = Enumerable.Range(0, 15).Select(index => TestPki.IssueWith(
            key, $"CN=Loop {index % names}", $"CN=Loop {(index + 1) % names}", isAuthority: true)).ToList();
        var pkinit = new PkinitKdc(certificate, TestPki.User)
        {
            AlterSigned = signed => others.Aggregate(signed, static (signed, other) => AddCertificate(signed, other.RawData)),
        };
        using var client = Create(new TestKdc { Pkinit = pkinit }, TestPki.User);
        var watch = Stopwatch.StartNew();
        var error = await RefusesAsync(client, SecurityError.Other);
        others.ForEach(static other => other.Dispose());

        Assert.Equal(UntrustedKdc, error.Status);
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(5));
    }

    [Theory]
    [InlineData(15, true)]
    [InlineData(16, false)]
    public async Task TakesSoManyCertificates(int others, bool isAccepted)
    {
        var pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User)
        {
            AlterSigned = signed => Enumerable.Repeat(TestPki.Authority.RawData, others).Aggregate(signed, AddCertificate),
        };
        using var client = Create(new TestKdc { Pkinit = pkinit }, TestPki.User);
        if (isAccepted)
        {
            await client.StepAsync(default);
        }
        else
        {
            await RefusesAsync(client, SecurityError.InvalidToken);
        }
    }

    /// <summary>An authority may be one for some purposes only.</summary>
    [Theory]
    [InlineData(KdcCertificate.KdcPurpose, false, true)]
    [InlineData(KdcCertificate.ServerPurpose, false, false)]
    [InlineData(KdcCertificate.ServerPurpose, true, true)]
    [InlineData(KdcCertificate.KdcPurpose, true, false)]
    public async Task LooksAtThePurposesInBetween(string purpose, bool isServer, bool isAccepted)
    {
        using var between = TestPki.CreateAuthority($"CN=Only {purpose}", TestPki.Authority, purpose: purpose);
        using var certificate = TestPki.Issue(
            names: names => names.AddDnsName(isServer ? TestPki.KdcHostName : "example.com"),
            purposes: isServer ? [KdcCertificate.ServerPurpose] : null,
            issuer: between);
        var pkinit = new PkinitKdc(certificate, TestPki.User) { AlterSigned = signed => AddCertificate(signed, between.RawData) };
        using var client = Create(
            new TestKdc { Pkinit = pkinit }, TestPki.User, hostName: isServer ? TestPki.KdcHostName : null);
        if (isAccepted)
        {
            await client.StepAsync(default);
            return;
        }

        var error = await RefusesAsync(client, SecurityError.Other);
        Assert.Equal(UntrustedKdc, error.Status);
    }

    /// <summary>The ticket of another account would let the server take the user for that one.</summary>
    [Theory]
    [InlineData("alice@example.com", "", true, null)]
    [InlineData("alice@example.com", "", false, SecurityError.Other)]
    [InlineData("alice", "EXAMPLE", true, null)]
    [InlineData("alice", "EXAMPLE", false, null)]
    [InlineData("ALICE", "EXAMPLE", false, null)]
    public async Task WantsTheKdcToConfirmTheAccount(string user, string domain, bool confirms, SecurityError? expected)
    {
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User),
            Confirm = request => confirms ? request : null,
        };
        using var client = Create(kdc, TestPki.User, new NetworkCredential(user, string.Empty, domain));
        if (expected is null)
        {
            await client.StepAsync(default);
            return;
        }

        var error = await RefusesAsync(client, expected.Value);
        Assert.Equal(UntrustedKdc, error.Status);
    }

    [Theory]
    [InlineData("alice@example.com", "", true, false, SecurityError.MessageAltered)]
    [InlineData("alice@example.com", "", true, true, SecurityError.MessageAltered)]
    [InlineData("alice@example.com", "", false, true, SecurityError.Other)]
    [InlineData("alice", "EXAMPLE", true, false, SecurityError.MessageAltered)]
    [InlineData("alice", "EXAMPLE", false, false, SecurityError.Other)]
    [InlineData("alice", "EXAMPLE", false, true, SecurityError.Other)]
    public async Task RefusesTheTicketOfAnotherAccount(
        string user, string domain, bool confirms, bool isHidden, SecurityError expected)
    {
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User),
            ClientName = "mallory",
            OtherClient = isHidden ? "alice" : null,
            Confirm = request => confirms ? [.. request[..^1], (byte)(request[^1] ^ 1)] : null,
        };
        using var client = Create(kdc, TestPki.User, new NetworkCredential(user, string.Empty, domain));

        await RefusesAsync(client, expected);
    }

    [Theory]
    [InlineData("nonce", SecurityError.MessageAltered)]
    [InlineData("point off the curve", SecurityError.InvalidToken)]
    [InlineData("point of another curve", SecurityError.InvalidToken)]
    [InlineData("point at infinity", SecurityError.InvalidToken)]
    [InlineData("compressed point", SecurityError.InvalidToken)]
    [InlineData("content", SecurityError.MessageAltered)]
    [InlineData("signature", SecurityError.MessageAltered)]
    [InlineData("type", SecurityError.InvalidToken)]
    [InlineData("used again", SecurityError.InvalidToken)]
    [InlineData("encrypted key", SecurityError.InvalidToken)]
    [InlineData("no answer", SecurityError.Other)]
    public async Task RefusesAnAnswerThatIsWrong(string fault, SecurityError expected)
    {
        var pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User)
        {
            ContentType = fault == "type" ? AuthPack.ContentType : KdcPublicKey.ContentType,
            AlterKey = key => fault switch
            {
                "nonce" => key with { Nonce = key.Nonce + 1 },
                "point off the curve" => key with { PublicKey = [4, .. Enumerable.Repeat((byte)1, 64)] },
                "point of another curve" => key with { PublicKey = [4, .. new byte[96]] },
                "point at infinity" => key with { PublicKey = [0] },
                "compressed point" => key with { PublicKey = [2, .. key.PublicKey[1..33]] },
                _ => key,
            },
            AlterSigned = signed => fault switch
            {
                "content" => Replace(signed, KdcPublicKey.ContentType),
                "signature" => [.. signed[..^1], (byte)(signed[^1] ^ 1)],
                _ => signed,
            },
            AlterAnswer = answer => fault switch
            {
                "used again" => PkinitKdc.Encode(PkinitMessages.DecodeReply(answer), new byte[32]),
                "encrypted key" => [0x81, 1, 0],
                _ => answer,
            },
        };
        var kdc = new TestKdc
        {
            Pkinit = pkinit,
            Alter = (type, reply) => fault == "no answer" && KerberosAsn.GetMessageType(reply) == KdcReply.Authentication
                ? (KdcReply.Decode(reply, KdcReply.Authentication) with { Data = [] }).Encode(KdcReply.Authentication)
                : reply,
        };
        using var client = Create(kdc, TestPki.User);
        await RefusesAsync(client, expected);

        // A byte in the middle of the public key.
        static byte[] Replace(byte[] signed, string type)
        {
            var oid = new AsnWriter(AsnEncodingRules.DER);
            oid.WriteObjectIdentifier(type);
            var copy = signed.ToArray();
            copy[signed.AsSpan().IndexOf(oid.Encode()) + 40] ^= 1;
            return copy;
        }
    }

    [Theory]
    [InlineData(16, SecurityError.Other)]
    [InlineData(24, SecurityError.LogonDenied)]
    [InlineData(62, SecurityError.LogonDenied)]
    [InlineData(70, SecurityError.LogonDenied)]
    [InlineData(72, SecurityError.LogonDenied)]
    [InlineData(75, SecurityError.LogonDenied)]
    [InlineData(77, SecurityError.LogonDenied)]
    public async Task TellsWhyTheKdcRefuses(int code, SecurityError expected)
    {
        var requests = 0;
        var kdc = new TestKdc
        {
            Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User),
            Refuse = _ => requests++ == 0 ? null : code,
        };
        using var client = Create(kdc, TestPki.User, package: SecurityPackage.Negotiate);
        var error = await RefusesAsync(client, expected);
        Assert.EndsWith($"(Kerberos error {code})", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("password", error.Message, StringComparison.Ordinal);
        Assert.True(kdc.IsDisposed);
    }

    [Fact]
    public void RefusesOptionsThatDoNotGoTogether()
    {
        using var withoutKey = X509CertificateLoader.LoadCertificate(TestPki.User.RawData);
        using var withoutName = TestPki.IssueUser("nistP256", name: null);
        var kdc = new TestKdc();
        Assert.Throws<ArgumentException>(() => Create(kdc, withoutKey));
        Assert.Throws<ArgumentException>(() => Create(kdc, withoutName));
        Assert.Throws<ArgumentException>(() => Create(kdc, TestPki.User, Peers.Account));
        Assert.Throws<NotSupportedException>(() => Create(kdc, TestPki.User, package: SecurityPackage.Ntlm));
        if (OperatingSystem.IsWindows())
        {
            Assert.Throws<NotSupportedException>(() => IronSspiSecurityContextFactory.Instance.CreateClient(
                new ClientSecurityOptions
                {
                    Backend = SecurityBackend.System,
                    Credential = Peers.Account,
                    TargetName = TestKdc.ServiceName,
                },
                new KerberosClientOptions { Certificate = TestPki.User }));
        }
    }

    [Fact]
    public async Task RefusesAnswersThatAreCutOff()
    {
        for (var (length, whole) = (0, 1); length < whole; length += length < 64 ? 1 : 7)
        {
            var error = await Record.ExceptionAsync(() => RunAsync(answer =>
            {
                // It is not always as long as the last one, as the signatures are not.
                whole = answer.Length;
                return answer[..Math.Min(length, whole - 1)];
            }));
            Assert.IsType<SecurityContextException>(error);
        }
    }

    [Fact]
    public async Task SurvivesAlteredAnswers()
    {
        byte[] values = [0x00, 0x01, 0x30, 0x7F, 0x80, 0xA0, 0xFF];
        var random = new Random(20261223);
        for (var round = 0; round < 600; round++)
        {
            var error = await Record.ExceptionAsync(() => RunAsync(answer =>
            {
                for (var count = random.Next(1, 4); count > 0; count--)
                {
                    answer[random.Next(answer.Length)] = values[random.Next(values.Length)];
                }

                return answer;
            }));
            Assert.True(error is null or SecurityContextException, error?.ToString());
        }
    }

    /// <summary>The parser alone, which sees more of what is altered than the client does before it gives up.</summary>
    [Fact]
    public void SurvivesAlteredSignedData()
    {
        var signed = CmsSignedData.Sign(KdcPublicKey.ContentType, [1, 2, 3], TestPki.Kdc);
        using (var data = CmsSignedData.Verify(signed, KdcPublicKey.ContentType))
        {
            Assert.Equal([1, 2, 3], data.Content);
            Assert.Equal(TestPki.Kdc.Thumbprint, data.Signer.Thumbprint);
            Assert.Empty(data.Others);
        }

        for (var index = 0; index < signed.Length; index++)
        {
            foreach (var mask in new byte[] { 0x01, 0x20, 0x80, 0xFF })
            {
                var copy = signed.ToArray();
                copy[index] ^= mask;
                var error = Record.Exception(() => CmsSignedData.Verify(copy, KdcPublicKey.ContentType).Dispose());
                Assert.True(
                    error is null or SecurityContextException or WireFormatException or AsnContentException, error?.ToString());
            }
        }
    }

    [Fact]
    public void RefusesTooManyCertificates()
    {
        var signed = CmsSignedData.Sign(KdcPublicKey.ContentType, [1], TestPki.Kdc);
        for (var count = 0; count < 16; count++)
        {
            signed = AddCertificate(signed, TestPki.Authority.RawData);
        }

        Assert.Throws<WireFormatException>(() => CmsSignedData.Verify(signed, KdcPublicKey.ContentType));
    }

    /// <summary>A file with a private key is no certificate, though .NET may load one as such.</summary>
    [Fact]
    public void RefusesOtherThingsAsCertificates()
    {
        var signed = CmsSignedData.Sign(KdcPublicKey.ContentType, [1], TestPki.Kdc);
        var file = TestPki.Kdc.Export(X509ContentType.Pfx);
        Assert.Throws<WireFormatException>(() => CmsSignedData.Verify(AddCertificate(signed, file), KdcPublicKey.ContentType));
    }

    private static async Task RunAsync(Func<byte[], byte[]> alter)
    {
        var pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User) { AlterAnswer = alter };
        using var client = Create(new TestKdc { Pkinit = pkinit }, TestPki.User);
        await client.StepAsync(default);
    }

    /// <summary>Puts one more certificate, which nobody signs, into the signed data.</summary>
    private static byte[] AddCertificate(byte[] signed, byte[] certificate)
    {
        var info = new AsnReader(signed, AsnEncodingRules.BER).ReadSequence();
        var type = info.ReadObjectIdentifier();
        var fields = info.ReadSequence(KerberosAsn.Tag(0)).ReadSequence();
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(type);
            using (writer.PushSequence(KerberosAsn.Tag(0)))
            using (writer.PushSequence())
            {
                while (fields.HasData)
                {
                    if (!fields.HasField(0))
                    {
                        writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
                        continue;
                    }

                    var items = fields.ReadSetOf(skipSortOrderValidation: true, KerberosAsn.Tag(0));
                    using (writer.PushSetOf(KerberosAsn.Tag(0)))
                    {
                        while (items.HasData)
                        {
                            writer.WriteEncodedValue(items.ReadEncodedValue().Span);
                        }

                        writer.WriteEncodedValue(certificate);
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static ISecurityContext Create(
        TestKdc kdc,
        X509Certificate2 certificate,
        NetworkCredential? account = null,
        SecurityPackage package = SecurityPackage.Kerberos,
        string? hostName = null,
        Uri? url = null) =>
        Create(kdc, certificate, hostName, [TestPki.Authority], account, package, url);

    private static ISecurityContext Create(
        TestKdc kdc,
        X509Certificate2 certificate,
        string? hostName,
        X509Certificate2Collection? authorities,
        NetworkCredential? account = null,
        SecurityPackage package = SecurityPackage.Kerberos,
        Uri? url = null) => ManagedSecurityContext.CreateClient(
        new ClientSecurityOptions
        {
            Package = package,
            Credential = account ?? new NetworkCredential(string.Empty, string.Empty),
            TargetName = TestKdc.ServiceName,
            KdcUrl = url,
        },
        () => kdc,
        new KerberosClientOptions { Certificate = certificate, KdcAuthorities = authorities, KdcHostName = hostName });

    private static async Task<SecurityContextException> RefusesAsync(ISecurityContext client, SecurityError expected)
    {
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(default));
        Assert.True(expected == error.Error, error.ToString());
        return error;
    }
}
