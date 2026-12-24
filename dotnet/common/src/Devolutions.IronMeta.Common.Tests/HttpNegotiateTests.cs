using System.Formats.Asn1;
using System.Net;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>Logins with tickets that have a PAC, over HTTP and without it.</summary>
[Collection(NativeHttpTests.Name)]
public sealed class HttpNegotiateTests
{
    private const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";
    private const string KerberosOid = "1.2.840.113554.1.2.2";
    private const string UserSid = "S-1-5-21-1-2-3-1105";

    [Theory]
    [InlineData(SecurityPackage.Kerberos, 32)]
    [InlineData(SecurityPackage.Kerberos, 16)]
    [InlineData(SecurityPackage.Negotiate, 32)]
    [InlineData(SecurityPackage.Kerberos, 32, 19u, 16)]
    [InlineData(SecurityPackage.Kerberos, 32, 20u, 24)]
    public async Task AServerKnowsTheGroupsOfTheClient(
        SecurityPackage package, int keyLength, uint kdcSignatureType = 16, int kdcSignatureLength = 12)
    {
        await using var kdc = Kdc(
            new TestPac { KdcSignature = (kdcSignatureType, kdcSignatureLength) }, keyLength);
        using var client = Client(kdc, package);
        using var server = SecurityContext.CreateServer(Options(kdc, package));
        Assert.Throws<InvalidOperationException>(server.GetClientIdentity);
        await SecurityContextTests.AuthenticateAsync(client, server);

        var identity = server.GetClientIdentity();

        Assert.Equal(UserSid, identity?.UserSid);
        Assert.Contains("S-1-5-32-544", identity!.GroupSids);
        Assert.Throws<NotSupportedException>(client.GetClientIdentity);
    }

    [Fact]
    public async Task NtlmDoesNotTellTheGroups()
    {
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = TestKdc.Client,
            TargetName = "HTTP/server.example.com",
        });
        using var server = SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Ntlm, Accounts = [TestKdc.Client] });
        await SecurityContextTests.AuthenticateAsync(client, server);

        Assert.Throws<NotSupportedException>(server.GetClientIdentity);
    }

    /// <summary>A PAC that fails a check is not the same as no PAC. The name stays, for a server that uses only that.</summary>
    [Theory]
    [InlineData("signature")]
    [InlineData("name")]
    [InlineData("time")]
    [InlineData("accounts")]
    [InlineData("two")]
    public async Task ABadPacIsAnError(string problem)
    {
        var pac = problem switch
        {
            "name" => new TestPac { ClientName = "mallory" },
            "time" => new TestPac { ClientTimeShift = TimeSpan.FromSeconds(1) },
            "accounts" => new TestPac { UpnSid = [21, 1, 2, 3, 500] },
            _ => new TestPac(),
        };
        await using var kdc = Kdc((key, logon) => problem switch
        {
            // That of another service.
            "signature" => pac.BuildAuthorizationData(new byte[key.Length], logon),
            "two" => Twice(pac.BuildAuthorizationData(key, logon)),
            _ => pac.BuildAuthorizationData(key, logon),
        });
        using (var client = Client(kdc, SecurityPackage.Kerberos))
        using (var server = SecurityContext.CreateServer(Options(kdc, SecurityPackage.Kerberos)))
        {
            await SecurityContextTests.AuthenticateAsync(client, server);

            var error = Assert.Throws<SecurityContextException>(server.GetClientIdentity);
            Assert.Equal(SecurityError.InvalidToken, error.Error);
            Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        }

        using (var client = Client(kdc, SecurityPackage.Negotiate))
        using (var acceptor = new HttpNegotiateAcceptor(Options(kdc)))
        {
            var first = Header((await client.StepAsync(default)).Token);
            await RefusesAsync(acceptor, first);
        }

        static byte[] Twice(byte[] data)
        {
            var entry = new AsnReader(data, AsnEncodingRules.DER).ReadSequence().ReadEncodedValue();
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(entry.Span);
                writer.WriteEncodedValue(entry.Span);
            }

            return writer.Encode();
        }
    }

    /// <summary>RFC 4559 5: the server asks with the scheme alone, and its last token is in the response of the request.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task AClientLogsOnWithOneRequest(SecurityPackage package, bool hasPac)
    {
        await using var kdc = hasPac ? Kdc(new TestPac()) : new TestKdc { Service = Service };
        using var client = Client(kdc, package);
        using var acceptor = new HttpNegotiateAcceptor(Options(kdc)) { AcceptMissingIdentity = !hasPac };

        Assert.Equal(new HttpNegotiateResponse(false, "Negotiate"), await acceptor.ProcessAsync(null));
        var step = await client.StepAsync(default);
        var response = await acceptor.ProcessAsync(Header(step.Token));

        Assert.True(response.IsAuthenticated);
        Assert.True((await client.StepAsync(Token(response))).IsComplete);
        Assert.Equal("alice@EXAMPLE.COM", acceptor.Client?.Name);
        Assert.Equal(hasPac ? UserSid : null, acceptor.Client!.Identity?.UserSid);
        Assert.False(acceptor.Client.IsChannelBound);

        Assert.False((await acceptor.ProcessAsync(null)).IsAuthenticated);
        Assert.Null(acceptor.Client);
    }

    [Fact]
    public async Task ATicketWithoutAPacNeedsAnOption()
    {
        await using var kdc = new TestKdc { Service = Service };
        using var client = Client(kdc, SecurityPackage.Negotiate);
        using var acceptor = new HttpNegotiateAcceptor(Options(kdc)) { AcceptOtherNames = true };

        var error = await RefusesAsync(acceptor, Header((await client.StepAsync(default)).Token));

        Assert.Equal(SecurityError.LogonDenied, error.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ANameThatIsNotOfTheAccountNeedsAnOption(bool isAccepted)
    {
        await using var kdc = Kdc(new TestPac { AccountName = "mallory", Upn = "alice" });
        using var client = Client(kdc, SecurityPackage.Negotiate);
        using var acceptor = new HttpNegotiateAcceptor(Options(kdc)) { AcceptOtherNames = isAccepted };
        var first = Header((await client.StepAsync(default)).Token);
        if (!isAccepted)
        {
            Assert.Equal(SecurityError.LogonDenied, (await RefusesAsync(acceptor, first)).Error);
            return;
        }

        Assert.True((await acceptor.ProcessAsync(first)).IsAuthenticated);
        Assert.Equal("mallory", acceptor.Client!.Identity!.AccountName);
        Assert.Equal(TicketNameKind.Other, acceptor.Client.Identity.TicketName);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task ChecksTheChannelBinding(bool isBound, bool isRequired)
    {
        await using var kdc = Kdc(new TestPac());
        using var client = Client(kdc, SecurityPackage.Negotiate, isBound ? KerberosServerTests.s_binding : null);
        using var acceptor = new HttpNegotiateAcceptor(
            Options(kdc, binding: KerberosServerTests.s_binding, requireBinding: isRequired));
        var first = Header((await client.StepAsync(default)).Token);
        if (!isBound && isRequired)
        {
            Assert.Equal(SecurityError.BadChannelBinding, (await RefusesAsync(acceptor, first)).Error);
            return;
        }

        Assert.True((await acceptor.ProcessAsync(first)).IsAuthenticated);
        Assert.Equal(isBound, acceptor.Client!.IsChannelBound);
    }

    /// <summary>The first token is dropped when the client prefers NTLM, and the client sends that of Kerberos then.</summary>
    [Fact]
    public async Task ALoginOfSeveralRequestsStaysOnItsConnection()
    {
        await using var kdc = Kdc(new TestPac());
        using var client = Client(kdc, SecurityPackage.Kerberos);
        var first = Header(Init(NtlmOid, KerberosOid));
        var second = Header(Response((await client.StepAsync(default)).Token));

        using var acceptor = new HttpNegotiateAcceptor(Options(kdc));
        var challenge = await acceptor.ProcessAsync(first);
        Assert.False(challenge.IsAuthenticated);
        Assert.NotEmpty(Token(challenge));

        // The client still has to sign its list of mechanisms.
        challenge = await acceptor.ProcessAsync(second);
        Assert.False(challenge.IsAuthenticated);
        Assert.Null(acceptor.Client);

        using var other = new HttpNegotiateAcceptor(Options(kdc));
        await RefusesAsync(other, second);

        // A request without the scheme gives the login up.
        _ = await other.ProcessAsync(first);
        Assert.Equal(new HttpNegotiateResponse(false, "Negotiate"), await other.ProcessAsync("Basic YTpi"));
        await RefusesAsync(other, second);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefusesNtlmWithAReason(bool isInSpnego)
    {
        await using var kdc = Kdc(new TestPac());
        using var acceptor = new HttpNegotiateAcceptor(Options(kdc));

        var error = await RefusesAsync(
            acceptor, Header(isInSpnego ? Init(NtlmOid) : "NTLMSSP\0\x01\0\0\0"u8.ToArray()));

        Assert.Contains("NTLM is not supported", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALoginWorksAfterAnError()
    {
        await using var kdc = Kdc(new TestPac());
        using var client = Client(kdc, SecurityPackage.Negotiate);
        using var acceptor = new HttpNegotiateAcceptor(Options(kdc));
        foreach (var invalid in (string[])
            ["Negotiate", "Negotiate !", "Negotiate AAAA", "Negotiate YA==", "Negotiate " + new string('A', 87388)])
        {
            _ = await RefusesAsync(acceptor, invalid);
        }

        // The scheme has no case, and the padding is not needed.
        var token = Convert.ToBase64String((await client.StepAsync(default)).Token.Span).TrimEnd('=');
        Assert.True((await acceptor.ProcessAsync("  nEGOTIATE  " + token)).IsAuthenticated);
    }

    [Fact]
    public void NeedsTheKeyOfTheService() => Assert.Throws<ArgumentException>(
        () => new HttpNegotiateAcceptor(new ServerSecurityOptions { Accounts = [] }));

    /// <summary>
    /// With a ticket of Windows, which has the PAC of a domain controller.
    /// </summary>
    [SkippableFact]
    public async Task KnowsTheGroupsFromATicketOfWindows()
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Negotiate,
            Credential = live.Credential,
            TargetName = service.ServicePrincipalName,
            KdcUrl = live.KdcUrl,
        });
        using var acceptor = new HttpNegotiateAcceptor(new ServerSecurityOptions { Accounts = [], KerberosKey = service });

        var response = await acceptor.ProcessAsync(Header((await client.StepAsync(default)).Token));

        Assert.True(response.IsAuthenticated);
        var identity = acceptor.Client?.Identity;
        Assert.NotNull(identity);
        Assert.Equal(live.Credential.UserName, identity.AccountName, ignoreCase: true);

        // Domain Users.
        Assert.Contains(identity.UserSid[..identity.UserSid.LastIndexOf('-')] + "-513", identity.GroupSids);
    }

    private static KerberosServiceKey Service { get; } = new()
    {
        ServicePrincipalName = "HTTP/server.example.com",
        Realm = TestKdc.Realm,
        Account = new NetworkCredential("svc-web", "Another 7 staple ü"),
    };

    private static TestKdc Kdc(TestPac pac, int keyLength = 32) => Kdc(pac.BuildAuthorizationData, keyLength);

    private static TestKdc Kdc(Func<byte[], DateTimeOffset, byte[]> data, int keyLength = 32) =>
        new() { Service = Service, ServiceKeyLength = keyLength, AuthorizationData = data };

    private static ISecurityContext Client(TestKdc kdc, SecurityPackage package, byte[]? binding = null) =>
        SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = TestKdc.Client,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = kdc.Url,
            ChannelBinding = binding,
        });

    private static ServerSecurityOptions Options(
        TestKdc kdc,
        SecurityPackage package = SecurityPackage.Negotiate,
        byte[]? binding = null,
        bool requireBinding = false) =>
        new()
        {
            Package = package,
            Accounts = [],
            KerberosKey = kdc.Service,
            ChannelBinding = binding,
            RequireChannelBinding = requireBinding,
        };

    private static string Header(ReadOnlyMemory<byte> token) => "Negotiate " + Convert.ToBase64String(token.Span);

    private static byte[] Token(HttpNegotiateResponse response)
    {
        Assert.StartsWith("Negotiate ", response.WwwAuthenticate, StringComparison.Ordinal);
        return Convert.FromBase64String(response.WwwAuthenticate!["Negotiate ".Length..]);
    }

    private static async Task<SecurityContextException> RefusesAsync(HttpNegotiateAcceptor acceptor, string header)
    {
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await acceptor.ProcessAsync(header));
        Assert.Null(acceptor.Client);
        return error;
    }

    private static Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);

    /// <summary>A NegTokenInit without a token.</summary>
    private static byte[] Init(params string[] mechanisms)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true)))
        {
            writer.WriteObjectIdentifier("1.3.6.1.5.5.2");
            using (writer.PushSequence(Tag(0)))
            using (writer.PushSequence())
            using (writer.PushSequence(Tag(0)))
            using (writer.PushSequence())
            {
                foreach (var mechanism in mechanisms)
                {
                    writer.WriteObjectIdentifier(mechanism);
                }
            }
        }

        return writer.Encode();
    }

    /// <summary>A NegTokenResp with a token.</summary>
    private static byte[] Response(ReadOnlyMemory<byte> token)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Tag(1)))
        using (writer.PushSequence())
        using (writer.PushSequence(Tag(2)))
        {
            writer.WriteOctetString(token.Span);
        }

        return writer.Encode();
    }
}
