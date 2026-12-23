using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.KdcServer;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Negotiate;
using Devolutions.IronSspi.Tests.Interop;
using Devolutions.IronSspi.Tests.KdcServer;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>
/// User-to-user authentication, with the KDC of the port, which only gives a ticket for the session key of the
/// service's own account. A server of sspi-rs cannot be tested: its C functions have no way to give it an account and a
/// KDC.
/// </summary>
public sealed class UserToUserTests : IDisposable
{
    private readonly KeyDistributionCenter _kdc;
    private readonly KerberosServiceKey _service;
    private readonly NetworkCredential _account;

    public UserToUserTests() => _kdc = KeyDistributionCenterTests.CreateForServer(out _service, out _account);

    public void Dispose() => _kdc.Dispose();

    [Theory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesAndProtectsMessages(SecurityPackage package, bool dceStyle)
    {
        using var client = Client(package, dceStyle);
        using var server = Server(package, dceStyle);

        await Peers.AuthenticateAsync(client, server);

        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Assert.True(server.IsChannelBound);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        if (dceStyle)
        {
            server.VerifySignature("signed"u8, client.Sign("signed"u8));
            client.VerifySignature("signed"u8, server.Sign("signed"u8));
        }
        else
        {
            Peers.ExchangeMessages(client, server);
        }
    }

    /// <summary>A server that accepts it still accepts the others.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task IsUpToTheClient(SecurityPackage package)
    {
        using var client = Client(package, isUserToUser: false);
        using var server = Server(package);

        await Peers.AuthenticateAsync(client, server);

        Peers.ExchangeMessages(client, server);
    }

    [Theory]
    [InlineData("Kerberos")]
    [InlineData("Negotiate")]
    public async Task AcceptsTheClientOfSspiRs(string package)
    {
        await using var listener = new KdcListener(message => new(_kdc.Answer(message)));
        using var client = new SspiPeer(
            false, package, _account, _service.ServicePrincipalName, SspiPeer.UseSessionKey, listener.Url);
        using var server = Server(Enum.Parse<SecurityPackage>(package), binding: null);

        await AuthenticateAsync(client, server);

        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        client.ExchangeMessages(server);
    }

    /// <summary>
    /// With a KDC of Windows. Its client ignores the flag in the DCE style.
    /// </summary>
    [SkippableTheory]
    [InlineData("Kerberos", "Windows")]
    [InlineData("Kerberos", "sspi-rs")]
    [InlineData("Negotiate", "sspi-rs")]
    public async Task AcceptsOtherClientsWithTheTicketsOfWindows(string package, string peer)
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        var isWindows = peer == "Windows";
        Skip.If(isWindows && !OperatingSystem.IsWindows(), "this is not Windows");
        using var client = new SspiPeer(
            isWindows,
            package,
            isWindows
                ? new(live.Credential.UserName, live.Credential.Password, LiveServer.Variable("IRONMETA_TEST_REALM"))
                : live.Credential,
            service.ServicePrincipalName,
            SspiPeer.UseSessionKey,
            isWindows ? null : live.KdcUrl);
        using var server = LiveServerSide(live, service, Enum.Parse<SecurityPackage>(package), false);

        await AuthenticateAsync(client, server);

        Assert.StartsWith(live.Credential.UserName + "@", server.ClientName, StringComparison.OrdinalIgnoreCase);
        client.ExchangeMessages(server);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task AuthenticatesWithTheTicketsOfWindows(SecurityPackage package, bool dceStyle)
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var client = LiveClient(live, service, package, dceStyle);
        using var server = LiveServerSide(live, service, package, dceStyle);

        await Peers.AuthenticateAsync(client, server);

        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        server.VerifySignature("signed"u8, client.Sign("signed"u8));
        client.VerifySignature("signed"u8, server.Sign("signed"u8));
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task IsRefusedByAServerThatDoesNotAcceptIt(SecurityPackage package)
    {
        using var client = Client(package);
        using var server = ManagedSecurityContext.CreateServer(Options(package, false, null));

        await RefusesAsync(server, (await client.StepAsync(default)).Token);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IsRefusedForAnotherService(bool dceStyle)
    {
        var requests = 0;
        using var server = ManagedSecurityContext.CreateServer(
            Options(SecurityPackage.Kerberos, dceStyle, null),
            new KerberosServerOptions { AcceptUserToUser = true },
            () => new LocalKdc(_kdc) { OnRequest = _ => requests++ });
        var request = UserTicketRequest.Encode(KerberosClient.ParseService("host/other.example.com"));

        await RefusesAsync(
            server, dceStyle ? request : KerberosFraming.Encode(KerberosFraming.UserTicketRequest, request, true));

        // Nor does it make the server log on.
        Assert.Equal(0, requests);
    }

    /// <summary>A ticket for the service's own key is not one for the ticket that the server gave.</summary>
    [Fact]
    public async Task NeedsATicketForTheSessionKey()
    {
        using var client = Client();
        using var other = Client(isUserToUser: false);
        using var server = Server();
        _ = await server.StepAsync((await client.StepAsync(default)).Token);

        await RefusesAsync(server, (await other.StepAsync(default)).Token);
    }

    [Fact]
    public async Task NeedsTheServersTicketFirst()
    {
        using var client = Client();
        using var server = Server();
        using var other = Server();
        var ticket = await server.StepAsync((await client.StepAsync(default)).Token);
        var request = await client.StepAsync(ticket.Token);

        await RefusesAsync(other, request.Token);
        Assert.True((await server.StepAsync(request.Token)).IsComplete);
    }

    /// <summary>The session key belongs to one logon: another server of the same account has another.</summary>
    [Fact]
    public async Task IsForOneServerOnly()
    {
        using var client = Client();
        using var server = Server();
        using var other = Server();
        var hello = (await client.StepAsync(default)).Token;
        var ticket = await server.StepAsync(hello);
        _ = await other.StepAsync(hello);

        await RefusesAsync(other, (await client.StepAsync(ticket.Token)).Token);
    }

    [Fact]
    public async Task ServerAnswersOneRequestForItsTicket()
    {
        using var client = Client();
        using var server = Server();
        var request = (await client.StepAsync(default)).Token;
        _ = await server.StepAsync(request);

        await RefusesAsync(server, request);
    }

    /// <summary>The KDC gives no ticket for the one of another account, with which another could read it.</summary>
    [Fact]
    public async Task RefusesTheTicketOfAnotherAccount()
    {
        using var client = Client();
        _ = await client.StepAsync(default);
        using var session = new KdcSession(_account, new LocalKdc(_kdc));
        using var own = await session.LogOnAsync(default);
        var ticket = KerberosFraming.Encode(KerberosFraming.UserTicketReply, UserTicketReply.Encode(own.Ticket), true);

        await RefusesAsync(client, ticket);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SurvivesAlteredTokens(bool isReply)
    {
        using var first = Client();
        using var service = Server();
        var original = (await first.StepAsync(default)).Token.ToArray();
        if (isReply)
        {
            original = (await service.StepAsync(original)).Token.ToArray();
        }

        // The ticket's own encryption is for the KDC to check.
        for (var i = 0; i < Math.Min(original.Length, 200); i++)
        {
            await SurvivesAsync(original[..i], true);
            foreach (var value in new byte[] { 0x00, 0x7F, 0x80, 0xFF })
            {
                var altered = original.ToArray();
                altered[i] = value;
                await SurvivesAsync(altered, false);
            }
        }

        async Task SurvivesAsync(byte[] token, bool fails)
        {
            using var context = isReply ? Client() : Server();
            if (isReply)
            {
                _ = await context.StepAsync(default);
            }

            var error = await Record.ExceptionAsync(async () => await context.StepAsync(token));
            Assert.True(error is SecurityContextException || (error is null && !fails), error?.ToString());
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AsksForForwardableTickets(bool isForwardable)
    {
        const uint forwardable = 0x40000000;
        var options = new List<uint>();
        using var client = ManagedSecurityContext.CreateClient(
            ClientOptions(SecurityPackage.Kerberos, false, null),
            () => new LocalKdc(_kdc) { OnRequest = message => options.Add(ReadOptions(message)) },
            new KerberosClientOptions { Forwardable = isForwardable });

        _ = await client.StepAsync(default);

        // Without and with the timestamp, then for the service.
        Assert.Equal(3, options.Count);
        Assert.All(options, value => Assert.Equal(isForwardable, (value & forwardable) != 0));
    }

    [Fact]
    public void ChecksItsOptions()
    {
        var options = Options(SecurityPackage.Kerberos, false, null);
        _ = Assert.Throws<ArgumentException>(() => ManagedSecurityContext.CreateServer(
            options, new KerberosServerOptions { AcceptUserToUser = true }));
        foreach (var skew in new[] { TimeSpan.FromTicks(-1), TimeSpan.FromDays(1.1) })
        {
            _ = Assert.Throws<ArgumentException>(() => ManagedSecurityContext.CreateServer(
                options, new KerberosServerOptions { MaxClockSkew = skew }));
        }
    }

    /// <summary>With the clock of a KDC that is wrong by more or less than what the server takes.</summary>
    [Theory]
    [InlineData(10, 5, false)]
    [InlineData(10, 15, true)]
    [InlineData(-10, 5, false)]
    [InlineData(-10, 15, true)]
    public async Task ComparesTheClocks(int offset, int allowed, bool isAccepted)
    {
        var kdc = new TestKdc { ClockOffset = TimeSpan.FromMinutes(offset) };
        using var client = ManagedSecurityContext.CreateClient(ClientOptions(SecurityPackage.Kerberos, false, null), () => kdc);
        using var server = ManagedSecurityContext.CreateServer(
            Options(SecurityPackage.Kerberos, false, null),
            new KerberosServerOptions { MaxClockSkew = TimeSpan.FromMinutes(allowed) });
        var token = await Record.ExceptionAsync(async () => await server.StepAsync((await client.StepAsync(default)).Token));

        Assert.Equal(isAccepted, token is null);
        Assert.True(token is null or SecurityContextException, token?.ToString());
    }

    private static uint ReadOptions(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, KdcRequest.Authentication, KdcRequest.TicketGranting);
        fields.Skip(1);
        fields.Skip(2);
        fields.Skip(3);
        return fields.EnterSequence(4).ReadFlags(0);
    }

    private static async Task RefusesAsync(ISecurityContext context, ReadOnlyMemory<byte> token)
    {
        _ = await Assert.ThrowsAsync<SecurityContextException>(async () => await context.StepAsync(token));
        Assert.False(context.IsComplete);
    }

    private static async Task AuthenticateAsync(SspiPeer client, ISecurityContext server)
    {
        // The client of sspi-rs asks the KDC, which is here, in its call.
        var token = await Task.Run(() => client.Step(default));
        token = (await server.StepAsync(token)).Token.ToArray();

        // It was not a ticket, which would have been enough.
        Assert.False(server.IsComplete);
        token = await Task.Run(() => client.Step(token));
        while (!server.IsComplete)
        {
            token = (await server.StepAsync(token)).Token.ToArray();
            if (!client.IsComplete)
            {
                var received = token;
                token = await Task.Run(() => client.Step(received));
            }
        }

        Assert.True(client.IsComplete);
    }

    private static ISecurityContext LiveClient(
        LiveServer live, KerberosServiceKey service, SecurityPackage package, bool dceStyle) =>
        IronSspiSecurityContextFactory.Instance.CreateClient(
            new ClientSecurityOptions
            {
                Package = package,
                Credential = live.Credential,
                TargetName = service.ServicePrincipalName,
                KdcUrl = live.KdcUrl,
                DceStyle = dceStyle,
            },
            new KerberosClientOptions { UserToUser = true, Forwardable = true });

    private static ISecurityContext LiveServerSide(
        LiveServer live, KerberosServiceKey service, SecurityPackage package, bool dceStyle) =>
        IronSspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = service, DceStyle = dceStyle },
            new KerberosServerOptions { AcceptUserToUser = true },
            live.KdcUrl);

    private ISecurityContext Client(
        SecurityPackage package = SecurityPackage.Kerberos, bool dceStyle = false, bool isUserToUser = true) =>
        ManagedSecurityContext.CreateClient(
            ClientOptions(package, dceStyle, Peers.Binding),
            () => new LocalKdc(_kdc),
            new KerberosClientOptions { UserToUser = isUserToUser });

    private ISecurityContext Server(SecurityPackage package = SecurityPackage.Kerberos, bool dceStyle = false) =>
        Server(package, Peers.Binding, dceStyle);

    private ISecurityContext Server(SecurityPackage package, byte[]? binding, bool dceStyle = false) =>
        ManagedSecurityContext.CreateServer(
            Options(package, dceStyle, binding),
            new KerberosServerOptions { AcceptUserToUser = true },
            () => new LocalKdc(_kdc));

    private ClientSecurityOptions ClientOptions(SecurityPackage package, bool dceStyle, byte[]? binding) => new()
    {
        Package = package,
        Credential = _account,
        TargetName = _service.ServicePrincipalName,
        DceStyle = dceStyle,
        ChannelBinding = binding,
    };

    private ServerSecurityOptions Options(SecurityPackage package, bool dceStyle, byte[]? binding) => new()
    {
        Package = package,
        Accounts = [],
        KerberosKey = _service,
        DceStyle = dceStyle,
        ChannelBinding = binding,
    };

    /// <summary>The KDC, without a network.</summary>
    private sealed class LocalKdc(KeyDistributionCenter kdc) : IKdcClient
    {
        internal Action<ReadOnlyMemory<byte>> OnRequest { get; init; } = static _ => { };

        public string GetRealm(string domain) => domain.ToUpperInvariant();

        public ValueTask<ReadOnlyMemory<byte>> SendAsync(
            string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
        {
            OnRequest(message);
            return new(kdc.Answer(message));
        }

        public void Dispose()
        {
        }
    }
}
