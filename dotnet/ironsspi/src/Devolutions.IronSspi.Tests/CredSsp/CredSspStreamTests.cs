using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.CredSsp;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.KdcServer;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>Both sides of CredSSP in a TLS session, with the authentications of the port and of sspi-rs.</summary>
public sealed class CredSspStreamTests
{
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(60);

    [Theory]
    [InlineData(SecurityPackage.Ntlm, SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate, SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Ntlm, SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Negotiate, SecurityPackage.Negotiate, false)]
    public async Task GivesThePassword(SecurityPackage client, SecurityPackage server, bool isRsa = true)
    {
        using var tls = await TlsPair.CreateAsync(isRsa);
        using var initiator = Peers.Client(client);
        using var acceptor = Peers.Server(server);

        // Another account than that of the authentication, to tell them apart.
        var account = await RunAsync(tls, initiator, acceptor, new NetworkCredential("bob", "other é", "OTHER"), true);

        Assert.Equal(("bob", "other é", "OTHER"), (account!.UserName, account.Password, account.Domain));
        Assert.Equal("EXAMPLE\\alice", acceptor.ClientName);

        // The next bytes are not of CredSSP, and those of the server come at once.
        await CredSspStream.WriteAuthorizationAsync(tls.Server, EarlyUserAuthorization.AccessDenied);
        await tls.Server.WriteAsync("next"u8.ToArray());
        Assert.Equal(EarlyUserAuthorization.AccessDenied, await CredSspStream.ReadAuthorizationAsync(tls.Client));
        var next = new byte[4];
        await tls.Client.ReadExactlyAsync(next);
        Assert.Equal("next"u8.ToArray(), next);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task UsesKerberos(SecurityPackage package, bool isUserToUser)
    {
        using var kdc = KeyDistributionCenterTests.CreateForServer(out var service, out var user);
        await using var listener = new KdcListener(kdc.Answer);
        using var tls = await TlsPair.CreateAsync();
        using var initiator = IronSspiSecurityContextFactory.Instance.CreateClient(
            KerberosClient(package, user, service, listener.Url), new KerberosClientOptions { UserToUser = isUserToUser });
        using var acceptor = IronSspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = service },
            new KerberosServerOptions { AcceptUserToUser = isUserToUser },
            listener.Url);

        var account = await RunAsync(tls, initiator, acceptor, user);

        Assert.Equal((user.UserName, user.Password), (account!.UserName, account.Password));
        Assert.Equal(("Kerberos", "alice@EXAMPLE.COM"), (acceptor.PackageName, acceptor.ClientName));
    }

    /// <summary>The authentication of sspi-rs on one side, in the CredSSP of the port.</summary>
    [Theory]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    public async Task TakesTheContextsOfRust(SecurityPackage package, bool isClientOurs)
    {
        using var kdc = KeyDistributionCenterTests.CreateForServer(out var service, out var user);
        await using var listener = new KdcListener(kdc.Answer);
        using var tls = await TlsPair.CreateAsync();
        using var initiator = Factory(isClientOurs).CreateClient(
            KerberosClient(package, user, service, isClientOurs ? listener.Url : listener.GetSharedUrl()));
        using var acceptor = Factory(!isClientOurs).CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = service });

        var account = await RunAsync(tls, initiator, acceptor, user);

        Assert.Equal(user.Password, account!.Password);
        Assert.Equal("Kerberos", acceptor.PackageName);

        static ISecurityContextFactory Factory(bool isOurs) =>
            isOurs ? IronSspiSecurityContextFactory.Instance : SspiSecurityContextFactory.Instance;
    }

    /// <summary>The whole logon with a card. Our server has no use for it, and refuses it.</summary>
    [Fact]
    public async Task LogsOnWithACertificateAndGivesTheCard()
    {
        await using var listener = new KdcListener(new TestKdc { Pkinit = new PkinitKdc(TestPki.Kdc, TestPki.User) });
        using var tls = await TlsPair.CreateAsync();
        using var initiator = IronSspiSecurityContextFactory.Instance.CreateClient(
            new ClientSecurityOptions
            {
                Credential = new NetworkCredential(string.Empty, string.Empty),
                TargetName = TestKdc.ServiceName,
                KdcUrl = listener.Url,
            },
            new KerberosClientOptions { Certificate = TestPki.User, KdcAuthorities = [TestPki.Authority] });
        using var acceptor = IronSspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Accounts = [], KerberosKey = TestKdc.Service });
        var server = CredSspStream.AuthenticateAsServerAsync(tls.Server, acceptor);
        await CredSspStream.AuthenticateAsClientWithSmartCardAsync(
            tls.Client, initiator, new SmartCardCredential { Pin = "1234" }).WaitAsync(s_limit);

        var refused = await Assert.ThrowsAsync<SecurityContextException>(() => server.WaitAsync(s_limit));

        Assert.Equal(SecurityError.Other, refused.Error);
        Assert.Equal("alice@EXAMPLE.COM", acceptor.ClientName);
    }

    /// <summary>As in the Restricted Admin mode.</summary>
    [Fact]
    public async Task GivesNoAccount()
    {
        using var tls = await TlsPair.CreateAsync();
        using var initiator = Peers.Client(SecurityPackage.Negotiate);
        using var acceptor = Peers.Server(SecurityPackage.Negotiate);

        Assert.Null(await RunAsync(tls, initiator, acceptor, null));
        Assert.Equal("EXAMPLE\\alice", acceptor.ClientName);
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TellsTheClientThatItIsRefused(SecurityPackage package)
    {
        using var tls = await TlsPair.CreateAsync();
        using var initiator = Peers.Client(package, new NetworkCredential("alice", "wrong", "EXAMPLE"));
        using var acceptor = Peers.Server(package);
        var server = CredSspStream.AuthenticateAsServerAsync(tls.Server, acceptor);
        var client = CredSspStream.AuthenticateAsClientAsync(tls.Client, initiator, Peers.Account, allowsNtlm: true);

        var refused = await Assert.ThrowsAsync<SecurityContextException>(() => client.WaitAsync(s_limit));

        Assert.Equal((SecurityError.LogonDenied, 0xC000006D), (refused.Error, refused.Status));
        Assert.Equal("the server refused the logon: LogonFailure, 0xC000006D", refused.Message);
        var refusal = await Assert.ThrowsAsync<SecurityContextException>(() => server.WaitAsync(s_limit));
        Assert.Equal(SecurityError.LogonDenied, refusal.Error);
    }

    [Fact]
    public async Task EndsWithTheConnectionOrTheCaller()
    {
        using var tls = await TlsPair.CreateAsync();
        using var initiator = Peers.Client(SecurityPackage.Ntlm);
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => CredSspStream.AuthenticateAsClientAsync(tls.Client, initiator, null, cancellationToken: stop.Token)
                .WaitAsync(s_limit));

        using var other = await TlsPair.CreateAsync();
        using var acceptor = Peers.Server(SecurityPackage.Ntlm);
        var server = CredSspStream.AuthenticateAsServerAsync(other.Server, acceptor);
        await other.Client.WriteAsync(new byte[] { 0x30, 0x20, 0xA0 });
        other.Client.Dispose();
        await Assert.ThrowsAnyAsync<IOException>(() => server.WaitAsync(s_limit));
    }

    /// <summary>Nothing is read or kept for a length that nobody would send.</summary>
    [Fact]
    public async Task RefusesALengthThatIsTooLong()
    {
        using var tls = await TlsPair.CreateAsync();
        using var acceptor = Peers.Server(SecurityPackage.Ntlm);
        await tls.Client.WriteAsync(new byte[] { 0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF });

        var refused = await Assert.ThrowsAsync<SecurityContextException>(
            () => CredSspStream.AuthenticateAsServerAsync(tls.Server, acceptor).WaitAsync(s_limit));

        Assert.Equal(SecurityError.InvalidToken, refused.Error);
    }

    [Fact]
    public async Task ReportsMisuse()
    {
        using var tls = await TlsPair.CreateAsync();
        using var security = Peers.Client(SecurityPackage.Ntlm);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CredSspStream.AuthenticateAsClientAsync(tls.Server, security, null));
        await Assert.ThrowsAsync<InvalidOperationException>(() => CredSspStream.AuthenticateAsServerAsync(tls.Client, security));
        using var early = new System.Net.Security.SslStream(new MemoryStream());
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CredSspStream.AuthenticateAsClientAsync(early, security, null));

        await tls.Server.WriteAsync(new byte[] { 1, 0, 0, 0 });
        await Assert.ThrowsAsync<WireFormatException>(() => CredSspStream.ReadAuthorizationAsync(tls.Client));
    }

    private static ClientSecurityOptions KerberosClient(
        SecurityPackage package, NetworkCredential user, KerberosServiceKey service, Uri? kdcUrl) => new()
        {
            Package = package,
            Credential = user,
            TargetName = service.ServicePrincipalName,
            KdcUrl = kdcUrl,
        };

    private static async Task<NetworkCredential?> RunAsync(
        TlsPair tls,
        ISecurityContext initiator,
        ISecurityContext acceptor,
        NetworkCredential? delegated,
        bool allowsNtlm = false)
    {
        var server = CredSspStream.AuthenticateAsServerAsync(tls.Server, acceptor);
        var client = CredSspStream.AuthenticateAsClientAsync(tls.Client, initiator, delegated, allowsNtlm);
        await Task.WhenAll(client, server).WaitAsync(s_limit);
        return await server;
    }
}
