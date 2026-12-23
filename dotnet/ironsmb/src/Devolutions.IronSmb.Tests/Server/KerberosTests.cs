using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Server;
using Devolutions.IronSmb.Tests.Client;
using Devolutions.IronSmb.Tests.Proxy;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>Kerberos clients of the server and of the proxy, with the tickets of a KDC on this machine.</summary>
public class KerberosTests
{
    private const string OtherRealm = "OTHER.COM";

    /// <summary>The service of a server, whose realm may be one that trusts that of the client.</summary>
    private static KerberosServiceKey Key(string realm = TestKdc.Realm) => new()
    {
        ServicePrincipalName = "cifs/server.example.com",
        Realm = realm,
        Account = new NetworkCredential("svc-smb", "Another 7 staple ü"),
        Salt = $"{TestKdc.Realm}svc-smb",
    };

    /// <summary>The account's password is not that of the user: Kerberos does not check it.</summary>
    private static NetworkCredential Account(string user = "alice", string domain = "") =>
        new(user, "unrelated", domain);

    private static SmbCredential Client(TestKdc kdc, SecurityPackage package = SecurityPackage.Kerberos) =>
        new(TestKdc.Client)
        {
            Package = package,
            KdcUrl = kdc.Url,
            ServicePrincipalName = kdc.Service.ServicePrincipalName,
        };

    /// <summary>Tries again when a busy machine is late to reach the KDC, instead of going on with NTLM.</summary>
    private static SmbClientOptions WithKerberos(SmbClientOptions options) =>
        options with { SecurityContextFactory = KerberosContextFactory.Instance };

    /// <summary>Whoever is no account is not let in as a guest instead.</summary>
    private static LocalServer Start(NetworkCredential account, string realm = TestKdc.Realm) => LocalServer.Start(
        null,
        options => options with
        {
            Accounts = [account],
            KerberosKey = Key(realm),
            NetBiosDomainName = "CORP",
            UnknownUsersAreGuests = true,
        });

    [Theory]
    [InlineData(Dialect.Smb202, SecurityPackage.Kerberos)]
    [InlineData(Dialect.Smb21, SecurityPackage.Negotiate)]
    [InlineData(Dialect.Smb30, SecurityPackage.Kerberos)]
    [InlineData(Dialect.Smb302, SecurityPackage.Negotiate)]
    [InlineData(Dialect.Smb311, SecurityPackage.Kerberos)]
    [InlineData(Dialect.Smb311, SecurityPackage.Negotiate)]
    public async Task ATicketLogsIn(Dialect dialect, SecurityPackage package)
    {
        await using var kdc = new TestKdc { Service = Key() };
        await using var server = Start(Account());
        await LogsInAsync(server, kdc, dialect, package);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ATicketLogsInToTheRustServer(SecurityPackage package)
    {
        await using var kdc = new TestKdc { Service = Key() };
        await using var server = await RustServer.StartAsync(
            new() { KerberosKey = Key(), Users = [("alice", "unrelated")] });
        await LogsInAsync(server, kdc, Dialect.Smb311, package);
        await using var other = await RustServer.StartAsync(
            new() { KerberosKey = Key(), Users = [($@"{OtherRealm}\alice", "unrelated")] });
        var client = await other.ConnectAsync(WithKerberos);
        await FileTests.FailsAsync(NtStatus.LogonFailure, () => client.AuthenticateAsync(Client(kdc, package)));
    }

    private static async Task LogsInAsync(TestServer server, TestKdc kdc, Dialect dialect, SecurityPackage package)
    {
        File.WriteAllText(server.PathOf("a.txt"), "kerberos");
        var client = await server.ConnectAsync(
            options => WithKerberos(options) with { Dialects = [dialect], AlwaysSign = true });
        var session = await client.AuthenticateAsync(Client(kdc, package));
        Assert.False(session.Info.IsGuest);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await ProxyFixture.ReadsAsync(tree, "a.txt", "kerberos");
        await session.ReauthenticateAsync();
        await ProxyFixture.ReadsAsync(tree, "a.txt", "kerberos");
    }

    /// <summary>The user of a trusted realm is not the user of that name in the server's.</summary>
    [Theory]
    [InlineData(TestKdc.Realm, "alice", "", true)]
    [InlineData(TestKdc.Realm, "ALICE", "example.com", true)]
    [InlineData(TestKdc.Realm, "alice", "CORP", true)]
    [InlineData(TestKdc.Realm, "alice", OtherRealm, false)]
    [InlineData(TestKdc.Realm, "bob", "", false)]
    [InlineData(OtherRealm, "alice", "", false)]
    [InlineData(OtherRealm, "alice", "CORP", false)]
    [InlineData(OtherRealm, "alice", "example.com", true)]
    public async Task TheRealmOfTheClientCounts(string realm, string user, string domain, bool isAccepted)
    {
        await using var kdc = new TestKdc { Service = Key() };
        await using var server = Start(Account(user, domain), realm);
        var client = await server.ConnectAsync(WithKerberos);
        if (isAccepted)
        {
            await client.AuthenticateAsync(Client(kdc));
        }
        else
        {
            await FileTests.FailsAsync(NtStatus.LogonFailure, () => client.AuthenticateAsync(Client(kdc)));
        }
    }

    /// <summary>A ticket gets the session of the proxy, and so the credentials of the target, under the same
    /// rule.</summary>
    [Theory]
    [InlineData(TestKdc.Realm, "", true)]
    [InlineData(OtherRealm, "example.com", true)]
    [InlineData(OtherRealm, "", false)]
    [InlineData(TestKdc.Realm, OtherRealm, false)]
    public async Task TheProxyChecksTheRealm(string realm, string domain, bool isAccepted)
    {
        await using var kdc = new TestKdc { Service = Key() };
        var inbound = ProxyFixture.Inbound with { Accounts = [Account(domain: domain)], KerberosKey = Key(realm) };
        await using var proxy = ProxyFixture.Terminate(new SmbPolicy { Shares = ["data"] }, inbound);
        if (isAccepted)
        {
            var session = await proxy.AuthenticateAsync(Client(kdc), WithKerberos);
            await ProxyFixture.ReadsAsync(await session.ConnectTreeAsync("data"), "docs/real.txt", "the real file");
        }
        else
        {
            await FileTests.FailsAsync(NtStatus.LogonFailure, () => proxy.AuthenticateAsync(Client(kdc), WithKerberos));
        }
    }

    [Fact]
    public async Task NtlmGoesOnBesideKerberos()
    {
        await using var server = Start(new NetworkCredential(TestServer.User, TestServer.Password, "CORP"));
        await server.ConnectTreeAsync();
    }
}
