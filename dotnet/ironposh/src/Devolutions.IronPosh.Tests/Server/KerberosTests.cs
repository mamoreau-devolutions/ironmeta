using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Kerberos clients of the server and the proxy, with the tickets of a KDC on this computer.</summary>
[Collection(NativeHttpTests.Name)]
public class KerberosTests
{
    private const string OtherRealm = "OTHER.COM";

    private static KerberosServiceKey Key(string realm = TestKdc.Realm) => new()
    {
        ServicePrincipalName = "HTTP/server.test",
        Realm = realm,
        Account = new NetworkCredential("svc-winrm", "Another 7 staple ü"),
    };

    /// <summary>Kerberos does not check the password of the account.</summary>
    private static NetworkCredential Account(string domain) => new(TestKdc.Client.UserName, "unrelated", domain);

    private static WinRmShellTransport Client(
        TestShellServer server, TestKdc kdc, WinRmAuthentication authentication = WinRmAuthentication.Kerberos, int connections = 4)
    {
        var options = server.Options(connections, authentication);
        return new WinRmShellTransport(options with
        {
            Connection = options.Connection with
            {
                Credential = TestKdc.Client,
                KdcUrl = kdc.MemoryUrl,
                TlsOptions = new() { TrustServerCertificate = true },
            },
        });
    }

    [Theory]
    [InlineData(WinRmAuthentication.Kerberos, 1, false)]
    [InlineData(WinRmAuthentication.Kerberos, 4, false)]
    [InlineData(WinRmAuthentication.Kerberos, 4, true)]
    [InlineData(WinRmAuthentication.Negotiate, 4, false)]
    [InlineData(WinRmAuthentication.Negotiate, 4, true)]
    public async Task Server_accepts_tickets(WinRmAuthentication authentication, int connections, bool isTls)
    {
        using var certificate = isTls ? ConnectionTests.NewCertificate() : null;
        var clients = new ConcurrentBag<ClientIdentity>();
        var key = Key();
        await using var kdc = new TestKdc { Service = key };
        await using var server = new TestShellServer(new WinRmShellService((request, _) =>
        {
            clients.Add(request.Client);
            return ValueTask.FromResult<IPsrpTransport?>(new SimulatedPowerShell(Exercise.RunAsync));
        }))
        {
            Accounts = [Account("")],
            KerberosKey = key,
            Certificate = certificate is null ? null : SslStreamCertificateContext.Create(certificate, null, offline: true),
            RequireChannelBinding = isTls,
        };
        var host = new Exercise.Host();
        await using var pool = await RunspacePool.OpenAsync(
            Client(server, kdc, authentication, connections), new() { Host = host, MaxRunspaces = 3 });
        await Exercise.CheckAsync(pool, host);
        var client = Assert.Single(clients);
        Assert.Equal((AuthenticationMethod.Kerberos, "alice@EXAMPLE.COM"), (client.Method, client.Name));
    }

    /// <summary>The user of a trusted realm is not the user of that name in the realm of the server.</summary>
    /// <remarks>The KDC knows alice@EXAMPLE.COM only, and here the service is in another realm.</remarks>
    [Theory]
    [InlineData("", false)]
    [InlineData(OtherRealm, false)]
    [InlineData("OTHER", false)]
    [InlineData("EXAMPLE", false)]
    [InlineData(TestKdc.Realm, true)]
    public async Task User_of_another_realm_is_someone_else(string domain, bool isAccepted)
    {
        var key = Key(OtherRealm);
        var opened = 0;
        await using var kdc = new TestKdc { Service = key };
        await using var server = new TestShellServer(
            new WinRmShellService((_, _) =>
            {
                opened++;
                return ValueTask.FromResult<IPsrpTransport?>(new SimulatedPowerShell(Exercise.RunAsync));
            }))
        {
            Accounts = [Account(domain)],
            KerberosKey = key,
        };
        await CheckAsync(server, kdc, isAccepted);
        Assert.Equal(isAccepted ? 1 : 0, opened);
    }

    /// <summary>
    /// The proxy ends Kerberos and signs in to the server with an account that the client does not know, but not for a user
    /// who only has the right name.
    /// </summary>
    [Theory]
    [InlineData(TestKdc.Realm, true)]
    [InlineData(OtherRealm, false)]
    public async Task Proxy_injects_credentials(string realm, bool isAccepted)
    {
        const string Password = "only the proxy knows";
        var users = new ConcurrentQueue<string>();
        await using var server = new TestShellServer(
            new WinRmShellService((request, _) =>
            {
                users.Enqueue(request.Client.Name);
                return ValueTask.FromResult<IPsrpTransport?>(new SimulatedPowerShell(Exercise.RunAsync));
            }))
        {
            Accounts = [new NetworkCredential("service", Password)],
        };
        var upstream = server.Options(authentication: WinRmAuthentication.Ntlm);
        upstream = upstream with
        {
            Connection = upstream.Connection with { Credential = new NetworkCredential("service", Password) },
        };
        var key = Key(realm);
        await using var kdc = new TestKdc { Service = key };
        await using var proxy = new TestShellServer(
            new WinRmShellService((request, _) =>
            {
                users.Enqueue(request.Client.Name);
                return ValueTask.FromResult<IPsrpTransport?>(
                    new FilteredTransport(new WinRmShellTransport(upstream), new AllowedCommandsPolicy("echo")));
            }))
        {
            Accounts = [Account("")],
            KerberosKey = key,
        };
        await CheckAsync(proxy, kdc, isAccepted);
        Assert.Equal(isAccepted ? ["alice@EXAMPLE.COM", "service"] : [], users);
        Assert.Equal(isAccepted, server.ConnectionCount > 0);
    }

    private static async Task CheckAsync(TestShellServer server, TestKdc kdc, bool isAccepted)
    {
        if (isAccepted)
        {
            await using var pool = await RunspacePool.OpenAsync(Client(server, kdc));
            Assert.Equal(5, (await pool.InvokeAsync(Exercise.Command("echo", 5))).Output[0].AsInt32());
            return;
        }

        var refused = await Assert.ThrowsAsync<WinRmException>(() => RunspacePool.OpenAsync(Client(server, kdc)));
        Assert.Equal(WinRmError.AuthenticationFailed, refused.Error);
    }
}
