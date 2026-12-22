using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>The C# client through the C# proxy to the C# server.</summary>
public class ProxyTests
{
    private const string Query = ProxyHost.Query;

    private static async Task<Fault> FaultAsync(Func<Task> call) =>
        (await Assert.ThrowsAsync<WsManFaultException>(call)).Fault;

    [Fact]
    public async Task RelaysWithInjectedCredentials()
    {
        await using var host = new ProxyHost().Start();
        await using var client = new WinRmClient(host.Proxy.Client()) { BatchSize = 1 };
        Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        Assert.Equal(2, await client.QueryAsync("SELECT Name FROM Win32_Process").CountAsync());
        Assert.Equal("System", (await client.GetAsync("Win32_Process", [("Handle", "4")])).Text("Name"));
        var output = await client.InvokeAsync("Win32_Process", [("Handle", "100")], "Terminate");
        Assert.Equal("0", output.Text("ReturnValue"));
        await FaultAsync(() => client.GetAsync("Win32_Process", [("Handle", "999")]));

        // Neither account opens the other.
        await using var wrong = host.Client(ProxyHost.ServerUser, ProxyHost.ServerPassword);
        await Assert.ThrowsAsync<WinRmException>(() => wrong.ConnectAsync());
        await using var direct = new WinRmClient(host.Server.Client());
        await Assert.ThrowsAsync<WinRmException>(() => direct.ConnectAsync());
    }

    [Fact]
    public async Task RefusedRequestsDoNotReachTheServer()
    {
        var forwarded = 0;
        var refused = new ConcurrentQueue<string>();
        await using var host = new ProxyHost();
        host.Start(new WinRmProxy(host.Upstream, new PolicyChain(new ReadOnlyPolicy(), new Counting(() => forwarded++)))
        {
            OnDenied = (client, request, reason) => refused.Enqueue($"{client.Name}: {request.Class}: {reason}"),
        });
        await using var client = host.Client();
        Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        var fault = await FaultAsync(() => client.InvokeAsync("Win32_Process", [("Handle", "100")], "Terminate"));
        Assert.Equal(("w:AccessDenied", "alice may only read"), (fault.Subcode, fault.Reason));
        await FaultAsync(() => client.DeleteAsync("Win32_Process", [("Handle", "4")]));
        await using var direct = new WinRmClient(host.Upstream);
        Assert.Equal(2, await direct.QueryAsync(Query).CountAsync());
        Assert.Equal(1, forwarded);
        Assert.Equal(2, refused.Count);
        Assert.All(refused, r => Assert.Equal("alice: Win32_Process: alice may only read", r));
    }

    private sealed class Counting(Action count) : IWinRmPolicy
    {
        public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
        {
            count();
            return Decision.Allow;
        }
    }

    [Fact]
    public async Task RewritesAndRoutes()
    {
        await using var host = new ProxyHost();
        var upstream = host.Upstream;
        var options = new WinRmServerOptions
        {
            Accounts = [new NetworkCredential("alice", TestServer.Password), new NetworkCredential("bob", "bob secret")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        host.Start(
            new WinRmProxy(
                (client, _) => ValueTask.FromResult(client.User == "alice" ? upstream : null),
                new PolicyTests.RewriteQueries("SELECT * FROM Win32_Process WHERE Name = 'cmd.exe'")),
            options);
        await using var alice = host.Client();
        Assert.Equal("redacted.exe", Assert.Single(await alice.QueryAsync(Query).ToListAsync()).Text("Name"));
        await using var bob = host.Client("bob", "bob secret");
        Assert.Equal("w:AccessDenied", (await FaultAsync(async () => await bob.QueryAsync(Query).CountAsync())).Subcode);
    }

    /// <summary>The client binds NTLM to the proxy's certificate; the proxy forwards over HTTP.</summary>
    [Fact]
    public async Task HttpsToTheProxy()
    {
        using var certificates = new Certificates();
        await using var host = new ProxyHost().Start(options: new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Certificate = certificates.IssueServer(),
            RequireChannelBinding = true,
        });
        await using var client = new WinRmClient(host.Proxy.Client() with
        {
            TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [certificates.Authority], ExcludeSystemRoots = true },
        });
        Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
    }

    [Fact]
    public async Task SeveralPolicies()
    {
        var repository = TestRepository.CreateSmall();
        repository.Add(TestRepository.Namespace, Instance.New("Win32_Service", "").With("Name", Value.Text("WinRM")));
        await using var host = new ProxyHost(repository: repository)
            .Start(new PolicyChain(new ReadOnlyPolicy(), new DeniedClassesPolicy("win32_process")));
        await using var client = host.Client();
        Assert.Equal(1, await client.QueryAsync("SELECT * FROM Win32_Service").CountAsync());
        const string Denied = "access to Win32_Process is denied";
        Assert.Equal(Denied, (await FaultAsync(async () => await client.QueryAsync(Query).CountAsync())).Reason);
        Assert.Equal(Denied, (await FaultAsync(() => client.GetAsync("Win32_Process", [("Handle", "4")]))).Reason);
        var fault = await FaultAsync(() => client.DeleteAsync("Win32_Service", [("Name", "WinRM")]));
        Assert.Equal("alice may only read", fault.Reason);
    }

    /// <summary>The client learns that the server failed, and the proxy's owner why.</summary>
    [Fact]
    public async Task AServerThatRefusesTheProxy()
    {
        var failures = new ConcurrentQueue<Exception>();
        await using var host = new ProxyHost();
        host.Start(new WinRmProxy(host.Upstream with { Credential = new(ProxyHost.ServerUser, "wrong") })
        {
            OnFailure = (_, e) => failures.Enqueue(e),
        });
        await using var client = host.Client();
        var fault = await FaultAsync(() => client.GetAsync("Win32_Process", [("Handle", "4")]));
        Assert.Equal("the proxy cannot reach the server", fault.Reason);
        Assert.Equal(WinRmError.AuthenticationFailed, Assert.IsType<WinRmException>(Assert.Single(failures)).Error);
    }

    [Fact]
    public async Task NtlmIdentity()
    {
        var (host, seen) = Recording(TestServer.Options());
        await using var _ = host;
        foreach (var domain in new[] { "TEST", "" })
        {
            await using var client = new WinRmClient(host.Proxy.Client(domain: domain));
            Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        }

        Assert.Equal(
            [new("alice", "TEST", AuthenticationMethod.Ntlm), new("alice", null, AuthenticationMethod.Ntlm)],
            seen);
        Assert.Equal("TEST\\alice", seen.First().Name);
    }

    [Fact]
    public async Task BasicIdentity()
    {
        var (host, seen) = Recording(Basic(true, true));
        await using (host)
        {
            var response = await BasicGetAsync(host, "TEST\\alice", TestServer.Password);
            Assert.Equal(200, response.Status);
            Assert.Contains("System", response.Text, StringComparison.Ordinal);
            Assert.Equal(401, (await BasicGetAsync(host, "alice", "wrong")).Status);
            Assert.Equal(401, (await BasicGetAsync(host, "OTHER\\alice", TestServer.Password)).Status);
            Assert.Equal([new("alice", "TEST", AuthenticationMethod.Basic)], seen);
        }

        // Refused before the proxy looks for a server.
        foreach (var options in new[] { Basic(true, false), Basic(false, true) })
        {
            (host, seen) = Recording(options);
            await using (host)
            {
                Assert.Equal(401, (await BasicGetAsync(host, "alice", TestServer.Password)).Status);
                Assert.Empty(seen);
            }
        }
    }

    private static WinRmServerOptions Basic(bool isAllowed, bool mayBeUnencrypted) => new()
    {
        Accounts = TestServer.Options().Accounts,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        AllowBasic = isAllowed,
        AllowUnencrypted = mayBeUnencrypted,
    };

    private static (ProxyHost Host, ConcurrentQueue<ClientIdentity> Seen) Recording(WinRmServerOptions options)
    {
        var seen = new ConcurrentQueue<ClientIdentity>();
        var host = new ProxyHost();
        var upstream = host.Upstream;
        host.Start(
            new WinRmProxy((client, _) =>
            {
                seen.Enqueue(client);
                return ValueTask.FromResult<WinRmOptions?>(upstream);
            }),
            options);
        return (host, seen);
    }

    private static async Task<RawResponse> BasicGetAsync(ProxyHost host, string user, string password)
    {
        var envelope = Request.Get(WmiRequest.WmiResourceUri(TestRepository.Namespace, "Win32_Process"), [("Handle", "4")])
            .Envelope(new Settings("http://proxy:5985/wsman"), "uuid:1");
        await using var client = new RawClient(await host.Proxy.ConnectAsync());
        return await client.ExchangeAsync(Encoding.UTF8.GetBytes(envelope), RawClient.Basic(user, password), RawClient.Soap);
    }
}
