using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>The client, through the DCOM proxy, to the DCOM server.</summary>
public class WmiDcomProxyTests
{
    private static async Task DeniedAsync(Func<Task> action) =>
        Assert.Equal(RpcStatus.ErrorAccessDenied, (await Assert.ThrowsAsync<RpcException>(action)).Status);

    private static string Name(InstanceType instance) => Assert.IsType<CimValue.String>(instance.Get("Name")).Value;

    [Fact]
    public async Task InjectsCredentials()
    {
        await using var host = new DcomHost();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host));
        await using (var client = await WmiClient.ConnectAsync(proxy.Client(host.Port) with { BatchSize = 7 }))
        {
            Assert.Equal(25, (await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync()).Count);
            Assert.Equal("p3.exe", Name(await client.GetAsync("Win32_Process.Handle=\"1003\"")));
            var output = await client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner");
            Assert.Equal(new CimValue.String("owner-of-p3.exe"), output!.Get("User"));
            await using (var pending = await client.StartDeleteAsync("Win32_Process.Handle=\"1000\""))
            {
                Assert.Equal(WbemStatus.NoError, await pending.GetResultAsync());
            }

            await using (var security = await client.OpenNamespaceAsync("security"))
            {
                Assert.Single(await security.EnumerateAsync("Win32_Tpm").ToListAsync());
            }

            await using var refresher = await client.CreateRefresherAsync();
            var entry = await refresher.AddEnumerationAsync("Win32_Process");
            Assert.True(entry.IsRemote);
            Assert.Equal(24, Assert.Single(await refresher.RefreshAsync()).Instances.Count);
            await using var subscription = await client.SubscribeAsync("SELECT * FROM __InstanceCreationEvent WITHIN 1");
            Assert.Empty(await subscription.NextAsync(TimeSpan.FromMilliseconds(20)));

            // An error of the server is not one of the proxy.
            var error = await Assert.ThrowsAsync<WmiException>(() => client.GetAsync("Win32_Process.Handle=\"1\""));
            Assert.Equal(WbemStatus.NotFound, error.Status);
        }

        Assert.Empty(proxy.Denials);
        Assert.Empty(proxy.Failures);
        Assert.NotEmpty(proxy.Clients);
        Assert.All(proxy.Clients, c => Assert.Equal(("TEST\\bob", AuthLevel.PacketPrivacy), (c.Name, c.AuthLevel)));
        Assert.Equal(0, host.Server.LiveObjects);
    }

    [Fact]
    public async Task ReadsOnly()
    {
        await using var host = new DcomHost();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host), new ReadOnlyPolicy());
        await using var client = await WmiClient.ConnectAsync(proxy.Client(host.Port));
        var process = (await client.GetClassAsync("Win32_Process")).SpawnInstance();
        process.Set("Handle", new CimValue.String("77"));
        await DeniedAsync(() => client.PutAsync(process));
        await DeniedAsync(() => client.DeleteAsync("Win32_Process.Handle=\"1000\""));
        await DeniedAsync(() => client.DeleteClassAsync("Win32_Process"));
        await DeniedAsync(() => client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner"));
        await DeniedAsync(async () => await client.SubscribeAsync("SELECT * FROM __InstanceCreationEvent"));
        await DeniedAsync(async () => await client.OpenObjectSinkAsync());
        await using var admin = await WmiBackupRestore.ConnectAsync(proxy.Client(host.Port));
        await DeniedAsync(() => admin.BackupAsync("C:\\x.rec"));
        await DeniedAsync(() => admin.PauseAsync());

        Assert.Equal(8, proxy.Denials.Count);
        Assert.All(proxy.Denials, d => Assert.Equal("TEST\\bob may only read", d.Reason));
        Assert.Equal(25, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);
        Assert.Empty(host.Server.Backups);
    }

    [Fact]
    public async Task DeniedClasses()
    {
        await using var host = new DcomHost();
        host.Repository.SetKeys(DcomHost.Namespace, "Win32_Share", "Name");
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host), new DeniedClassesPolicy("win32_share"));
        await using var client = await WmiClient.ConnectAsync(proxy.Client(host.Port));
        await DeniedAsync(async () => await client.QueryAsync("SELECT * FROM Win32_Share").ToListAsync());
        await DeniedAsync(async () => await client.EnumerateAsync("WIN32_SHARE").ToListAsync());
        await DeniedAsync(() => client.GetAsync("\\\\.\\root\\cimv2:Win32_Share.Name=\"C$\""));
        await DeniedAsync(() => client.GetClassAsync("Win32_Share"));
        await DeniedAsync(() => client.DeleteClassAsync("root\\cimv2:Win32_Share"));
        await using var refresher = await client.CreateRefresherAsync();
        await DeniedAsync(() => refresher.AddEnumerationAsync("Win32_Share"));
        Assert.Contains("denied", proxy.Denials.First().Reason, StringComparison.Ordinal);

        // It names no class that can be read.
        await DeniedAsync(async () => await client.QueryAsync("SELECT").ToListAsync());
        Assert.Equal(25, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);
    }

    [Fact]
    public async Task ClientsMustAuthenticate()
    {
        await using var host = new DcomHost();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host));
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => WmiClient.ConnectAsync(
            proxy.Client(host.Port) with { Credential = new("bob", "wrong", "TEST") }));
        Assert.Equal(SecurityError.LogonDenied, error.Error);

        // The account of the server is not one of the proxy.
        await Assert.ThrowsAsync<SecurityContextException>(() => WmiClient.ConnectAsync(
            proxy.Client(host.Port) with { Credential = DcomHost.Account }));

        // Nor is no authentication, or one that does not sign the calls, enough.
        foreach (var level in new[] { AuthLevel.None, AuthLevel.Connect })
        {
            await using var dcom = Dcom(proxy, host.Port, level);
            await Assert.ThrowsAnyAsync<Exception>(
                () => dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login));
        }

        Assert.Empty(proxy.Clients);
        Assert.Equal(0, host.Server.Statistics.Activations);
    }

    /// <summary>Other classes and interfaces, and operations that WMI does not have.</summary>
    [Fact]
    public async Task OnlyWmiGoesThrough()
    {
        await using var host = new DcomHost();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host));
        await using var dcom = Dcom(proxy, host.Port, AuthLevel.PacketIntegrity);
        await DeniedAsync(() => dcom.ActivateAsync(Guid.NewGuid(), WmiId.IidWbemLevel1Login));
        await using var login = await dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login);
        await DeniedAsync(() => login.CallAsync(ServicesOpnum.ExecMethod, EmptyRequest.Encode(new())));

        // What the policy cannot read.
        await DeniedAsync(() => login.CallAsync(Level1LoginOpnum.NtlmLogin, new byte[3]));
        Assert.Contains("read", proxy.Denials.Last().Reason, StringComparison.Ordinal);

        await using var rpc = await RpcConnection.ConnectAsync(
            "127.0.0.1", host.Port, new SyntaxId("12345778-1234-abcd-ef00-0123456789ac", 1, 0), Bob(proxy, AuthLevel.PacketPrivacy));
        await DeniedAsync(() => rpc.CallAsync(new SyntaxId("12345778-1234-abcd-ef00-0123456789ac", 1, 0), 0, new byte[8]));
        Assert.Contains("is not WMI", proxy.Denials.Last().Reason, StringComparison.Ordinal);
        Assert.All(proxy.Denials, d => Assert.Null(d.Call));
    }

    /// <summary>The client learns that the server refused, or that there is none, and nothing about the credentials.</summary>
    [Fact]
    public async Task UpstreamFailures()
    {
        await using var host = new DcomHost();
        await using (var refused = new DcomProxyHost(DcomProxyHost.To(host, "wrong upstream")))
        {
            // The server refuses NTLM at the first call: the client gets its fault.
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                () => WmiClient.ConnectAsync(refused.Client(host.Port)));
            Assert.Equal(RpcStatus.ErrorAccessDenied, Assert.IsType<RpcException>(error.InnerException).Status);
            Assert.All(
                [error, .. refused.Failures],
                e => Assert.DoesNotContain("wrong upstream", e.ToString(), StringComparison.Ordinal));
        }

        await using (var nowhere = new DcomProxyHost((_, _) => ValueTask.FromResult<DcomUpstream?>(null)))
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => WmiClient.ConnectAsync(nowhere.Client(host.Port)));
            Assert.Equal(RpcStatus.RpcSServerUnavailable, error.Status);
        }

        Assert.DoesNotContain(TestServer.Password, $"{DcomProxyHost.To(host)}", StringComparison.Ordinal);
    }

    /// <summary>Over sockets, with a listener for each port of the server.</summary>
    [Fact]
    public async Task Listens()
    {
        await using var host = new DcomHost();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host), new ReadOnlyPolicy());
        var address = proxy.Listen(host.Port);
        host.Server.SetEndpoint(address, host.Port);
        await using var client = await WmiClient.ConnectAsync(host.Client with
        {
            Host = address,
            Credential = DcomProxyHost.Bob,
            Connector = TcpStreamConnector.Instance,
        });
        Assert.Equal(25, (await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync()).Count);
        await DeniedAsync(() => client.DeleteAsync("Win32_Process.Handle=\"1000\""));
        Assert.Empty(proxy.Failures);
    }

    private static RpcConnectionOptions Bob(DcomProxyHost proxy, AuthLevel level) => new()
    {
        Credential = level == AuthLevel.None ? null : DcomProxyHost.Bob,
        Package = SecurityPackage.Ntlm,
        TargetName = "host/testserver",
        Connector = proxy,
        Bind = new() { AuthLevel = level },
    };

    private static DcomClient Dcom(DcomProxyHost proxy, int port, AuthLevel level) =>
        new("127.0.0.1", Bob(proxy, level), port);
}
