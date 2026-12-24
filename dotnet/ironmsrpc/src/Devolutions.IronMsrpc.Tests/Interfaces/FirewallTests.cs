using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Firewall;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The client over NTLM with packet privacy in both syntaxes, with servers of several versions, servers that misbehave,
/// and through a proxy.
/// </summary>
public class FirewallTests
{
    private const string Users = "O:LSD:(A;;CC;;;S-1-5-3)";

    [Theory]
    [InlineData(NdrSyntax.Ndr20, 0x0221)]
    [InlineData(NdrSyntax.Ndr64, 0x021F)]
    public async Task ManagesAFirewall(NdrSyntax syntax, ushort version)
    {
        var server = new FirewallServer(version);
        await using var rpc = await ConnectAsync(server, syntax);
        var firewall = await FirewallClient.CreateAsync(rpc);
        await SettingsAsync(firewall);
        await RulesAsync(firewall);
        Assert.Empty(server.Stores);
    }

    [Theory]
    [InlineData(0x0200, 0x0200, FirewallRuleFormat.V20)]
    [InlineData(0x020A, 0x020A, FirewallRuleFormat.V210)]
    [InlineData(0x0216, 0x0216, FirewallRuleFormat.V220)]
    [InlineData(0x021D, 0x021D, FirewallRuleFormat.V227)]

    // A later one than the client knows.
    [InlineData(0x0230, 0x0221, FirewallRuleFormat.V233)]
    public async Task Versions(ushort serverVersion, ushort version, FirewallRuleFormat format)
    {
        var server = new FirewallServer(serverVersion);
        await using var rpc = await ConnectAsync(server, NdrSyntax.Ndr64);
        var firewall = await FirewallClient.CreateAsync(rpc);
        Assert.Equal((serverVersion, version, format), (firewall.ServerVersion, firewall.Version, firewall.Format));
        await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        await store.AddRuleAsync(Web());
        Assert.True(await store.SetRuleEnabledAsync("{web}", false));
        Assert.False(Assert.Single(server.Rules).IsEnabled);

        // A condition that the server does not have is not left out.
        var rule = Web();
        rule.Id = "{users}";
        rule.LocalUsers = Users;
        if (format < FirewallRuleFormat.V220)
        {
            await FailsAsync(FirewallRuleFailure.NotWritable, () => store.AddRuleAsync(rule));
            Assert.Single(server.Rules);
        }
        else
        {
            await store.AddRuleAsync(rule);
            Assert.Equal(Users, server.Rules[1].LocalUsers);
        }
    }

    [Theory]
    [InlineData(0x0100)]
    [InlineData(0x0300)]
    public async Task OtherVersions(ushort version)
    {
        await using var rpc = await ConnectAsync(new(version), NdrSyntax.Ndr20);
        await Assert.ThrowsAsync<WireFormatException>(() => FirewallClient.CreateAsync(rpc));
    }

    /// <summary>
    /// An older client sees a rule without a condition that it does not know. It says so, and does not write it back.
    /// </summary>
    [Fact]
    public async Task ConditionsThatAreNotSeen()
    {
        var server = new FirewallServer(0x0221);
        await using var rpc = await ConnectAsync(server, NdrSyntax.Ndr64);
        var newer = await FirewallClient.CreateAsync(rpc);
        await using var store = await newer.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        var rule = Web();
        rule.LocalUsers = Users;
        await store.AddRuleAsync(rule);

        var older = await FirewallClient.CreateAsync(rpc, 0x020A);
        await using var again = await older.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        var seen = await again.FindRuleAsync("{web}");
        Assert.Null(seen!.LocalUsers);
        Assert.Equal(["a rule of version 2.33, read as version 2.10"], seen.GetUnseen());
        await FailsAsync(FirewallRuleFailure.NotWritable, () => again.SetRuleEnabledAsync("{web}", false));
        Assert.True(server.Rules[0].IsEnabled);
    }

    [Fact]
    public async Task HostileServers()
    {
        var server = new FirewallServer(0x021F);
        await using var rpc = await ConnectAsync(server, NdrSyntax.Ndr64);
        var firewall = await FirewallClient.CreateAsync(rpc);
        await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        await store.AddRuleAsync(Web());

        server.Fault = FirewallFault.Count;
        await Assert.ThrowsAnyAsync<WireFormatException>(() => store.GetRulesAsync());

        server.Fault = FirewallFault.MoreData;
        server.SettingReads = 0;
        var error = await Assert.ThrowsAsync<RpcException>(
            () => store.GetSettingAsync(FirewallProfiles.Public, FirewallProfileSetting.EnableFirewall));
        Assert.Equal((RpcError.Status, FirewallError.MoreData), (error.Error, error.Status));
        Assert.Equal(2, server.SettingReads);

        server.Fault = FirewallFault.NoHandle;
        await Assert.ThrowsAsync<WireFormatException>(() => firewall.OpenStoreAsync(FirewallStoreKind.Local));

        server.Fault = FirewallFault.PartlyIgnored;
        var altered = await FailsAsync(
            FirewallRuleFailure.Altered, () => store.SetRuleEnabledAsync("{web}", false));
        Assert.Equal(FirewallRuleStatus.PartiallyIgnored, altered.RuleStatus);

        // The connection goes on.
        server.Fault = FirewallFault.None;
        Assert.Single(await store.GetRulesAsync());
    }

    /// <summary>The policies that a gateway may have for a console that only looks, and for an administrator.</summary>
    [Fact]
    public async Task ThroughAProxy()
    {
        var server = new FirewallServer(0x0221);
        var full = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowInterface(FirewallManagement.Interface);
        await using (var rpc = await ConnectThroughProxyAsync(server, full))
        {
            var administrator = await FirewallClient.CreateAsync(rpc);
            await SettingsAsync(administrator);
            await RulesAsync(administrator);
            await using var store = await administrator.OpenStoreAsync(
                FirewallStoreKind.Local, FirewallAccess.ReadWrite);
            await store.AddRuleAsync(Web());
        }

        var readOnly = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowOperations(FirewallManagement.Interface, FirewallManagement.Operations.Reading);
        await using (var rpc = await ConnectThroughProxyAsync(server, readOnly))
        {
            var reader = await FirewallClient.CreateAsync(rpc);
            Assert.Equal(3, (await reader.GetStateAsync()).Count);
            await using var store = await reader.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
            Assert.Single(await store.GetRulesAsync(FirewallRuleFilter.Readable));
            var other = Web();
            other.Id = "{other}";
            foreach (var call in (Func<Task>[])
            [
                () => store.AddRuleAsync(other),
                () => store.SetRuleAsync(Web()),
                () => store.SetRuleEnabledAsync("{web}", false),
                () => store.DeleteRuleAsync("{web}"),
                () => store.SetSettingAsync(
                    FirewallProfiles.Public,
                    FirewallProfileSetting.EnableFirewall,
                    new FirewallSettingValue.Number(0)),
            ])
            {
                var error = await Assert.ThrowsAsync<RpcException>(call);
                Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
            }
        }

        Assert.True(Assert.Single(server.Rules).IsEnabled);
    }

    private static async Task SettingsAsync(FirewallClient firewall)
    {
        Assert.Equal(
            [
                new(FirewallProfiles.Domain, true, false),
                new(FirewallProfiles.Private, false, false),
                new(FirewallProfiles.Public, true, true),
            ],
            await firewall.GetStateAsync());
        Assert.Null(await firewall.GetGlobalSettingAsync(FirewallStoreKind.Local, FirewallGlobalSetting.CrlCheck));

        await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        var settings = await store.GetSettingsAsync(FirewallProfiles.Public);
        Assert.Equal((true, null), (settings.IsEnabled, settings.DefaultInbound));

        // Longer than the first buffer.
        Assert.Equal(1503, settings.LogFilePath!.Length);
        Assert.Equal([FirewallServer.Interface], settings.DisabledInterfaces);
        Assert.Empty((await store.GetSettingsAsync(FirewallProfiles.Domain)).DisabledInterfaces!);

        const FirewallProfileSetting Inbound = FirewallProfileSetting.DefaultInboundAction;
        await store.SetSettingAsync(FirewallProfiles.Public, Inbound, new FirewallSettingValue.Number(1));
        Assert.Equal(
            FirewallDefaultAction.Block, (await store.GetSettingsAsync(FirewallProfiles.Public)).DefaultInbound);
        Assert.Equal(
            new(new FirewallSettingValue.Number(1), FirewallOrigin.Local),
            await store.GetSettingAsync(FirewallProfiles.Public, Inbound));
        await store.SetSettingAsync(FirewallProfiles.Public, Inbound, null);
        Assert.Null(await store.GetSettingAsync(FirewallProfiles.Public, Inbound));
    }

    private static async Task RulesAsync(FirewallClient firewall)
    {
        await using (var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite))
        {
            Assert.Empty(await store.GetRulesAsync());
            await store.AddRuleAsync(Web());
            await RefusedAsync(FirewallError.AlreadyExists, () => store.AddRuleAsync(Web()));
            var outbound = FirewallRule.Create("{out}", "Out", FirewallDirection.Outbound, FirewallAction.Block);
            outbound.Protocol = new FirewallProtocol.Udp(new() { Keywords = FirewallPortKeywords.Teredo }, new());
            var wrong = await RefusedAsync(FirewallError.InvalidParameter, () => store.AddRuleAsync(outbound));
            Assert.Equal(new FirewallRuleStatus(0x0010_0021), wrong.RuleStatus);
            outbound.Protocol = new FirewallProtocol.Any();
            await store.AddRuleAsync(outbound);

            var stored = await store.FindRuleAsync("{WEB}");
            Assert.Equal(firewall.Version, stored!.SchemaVersion);
            CheckWeb(stored);
            Assert.Empty(stored.GetUnseen());

            await ListsAsync(new(), "{web}", "{out}");
            await ListsAsync(new() { Direction = FirewallDirection.Outbound }, "{out}");
            await ListsAsync(new() { IsEnabled = true }, "{web}");
            await ListsAsync(new() { Profiles = FirewallProfiles.Public }, "{out}");

            Assert.True(await store.SetRuleEnabledAsync("{web}", false));
            Assert.False(await store.SetRuleEnabledAsync("{none}", false));
            var changed = await store.FindRuleAsync("{web}");
            Assert.False(changed!.IsEnabled);
            changed.Service = "web";
            await store.SetRuleAsync(changed);
            changed = await store.FindRuleAsync("{web}");
            Assert.Equal("web", changed!.Service);
            CheckWeb(changed);

            // Not to be written back.
            var shown = await store.GetRulesAsync(FirewallRuleFilter.Readable);
            await FailsAsync(FirewallRuleFailure.NotWritable, () => store.SetRuleAsync(shown[0]));

            var withMetadata = await store.GetRulesAsync(new() { Flags = FirewallListFlags.IncludeMetadata });
            Assert.Equal([FirewallEnforcementState.DisabledObject], withMetadata[0].Metadata!.States);

            Assert.True(await store.DeleteRuleAsync("{web}"));
            Assert.False(await store.DeleteRuleAsync("{web}"));
            Assert.True(await store.DeleteRuleAsync("{out}"));

            Assert.Equal("Other firewall", Assert.Single(await store.GetProductsAsync()).Name);
            Assert.Equal("Café", Assert.Single(await store.GetNetworksAsync()).Name);
            Assert.Empty(await store.GetAdaptersAsync());

            async Task ListsAsync(FirewallRuleFilter filter, params string[] ids) =>
                Assert.Equal(ids, (await store.GetRulesAsync(filter)).Select(r => r.Id));
        }

        await using var readOnly = await firewall.OpenStoreAsync(FirewallStoreKind.Local);
        await RefusedAsync(FirewallError.AccessDenied, () => readOnly.AddRuleAsync(Web()));
    }

    private static FirewallRule Web()
    {
        var rule = FirewallRule.Create("{web}", "Web", FirewallDirection.Inbound, FirewallAction.Allow);
        rule.IsEnabled = true;
        rule.Profiles = FirewallProfiles.Domain;
        rule.Protocol = FirewallProtocol.TcpTo(80, 443);
        rule.RemoteAddresses.Ranges4 = [new(IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.20"))];
        rule.Application = @"C:\web\web.exe";
        return rule;
    }

    private static void CheckWeb(FirewallRule rule)
    {
        var tcp = Assert.IsType<FirewallProtocol.Tcp>(rule.Protocol);
        Assert.Equal(("80, 443", "any"), (tcp.Local.ToString(), tcp.Remote.ToString()));
        Assert.Equal("192.0.2.1-192.0.2.20", rule.RemoteAddresses.ToString());
        Assert.Equal(@"C:\web\web.exe", rule.Application);
    }

    private static async Task<FirewallRuleException> FailsAsync(FirewallRuleFailure failure, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<FirewallRuleException>(call);
        Assert.Equal(failure, error.Failure);
        return error;
    }

    private static async Task<FirewallRuleException> RefusedAsync(uint status, Func<Task> call)
    {
        var error = await FailsAsync(FirewallRuleFailure.Refused, call);
        Assert.Equal(status, error.Status);
        return error;
    }

    private static RpcServer Serve(FirewallServer server) => new(
        [server.Service],
        new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        });

    private static async Task<RpcClient> ConnectAsync(FirewallServer server, NdrSyntax syntax)
    {
        var config = new BindConfig(FirewallManagement.Interface)
        {
            Ndr64 = syntax == NdrSyntax.Ndr64,
            AuthLevel = AuthLevel.PacketPrivacy,
        };
        var rpc = await TestServer.ConnectAsync(Serve(server), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(FirewallManagement.Interface).Syntax);
        return rpc;
    }

    /// <summary>Through a proxy that ends the authentication of the client and opens its own connection.</summary>
    private static async Task<RpcClient> ConnectThroughProxyAsync(FirewallServer server, RpcPolicy policy)
    {
        var (client, proxy) = DuplexStream.Create();
        var options = new RpcServerOptions
        {
            Accounts = [ProxyFixture.Bob],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };

        // It ends with the connection, however it ends.
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            (_, bound, _) => TestServer.ConnectAsync(
                Serve(server),
                TestServer.Authenticated(
                    new BindConfig([.. bound]) { Ndr64 = false, AuthLevel = AuthLevel.PacketPrivacy })),
            options,
            policy.CreateFilter()).ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        var binder = ProxyFixture.BinderFor(ProxyFixture.Bob, AuthLevel.PacketPrivacy, FirewallManagement.Interface);
        return await RpcClient.BindAsync(new StreamTransport(client), binder).WaitAsync(EchoService.Limit);
    }
}
