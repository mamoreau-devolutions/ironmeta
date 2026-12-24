using System.Net;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Firewall;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP, by an administrator of a Windows computer that lets its firewall be managed over the network; skipped on the
/// others.
/// </summary>
/// <remarks>
/// They read, and with <c>IRONMSRPC_TEST_FIREWALL_WRITE</c> set, one also adds a rule, which is disabled and blocks inbound
/// traffic, changes it and deletes it. It never enables a rule and touches no other one.
/// </remarks>
public class FirewallLiveTests
{
    /// <summary>No service has this port.</summary>
    private const ushort UnusedPort = 4;

    [SkippableTheory]
    [InlineData(NdrSyntax.Ndr20)]
    [InlineData(NdrSyntax.Ndr64)]
    public async Task ReadsAFirewall(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(syntax);
        var firewall = await FirewallClient.CreateAsync(rpc);
        Assert.Equal(3, (await firewall.GetStateAsync()).Count);
        Assert.True(await ReadStoreAsync(FirewallStoreKind.Local) > 0);
        Assert.True(await ReadStoreAsync(FirewallStoreKind.Dynamic) > 0);
        try
        {
            await ReadStoreAsync(FirewallStoreKind.GroupPolicyResult);
        }
        catch (RpcException e) when (e is { Error: RpcError.Status, Status: FirewallError.FileNotFound })
        {
            // No group policy sets anything.
        }

        await using var enforced = await firewall.OpenStoreAsync(FirewallStoreKind.Dynamic);
        var withMetadata = await enforced.GetRulesAsync(new()
        {
            Direction = FirewallDirection.Inbound,
            IsEnabled = true,
            Flags = FirewallListFlags.IncludeMetadata | FirewallListFlags.ResolveName,
        });
        Assert.Contains(withMetadata, r => r.Metadata is not null);
        await enforced.GetNetworksAsync();
        await enforced.GetAdaptersAsync();
        await enforced.GetProductsAsync();

        async Task<int> ReadStoreAsync(FirewallStoreKind kind)
        {
            await using var store = await firewall.OpenStoreAsync(kind);
            await store.GetSettingsAsync(FirewallProfiles.Domain);
            var rules = await store.GetRulesAsync();
            Assert.All(rules, r => Assert.True(r.Id.Length > 0 && Enum.IsDefined(r.Direction)));
            return rules.Count;
        }
    }

    /// <summary>The same rules in the structure of each version.</summary>
    [SkippableFact]
    public async Task ReadsInEachVersion()
    {
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr64);
        foreach (var format in Enum.GetValues<FirewallRuleFormat>())
        {
            var firewall = await FirewallClient.CreateAsync(rpc, (ushort)format);
            await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local);
            Assert.NotEmpty(await store.GetRulesAsync());
        }
    }

    [SkippableFact]
    public async Task AddsChangesAndDeletesADisabledRule()
    {
        LiveServer.Require("IRONMSRPC_TEST_FIREWALL_WRITE");
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr64);
        var firewall = await FirewallClient.CreateAsync(rpc);
        await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Local, FirewallAccess.ReadWrite);
        var before = await store.GetRulesAsync();
        var id = $"ironmeta-test-{Guid.NewGuid():N}";
        var rule = FirewallRule.Create(id, id, FirewallDirection.Inbound, FirewallAction.Block);
        rule.Profiles = FirewallProfiles.Domain | FirewallProfiles.Public;
        rule.Protocol = FirewallProtocol.TcpTo(UnusedPort);

        // Documentation addresses.
        rule.RemoteAddresses.Subnets4 = [new(IPAddress.Parse("192.0.2.0"), IPAddress.Parse("255.255.255.0"))];
        rule.Application = @"C:\ironmeta-test\none.exe";
        Assert.False(rule.IsEnabled);
        try
        {
            await store.AddRuleAsync(rule);
            var stored = await store.FindRuleAsync(id);
            Assert.NotNull(stored);
            Assert.False(stored.IsEnabled);
            Assert.Empty(stored.GetUnseen());
            Assert.Equal(
                (rule.Direction, rule.Action, rule.Profiles, rule.Application),
                (stored.Direction, stored.Action, stored.Profiles, stored.Application));
            Assert.Equal(
                [UnusedPort], Assert.IsType<FirewallProtocol.Tcp>(stored.Protocol).Local.Ranges);
            Assert.Equal(rule.RemoteAddresses.Subnets4, stored.RemoteAddresses.Subnets4);
            var twice = await Assert.ThrowsAsync<FirewallRuleException>(() => store.AddRuleAsync(rule));
            Assert.Equal(FirewallError.AlreadyExists, twice.Status);

            stored.Description = "changed";
            stored.Protocol = FirewallProtocol.UdpTo(UnusedPort);
            await store.SetRuleAsync(stored);
            var changed = await store.FindRuleAsync(id);
            Assert.Equal(("changed", false), (changed!.Description, changed.IsEnabled));
            Assert.IsType<FirewallProtocol.Udp>(changed.Protocol);
            Assert.Equal(rule.RemoteAddresses.Subnets4, changed.RemoteAddresses.Subnets4);
        }
        finally
        {
            await store.DeleteRuleAsync(id);
        }

        Assert.False(await store.DeleteRuleAsync(id));
        Assert.Equal(before.Select(r => r.Id), (await store.GetRulesAsync()).Select(r => r.Id));
    }

    private static async Task<RpcClient> ConnectAsync(NdrSyntax syntax)
    {
        var (host, options) = (LiveServer.Host, LiveServer.Options);
        try
        {
            return await RpcConnection.ConnectAsync(
                host,
                FirewallManagement.Interface,
                options with { Bind = new BindConfig { Ndr64 = syntax == NdrSyntax.Ndr64 } });
        }
        catch (RpcException e) when (e.Error == RpcError.EndpointNotFound)
        {
            Skip.If(true, "the server does not let its firewall be managed over the network");
            throw;
        }
    }
}
