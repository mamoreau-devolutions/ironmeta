using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP, by an administrator of a DHCP server. It only reads, and is skipped on a server without the DHCP service.
/// </summary>
public class DhcpServerLiveTests
{
    [SkippableFact]
    public async Task ReadsAServer()
    {
        await using var rpc = await ConnectAsync();
        var dhcp = new DhcpClient(rpc) { ServerName = LiveServer.Host };
        Assert.True((await dhcp.GetVersionAsync()).Major >= 5);
        await dhcp.GetConfigurationAsync();
        await dhcp.GetAuditLogAsync();
        await dhcp.GetStatisticsAsync();
        await dhcp.GetBindingsAsync();
        await dhcp.GetSuperscopesAsync();
        Assert.Contains(await ToListAsync(dhcp.GetOptionDefinitionsAsync()), o => o.Id == DhcpOptionId.Routers);
        await ToListAsync(dhcp.GetOptionsAsync(DhcpOptionLevel.Server));
        foreach (var scope in await dhcp.GetScopesAsync())
        {
            await dhcp.GetRangesAsync(scope.Address);
            await dhcp.GetExclusionsAsync(scope.Address);
            await ToListAsync(dhcp.GetReservationsAsync(scope.Address));
            await ToListAsync(dhcp.GetOptionsAsync(new DhcpOptionLevel.Scope(scope.Address)));
            var leases = await ToListAsync(dhcp.GetLeasesAsync(scope.Address));
            Assert.All(leases, l => Assert.Equal(scope.Address, l.Scope));
            await ToListAsync(dhcp.GetPoliciesAsync(scope.Address));
        }

        await ToListAsync(dhcp.GetPoliciesAsync(null));
        await ToListAsync(dhcp.GetFiltersAsync(DhcpFilterList.Allow));
        await ToListAsync(dhcp.GetFailoverRelationshipsAsync());
        await dhcp.GetConfiguration6Async(DhcpOptionLevel.Server);
        await dhcp.GetStatistics6Async();
        foreach (var scope in await dhcp.GetScopes6Async())
        {
            await ToListAsync(dhcp.GetLeases6Async(scope.Prefix));
            await ToListAsync(dhcp.GetReservations6Async(scope.Prefix));
        }
    }

    private static async Task<RpcClient> ConnectAsync()
    {
        var (host, options) = (LiveServer.Host, LiveServer.Options with { Bind = new(DhcpServerManagement.Interface2) });
        try
        {
            return await RpcConnection.ConnectAsync(host, DhcpServerManagement.Interface, options);
        }
        catch (RpcException e) when (e.Error == RpcError.EndpointNotFound)
        {
            Skip.If(true, "the server has no DHCP service");
            throw;
        }
    }

    private static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }
}
