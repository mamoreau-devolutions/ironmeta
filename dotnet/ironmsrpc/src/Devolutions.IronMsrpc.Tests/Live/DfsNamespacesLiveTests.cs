using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>Only reads. The server may have no namespace.</summary>
public class DfsNamespacesLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsNamespaces(SecurityPackage package)
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            DfsNamespaceManagement.Pipe, DfsNamespaceManagement.Interface, package: package);
        var client = new DfsNamespaceClient(rpc);
        Assert.True(await client.GetVersionAsync() >= 4);
        Assert.True((await client.GetSupportedVersionsAsync()).DomainBased.Major >= 1);

        var host = LiveServer.Host;
        await ToListAsync(client.GetDomainNamespacesAsync(host[(host.IndexOf('.') + 1)..]));
        foreach (var root in await ToListAsync(client.GetRootsAsync(host)))
        {
            var version = await client.GetNamespaceVersionAsync(root.Path);
            var hasSecurity = version.Major >= 2 || root.Kind == DfsNamespaceKind.Standalone;
            foreach (var detail in Enum.GetValues<DfsDetail>().Where(d => hasSecurity || d <= DfsDetail.Full))
            {
                var entries = await client.GetEntriesAsync(root.Path, detail).ToListAsync();
                Assert.NotEmpty(entries);
                Assert.Equal(entries[^1].Path, (await client.GetEntryAsync(entries[^1].Path, detail)).Path);
            }

            await client.GetGenerationAsync(root.Path);
            await client.GetCommentAsync(root.Path);
        }

        var error = await Assert.ThrowsAsync<RpcException>(
            () => client.GetEntryAsync($@"\\{host}\ironmsrpc-no-such-namespace"));
        Assert.Equal(DfsStatus.NotFound, error.Status);
    }

    /// <summary>Nothing when the server has none.</summary>
    private static async Task<List<DfsRoot>> ToListAsync(IAsyncEnumerable<DfsRoot> roots)
    {
        try
        {
            return await roots.ToListAsync();
        }
        catch (RpcException e) when (e.Status == DfsStatus.NotFound)
        {
            return [];
        }
    }
}
