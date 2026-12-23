using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.RemoteShutdown;

namespace Devolutions.IronMsrpc.Tests.Live;

public class RemoteShutdownLiveTests
{
    /// <summary>
    /// Asks the endpoint mapper only. A shutdown is out of the question, and an abort would cancel one that somebody
    /// else asked for.
    /// </summary>
    [SkippableFact]
    public async Task EndpointHasAnObjectId()
    {
        var host = LiveServer.Host;
        var port = await RpcConnection.MapTcpAsync(
            host, WindowsShutdown.Interface, TestGateway.Connector, WindowsShutdown.ObjectId);
        Assert.InRange(port, 1, ushort.MaxValue);
        var error = await Assert.ThrowsAsync<RpcException>(
            () => RpcConnection.MapTcpAsync(host, WindowsShutdown.Interface, TestGateway.Connector));
        Assert.Equal(RpcError.EndpointNotFound, error.Error);
    }
}
