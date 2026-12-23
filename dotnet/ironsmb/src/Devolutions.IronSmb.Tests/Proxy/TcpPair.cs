using System.Net;
using System.Net.Sockets;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>
/// Connections between two sockets of a test, made again when the machine itself loses one: some do now and then, and
/// then the side that accepts waits for ever, though the other may take itself for connected. Both ends are the test's
/// own, so that this never hides a proxy or a server that hangs.
/// </summary>
internal static class TcpPair
{
    private const int Attempts = 4;

    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(10);

    public static Task<(TcpClient Near, TcpClient Far)> ConnectAsync(int? receiveBufferSize = null) =>
        ConnectAsync((near, far, _) => Task.FromResult((near, far)), receiveBufferSize);

    /// <summary>A connection, and what <paramref name="prepare"/> makes of its ends, both within the limit.</summary>
    public static async Task<T> ConnectAsync<T>(
        Func<TcpClient, TcpClient, CancellationToken, Task<T>> prepare, int? receiveBufferSize = null)
    {
        var failed = new List<Exception>();
        while (failed.Count < Attempts)
        {
            using var limit = new CancellationTokenSource(s_limit);
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var near = new TcpClient { NoDelay = true };
            TcpClient? far = null;
            try
            {
                near.ReceiveBufferSize = receiveBufferSize ?? near.ReceiveBufferSize;
                await near.ConnectAsync((IPEndPoint)listener.LocalEndpoint, limit.Token);
                far = await listener.AcceptTcpClientAsync(limit.Token);
                far.NoDelay = true;
                far.ReceiveBufferSize = receiveBufferSize ?? far.ReceiveBufferSize;
                return await prepare(near, far, limit.Token);
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or IOException)
            {
                near.Dispose();
                far?.Dispose();
                failed.Add(exception);
            }
        }

        throw new AggregateException("no connection to this machine", failed);
    }
}
