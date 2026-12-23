using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>
/// Serves sockets of this computer that are not TCP: unlike a stream in memory, one tells when its other side closed.
/// </summary>
internal sealed class LocalSocketListener : IStreamConnector, IAsyncDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"ironsql-{Guid.NewGuid():N}");
    private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    private readonly List<Task> _connections = [];
    private readonly Func<Stream, CancellationToken, Task> _serve;
    private CancellationTokenSource _drop = new();

    public LocalSocketListener(Func<Stream, CancellationToken, Task> serve)
    {
        _serve = serve;
        _listener.Bind(new UnixDomainSocketEndPoint(_path));
        _listener.Listen();
    }

    public int Count => _connections.Count;

    public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await client.ConnectAsync(new UnixDomainSocketEndPoint(_path), cancellationToken);
        var served = await _listener.AcceptAsync(cancellationToken);
        _connections.Add(ServeAsync(new NetworkStream(served, ownsSocket: true), _drop.Token));
        return new ConnectedStream(new NetworkStream(client, ownsSocket: true));
    }

    public async Task DropConnectionsAsync()
    {
        using var drop = _drop;
        _drop = new CancellationTokenSource();
        await drop.CancelAsync();
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public async ValueTask DisposeAsync()
    {
        await DropConnectionsAsync();
        _drop.Dispose();
        _listener.Dispose();
        File.Delete(_path);
    }

    private async Task ServeAsync(Stream stream, CancellationToken stop)
    {
        await using (stream)
        {
            await _serve(stream, stop);
        }
    }
}
