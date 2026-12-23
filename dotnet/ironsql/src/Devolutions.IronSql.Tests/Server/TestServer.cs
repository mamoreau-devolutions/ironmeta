using System.Net;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;

namespace Devolutions.IronSql.Tests.Server;

/// <summary>
/// A <see cref="SqlServer"/> with an address of <see cref="MemoryNetwork"/>: what listens on TCP depends on the network of
/// the computer, which may stall or lose a connection to itself.
/// </summary>
internal sealed class TestServer : IAsyncDisposable
{
    private readonly SqlServer _server;
    private readonly MemoryListener _listener;
    private readonly Action<Exception>? _onConnectionError;

    private TestServer(SqlHandler handler, SqlServerOptions options)
    {
        _server = new SqlServer(handler, options);
        _onConnectionError = options.OnConnectionError;
        _listener = new MemoryListener(ServeAndReportAsync) { TellsEnd = true };
        LocalEndPoint = MemoryNetwork.Instance.Add(_listener);
    }

    public IPEndPoint LocalEndPoint { get; }

    /// <summary>The value of <c>Server</c> in a connection string.</summary>
    public string DataSource => $"{LocalEndPoint.Address},{LocalEndPoint.Port}";

    public static TestServer Start(SqlHandler handler, SqlServerOptions? options = null) => new(handler, options ?? new());

    public Stream Connect() => _listener.Connect();

    public Task ServeAsync(Stream stream, CancellationToken cancellationToken) => _server.ServeAsync(stream, cancellationToken);

    public Task DropConnectionsAsync() => _listener.DropConnectionsAsync();

    public async ValueTask DisposeAsync()
    {
        MemoryNetwork.Instance.Remove(LocalEndPoint);
        await _listener.DisposeAsync();
        await _server.DisposeAsync();
    }

    /// <summary>Tells of errors as the listener of the server does.</summary>
    private async Task ServeAndReportAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            await _server.ServeAsync(stream, cancellationToken);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            _onConnectionError?.Invoke(e);
        }
    }
}
