using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>
/// A port of a test server or proxy. <see cref="Connector"/> reaches it in memory; it also listens on TCP, for the
/// tests that need a socket. TCP connections on the loopback interface can take seconds on a busy computer, more than a
/// test may wait.
/// </summary>
internal sealed class TestListener : IAsyncDisposable
{
    private static readonly ConcurrentDictionary<int, TestListener> Listeners = new();

    private readonly CancellationTokenSource _stop = new();
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<Task> _serving = [];
    private readonly Func<Stream, CancellationToken, Task> _serve;
    private readonly Task _listening;

    /// <param name="listen">Serves the connections of a listener until cancelled.</param>
    /// <param name="serve">Serves one connection.</param>
    public TestListener(
        Func<TcpListener, CancellationToken, Task> listen,
        Func<Stream, CancellationToken, Task> serve)
    {
        _serve = serve;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _listening = listen(_listener, _stop.Token);
        Listeners[Port] = this;
    }

    /// <summary>Connects in memory to the ports of this class, and over TCP to any other.</summary>
    public static IStreamConnector Connector { get; } = new MemoryConnector();

    public int Port { get; }

    /// <summary>A connection in memory to a port of this class, for a test that speaks for itself.</summary>
    public static async Task<Stream> OpenAsync(int port)
    {
        Assert.True(Listeners.ContainsKey(port), "nothing listens in memory");
        return (await Connector.ConnectAsync("127.0.0.1", port)).Stream;
    }

    public async ValueTask DisposeAsync()
    {
        Listeners.TryRemove(Port, out _);
        await _stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _listening.WaitAsync(ScriptedServer.Patience));
        await Task.WhenAll(_serving).WaitAsync(ScriptedServer.Patience);
        _listener.Dispose();
        _stop.Dispose();
    }

    private async Task ServeAsync(Stream stream)
    {
        await Task.Yield();
        await using (stream)
        {
            try
            {
                await _serve(stream, _stop.Token);
            }
            catch (Exception)
            {
                // The client sees the connection close, as it does over TCP.
            }
        }
    }

    private sealed class MemoryConnector : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            if (!Listeners.TryGetValue(port, out var listener))
            {
                return TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
            }

            var (client, end) = Duplex.Create();
            listener._serving.Add(listener.ServeAsync(end));
            return new(new ConnectedStream(client));
        }
    }
}
