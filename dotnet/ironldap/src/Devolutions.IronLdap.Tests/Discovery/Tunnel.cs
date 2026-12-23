using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Tests.Discovery;

/// <summary>
/// Forwards TCP over WebSockets, as Devolutions Gateway does: a path with a session, and a token that says where to go
/// and is good for one connection.
/// </summary>
internal sealed class Tunnel : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<string, (Guid Session, Uri Destination)> _tokens = new();
    private readonly Task _listening;
    private readonly Uri _url;

    public Tunnel()
    {
        // HttpListener cannot choose a free port.
        using (var free = new TcpListener(IPAddress.Loopback, 0))
        {
            free.Start();
            _url = new Uri($"ws://localhost:{((IPEndPoint)free.LocalEndpoint).Port}/jet/fwd/tcp");
        }

        _listener.Prefixes.Add($"http://localhost:{_url.Port}/");
        _listener.Start();
        _listening = ListenAsync();
        Proxy = new DpapiNgProxy
        {
            Url = _url,
            GetToken = (session, destination, _) =>
            {
                var token = Guid.NewGuid().ToString();
                _tokens[token] = (session, destination);
                return new(token);
            },
        };
    }

    public DpapiNgProxy Proxy { get; }

    /// <summary>The ports that the client was connected to, in order.</summary>
    public ConcurrentQueue<int> Ports { get; } = new();

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Close();
        await _listening;
        _stop.Dispose();
    }

    private async Task ListenAsync()
    {
        try
        {
            while (true)
            {
                _ = ForwardAsync(await _listener.GetContextAsync());
            }
        }
        catch (Exception) when (_stop.IsCancellationRequested)
        {
        }
    }

    private async Task ForwardAsync(HttpListenerContext context)
    {
        try
        {
            if (!_tokens.TryRemove(context.Request.QueryString["token"] ?? "", out var known)
                || context.Request.Url!.AbsolutePath != $"{_url.AbsolutePath}/{known.Session}")
            {
                context.Response.StatusCode = 403;
                context.Response.Close();
                return;
            }

            var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(known.Destination.Host, known.Destination.Port, _stop.Token);
            Ports.Enqueue(known.Destination.Port);
            await Task.WhenAny(UpAsync(socket, tcp.GetStream()), DownAsync(tcp.GetStream(), socket));
            socket.Dispose();
        }
        catch (Exception e) when (e is IOException or SocketException or WebSocketException
            or OperationCanceledException or HttpListenerException or ObjectDisposedException)
        {
            // The client sees its connection end.
            context.Response.Abort();
        }
    }

    private async Task UpAsync(WebSocket from, NetworkStream to)
    {
        var buffer = new byte[16 * 1024];
        while (await from.ReceiveAsync(buffer.AsMemory(), _stop.Token)
            is { MessageType: not WebSocketMessageType.Close } received)
        {
            await to.WriteAsync(buffer.AsMemory(0, received.Count), _stop.Token);
        }
    }

    private async Task DownAsync(NetworkStream from, WebSocket to)
    {
        var buffer = new byte[16 * 1024];
        while (await from.ReadAsync(buffer, _stop.Token) is > 0 and var count)
        {
            await to.SendAsync(buffer.AsMemory(0, count), WebSocketMessageType.Binary, true, _stop.Token);
        }
    }
}
