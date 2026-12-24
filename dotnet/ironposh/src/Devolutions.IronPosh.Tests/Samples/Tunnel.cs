using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronPosh.Tests.Samples;

/// <summary>
/// What a gateway does: forwards each WebSocket to a TCP connection of its own. A token opens one, once.
/// </summary>
internal sealed class Tunnel : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<string, (string Host, int Port)> _tokens = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private readonly ConcurrentBag<TcpClient> _targets = [];
    private readonly string _address;
    private readonly Task _accepting;

    public Tunnel()
    {
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            _address = $"localhost:{((IPEndPoint)probe.LocalEndpoint).Port}/";
        }

        _listener.Prefixes.Add($"http://{_address}");
        _listener.Start();
        _accepting = AcceptAsync();
    }

    /// <summary>How many tokens were given, and how many of them were used.</summary>
    public (int Given, int Used) Tokens => (_given, _connections.Count);

    private int _given;

    /// <summary>Where the connections go instead of where the client asks for; null for there.</summary>
    public (string Host, int Port)? Target { get; init; }

    /// <summary>The most tokens to give: a connection more is refused.</summary>
    public int MaxTokens { get; init; } = int.MaxValue;

    public WebSocketConnector Connector => new((host, port, _) =>
    {
        if (Interlocked.Increment(ref _given) > MaxTokens)
        {
            throw new InvalidOperationException("no more tokens");
        }

        return ValueTask.FromResult(new WebSocketTunnel { Url = new Uri(NewUrl(host, port)) });
    });

    /// <summary>An address with a new token, for a client in another program.</summary>
    public string NewUrl(string host, int port)
    {
        var token = Guid.NewGuid().ToString("N");
        _tokens[token] = Target ?? (host, port);
        return $"ws://{_address}?token={token}";
    }

    /// <summary>Drops the connections to the server.</summary>
    public void Cut()
    {
        foreach (var target in _targets)
        {
            // Null once its connection is over.
            target.Client?.Close(0);
        }
    }

    /// <summary>Drops the connections to the server, and waits until those of the client are closed too.</summary>
    public async Task CutAllAsync()
    {
        Cut();
        await Task.WhenAll(_connections).ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(30));
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            HttpListenerContext context;
            try
            {
                context = await _listener.GetContextAsync();
            }
            catch (Exception) when (_stop.IsCancellationRequested)
            {
                return;
            }

            if (!_tokens.TryRemove(context.Request.QueryString["token"] ?? "", out var destination))
            {
                context.Response.StatusCode = 403;
                context.Response.Close();
                continue;
            }

            _connections.Add(ForwardAsync(context, destination));
        }
    }

    private async Task ForwardAsync(HttpListenerContext context, (string Host, int Port) destination)
    {
        using var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
        using var target = new TcpClient { NoDelay = true };
        _targets.Add(target);
        using var over = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        try
        {
            await target.ConnectAsync(destination.Host, destination.Port, over.Token);
            var stream = target.GetStream();
            await await Task.WhenAny(ToServerAsync(), ToClientAsync());

            async Task ToServerAsync()
            {
                var buffer = new byte[64 * 1024];
                while (await socket.ReceiveAsync(buffer.AsMemory(), over.Token) is { MessageType: WebSocketMessageType.Binary } read)
                {
                    await stream.WriteAsync(buffer.AsMemory(0, read.Count), over.Token);
                }
            }

            async Task ToClientAsync()
            {
                var buffer = new byte[64 * 1024];
                while (await stream.ReadAsync(buffer, over.Token) is > 0 and var read)
                {
                    await socket.SendAsync(buffer.AsMemory(0, read), WebSocketMessageType.Binary, true, over.Token);
                }
            }
        }
        finally
        {
            await over.CancelAsync();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Close();
        await _accepting;
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
    }
}
