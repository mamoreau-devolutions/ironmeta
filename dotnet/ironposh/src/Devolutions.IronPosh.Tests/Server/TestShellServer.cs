using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>A WinRM server in memory: a connector that opens connections to it.</summary>
internal sealed class TestShellServer : IStreamConnector, IAsyncDisposable
{
    public const string User = "alice", Password = "Passw0rd!";

    private readonly WinRmServer _server;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private readonly ConcurrentBag<Stream> _streams = [];

    public TestShellServer(IWinRmService service, params NetworkCredential[] accounts)
    {
        Service = service;
        _server = new WinRmServer(
            new()
            {
                Accounts = [new NetworkCredential(User, Password), new NetworkCredential("bob", Password), .. accounts],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                AllowBasic = true,
                AllowUnencrypted = true,
                OnFailure = Failures.Add,
            },
            service);
    }

    public TestShellServer(Func<IPsrpTransport> factory)
        : this(new WinRmShellService(factory))
    {
    }

    public IWinRmService Service { get; }

    public ConcurrentBag<Exception> Failures { get; } = [];

    /// <summary>Whether new connections are refused.</summary>
    public bool IsDown { get; set; }

    public int ConnectionCount => _connections.Count;

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        if (IsDown)
        {
            throw new IOException("the server is down");
        }

        var (client, server) = DuplexStream.Pair();
        _streams.Add(server);
        _connections.Add(_server.ServeAsync(server, cancellationToken: _stop.Token));
        return ValueTask.FromResult(new ConnectedStream(client));
    }

    /// <summary>Listens on a port of this computer too, for other programs.</summary>
    /// <returns>The port.</returns>
    public int Listen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _connections.Add(_server.ListenAsync(listener, useTls: false, _stop.Token));
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>Breaks all connections.</summary>
    public void Cut()
    {
        foreach (var stream in _streams)
        {
            stream.Dispose();
        }
    }

    public WinRmShellOptions Options(int connections = 4, WinRmAuthentication authentication = WinRmAuthentication.Basic) => new()
    {
        Connection = new WinRmOptions
        {
            ServerName = "server.test",
            Connector = this,
            Credential = new NetworkCredential(User, Password),
            Authentication = authentication,
            AllowCleartextPassword = true,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MaxConnections = connections,
        },
    };

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (Service is IAsyncDisposable disposable)
        {
            await disposable.DisposeAsync();
        }
    }
}

/// <summary>One end of a connection in memory.</summary>
internal sealed class DuplexStream(PipeReader reader, PipeWriter writer) : Stream
{
    private readonly Stream _reader = reader.AsStream();
    private readonly Stream _writer = writer.AsStream();

    public static (DuplexStream A, DuplexStream B) Pair()
    {
        var options = new PipeOptions(useSynchronizationContext: false);
        var (one, two) = (new Pipe(options), new Pipe(options));
        return (new(one.Reader, two.Writer), new(two.Reader, one.Writer));
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => _writer.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => _writer.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => _reader.Read(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _reader.ReadAsync(buffer, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => _writer.Write(buffer, offset, count);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        _writer.WriteAsync(buffer, cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            reader.CancelPendingRead();
            writer.Complete();
        }

        base.Dispose(disposing);
    }
}
