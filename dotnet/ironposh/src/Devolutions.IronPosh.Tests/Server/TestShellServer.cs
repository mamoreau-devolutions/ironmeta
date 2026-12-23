using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
    public const string Name = "server.test", User = "alice", Password = "Passw0rd!";

    private readonly Lazy<WinRmServer> _server;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private readonly ConcurrentBag<Stream> _streams = [];

    public TestShellServer(IWinRmService service, params NetworkCredential[] accounts)
    {
        Service = service;
        Accounts = [new NetworkCredential(User, Password), new NetworkCredential("bob", Password), .. accounts];
        _server = new(() => new WinRmServer(
            new()
            {
                Accounts = Accounts,
                Certificate = Certificate,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                KerberosKey = KerberosKey,
                RequireChannelBinding = RequireChannelBinding,
                AllowBasic = true,
                AllowUnencrypted = true,
                OnFailure = Failures.Add,
                IdleTimeout = IdleTimeout,
            },
            service));
    }

    public TestShellServer(Func<IPsrpTransport> factory)
        : this(new WinRmShellService(factory))
    {
    }

    public IWinRmService Service { get; }

    public NetworkCredential[] Accounts { get; init; }

    public ConcurrentBag<Exception> Failures { get; } = [];

    /// <summary>The certificate of HTTPS; null for HTTP.</summary>
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>The service that Kerberos clients ask for; null for NTLM only.</summary>
    public KerberosServiceKey? KerberosKey { get; init; }

    public bool RequireChannelBinding { get; init; }

    /// <summary>When the server closes a connection that nothing uses; null for never.</summary>
    public TimeSpan? IdleTimeout { get; init; } = WinRmServerOptions.DefaultIdleTimeout;

    /// <summary>What a gateway gives with each connection: an account, or a KDC.</summary>
    public Func<ConnectedStream, ConnectedStream> OnConnect { get; init; } = stream => stream;

    /// <summary>For <see cref="OnConnect"/>: the first request that ends a pipeline gets lost, and its connection with it.</summary>
    public static Func<ConnectedStream, ConnectedStream> LoseFirstEnd()
    {
        var count = 0;
        return connected => connected with
        {
            Stream = new LosingStream(
                connected.Stream,
                text => text.Contains("shell/signal/terminate", StringComparison.Ordinal) && Interlocked.Increment(ref count) == 1),
        };
    }

    public int ConnectionCount => _connections.Count;

    internal static X509Certificate2 NewCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=IronPosh test {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // Schannel needs a key that is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        var (client, server) = DuplexStream.Pair();
        _streams.Add(server);
        _connections.Add(_server.Value.ServeAsync(
            server, Certificate is null ? WinRmServerTls.None : WinRmServerTls.Accept, cancellationToken: _stop.Token));
        return ValueTask.FromResult(OnConnect(new ConnectedStream(client)));
    }

    /// <summary>Listens on a port of this computer too, for other programs.</summary>
    /// <returns>The port.</returns>
    public int Listen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _connections.Add(_server.Value.ListenAsync(listener, useTls: false, _stop.Token));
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
            ServerName = Name,
            UseTls = Certificate is not null,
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

/// <summary>A connection that loses a request, and all that comes after it, without a word.</summary>
/// <param name="inner">The connection.</param>
/// <param name="isLost">Whether a request gets lost. It has to be in clear.</param>
internal sealed class LosingStream(Stream inner, Func<string, bool> isLost) : Stream
{
    private bool _isLost;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.ReadAsync(buffer, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _isLost |= isLost(Encoding.UTF8.GetString(buffer.Span));
        return _isLost ? ValueTask.CompletedTask : inner.WriteAsync(buffer, cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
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
