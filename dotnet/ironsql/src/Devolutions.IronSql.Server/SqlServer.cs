using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>How the client filled a TLS record.</summary>
/// <param name="Length">The length of its data.</param>
/// <param name="PacketLength">
/// The length that the TDS or SMP packet at its start declares; null when the record is too short for a header.
/// </param>
public readonly record struct ClientRecord(int Length, long? PacketLength)
{
    /// <summary>Whether the record holds one packet, whole: what SQL Server requires.</summary>
    public bool IsOnePacket => PacketLength == Length;
}

/// <summary>The settings of a <see cref="SqlServer"/>.</summary>
public sealed record SqlServerOptions
{
    public AcceptorOptions Acceptor { get; init; } = new();

    /// <summary>
    /// The certificate for TLS, with its private key. Without one, the server says that it does not encrypt, and
    /// clients that require it leave.
    /// </summary>
    public X509Certificate2? Certificate { get; init; }

    /// <summary>
    /// Refuses a TLS record that does not hold exactly one packet (a TDS packet, or an SMP packet with MARS), as SQL
    /// Server does with error 4014.
    /// </summary>
    public bool RequireOnePacketPerTlsRecord { get; init; } = true;

    /// <summary>The largest request to accept.</summary>
    public int MaxMessageLength { get; init; } = 256 * 1024 * 1024;

    /// <summary>
    /// Told about each TLS record of data from the clients, in order, from the login on. Called from any thread.
    /// </summary>
    public Action<ClientRecord>? OnClientRecord { get; init; }

    /// <summary>
    /// Told why a connection of the listener, or a MARS session, ended other than by the will of one side. Called from
    /// any thread.
    /// </summary>
    public Action<Exception>? OnConnectionError { get; init; }
}

/// <summary>
/// A TDS server that answers requests with a <see cref="SqlHandler"/>: it does not run SQL. It is made to test clients,
/// over TCP (<see cref="Listen"/>) or any stream (<see cref="ServeAsync"/>).
/// </summary>
public sealed class SqlServer : IAsyncDisposable
{
    private const byte TlsHandshakeRecord = 0x16;
    private const ushort FirstSessionId = 51;

    /// <summary>
    /// How long to wait after accepting failed for want of resources, which would fail again at once.
    /// </summary>
    private static readonly TimeSpan AcceptRetryDelay = TimeSpan.FromMilliseconds(100);

    private readonly SqlServerOptions _options;
    private readonly SqlHandler _handler;
    private readonly X509Certificate2? _certificate;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _lock = new();
    private readonly HashSet<Task> _connections = [];
    private CancellationTokenSource _drop = new();
    private Socket? _listener;
    private Task _accepting = Task.CompletedTask;
    private int _lastSessionId = FirstSessionId - 1;

    public SqlServer(SqlHandler handler, SqlServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _handler = handler;
        _options = options ?? new SqlServerOptions();
        _certificate = _options.Certificate is { } certificate ? WithUsableKey(certificate) : null;
    }

    /// <summary>Where the server listens.</summary>
    public IPEndPoint LocalEndPoint => (IPEndPoint?)_listener?.LocalEndPoint
        ?? throw new InvalidOperationException("the server does not listen");

    /// <summary>The value of <c>Server</c> in the connection strings of its clients: <c>host,port</c>.</summary>
    public string DataSource => $"{LocalEndPoint.Address},{LocalEndPoint.Port}";

    /// <summary>Starts a server that listens on a free port of the loopback address.</summary>
    public static SqlServer Start(SqlHandler handler, SqlServerOptions? options = null)
    {
        var server = new SqlServer(handler, options);
        server.Listen(new IPEndPoint(IPAddress.Loopback, 0));
        return server;
    }

    /// <summary>Listens until the server is disposed of. Port 0 takes a free one.</summary>
    public void Listen(IPEndPoint endPoint)
    {
        if (_listener is not null)
        {
            throw new InvalidOperationException("the server already listens");
        }

        var listener = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            listener.Bind(endPoint);
            listener.Listen();
        }
        catch
        {
            listener.Dispose();
            throw;
        }

        _listener = listener;
        _accepting = Task.Run(() => AcceptAsync(listener));
    }

    /// <summary>
    /// Serves one connection until it ends, then disposes of <paramref name="stream"/>. Throws when the connection
    /// fails, or when the client breaks the protocol.
    /// </summary>
    public async Task ServeAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        using var transport = new ServerTransport(stream, _options);

        // TDS 8.0 starts with TLS, TDS 7.x with PRELOGIN.
        if (await transport.PeekAsync(stop.Token).ConfigureAwait(false) is not { } first)
        {
            return;
        }

        var strict = first == TlsHandshakeRecord;
        if (strict)
        {
            await transport.AcceptTlsAsync(RequireCertificate(), inPreLogin: false, stop.Token).ConfigureAwait(false);
        }

        var writer = new PacketWriter(transport);
        using var authenticator = _handler.CreateAuthenticator();
        var login = await LogInAsync(transport, writer, strict, authenticator, stop.Token).ConfigureAwait(false);
        if (login is not { } info)
        {
            return;
        }

        writer.PacketSize = info.PacketSize;
        var id = unchecked((ushort)Interlocked.Increment(ref _lastSessionId));
        var session = new ServerSession(id, info, _options.Acceptor.InitialSessionState, authenticator?.Identity);
        if (info.Mars)
        {
            await new MarsServer(transport, exception => _options.OnConnectionError?.Invoke(exception))
                .RunAsync(ServeSessionAsync, stop.Token)
                .ConfigureAwait(false);
            return;
        }

        await new RequestLoop(_handler, session, transport, writer, _options.MaxMessageLength)
            .RunAsync(stop.Token)
            .ConfigureAwait(false);

        Task ServeSessionAsync(IPacketStream packets, CancellationToken token)
        {
            var sessionWriter = new PacketWriter(packets) { PacketSize = info.PacketSize };
            var marsSession = session.CreateMarsSession();
            return new RequestLoop(_handler, marsSession, packets, sessionWriter, _options.MaxMessageLength)
                .RunAsync(token);
        }
    }

    /// <summary>
    /// Closes the connections of the listener at once, as a failover or a network failure would. The server goes on
    /// accepting others.
    /// </summary>
    public void DropConnections()
    {
        CancellationTokenSource drop;
        lock (_lock)
        {
            drop = _drop;
            _drop = new CancellationTokenSource();
        }

        drop.Cancel();
    }

    /// <summary>Stops listening, closes the connections and waits for their handlers to return.</summary>
    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        _listener?.Dispose();
        await _accepting.ConfigureAwait(false);
        Task[] connections;
        lock (_lock)
        {
            connections = [.. _connections];
        }

        await Task.WhenAll(connections).ConfigureAwait(false);
        if (_certificate != _options.Certificate)
        {
            _certificate?.Dispose();
        }
    }

    /// <summary>
    /// The next connection <paramref name="accept"/> gives, whatever errors come before it: a client that gave up, or a
    /// process without a free handle, does not stop the server.
    /// </summary>
    internal static async Task<T> AcceptNextAsync<T>(Func<ValueTask<T>> accept, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                return await accept().ConfigureAwait(false);
            }
            catch (SocketException exception) when (!cancellationToken.IsCancellationRequested)
            {
                // An error of one connection is gone with it.
                if (exception.SocketErrorCode is not (
                    SocketError.ConnectionAborted or SocketError.ConnectionReset or SocketError.Interrupted))
                {
                    await Task.Delay(AcceptRetryDelay, cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    // On Windows, TLS cannot use a key that exists only in memory, such as that of a new self-signed certificate: a
    // copy imported from PKCS#12 has its key in a file until it is disposed of.
    private static X509Certificate2 WithUsableKey(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows() || !HasEphemeralKey(certificate))
        {
            return certificate;
        }

        var pkcs12 = certificate.Export(X509ContentType.Pkcs12);
        try
        {
#if NET9_0_OR_GREATER
            return X509CertificateLoader.LoadPkcs12(pkcs12, null);
#else
            return new X509Certificate2(pkcs12);
#endif
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs12);
        }

        static bool HasEphemeralKey(X509Certificate2 certificate)
        {
            using AsymmetricAlgorithm? key =
                (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey();
            return OperatingSystem.IsWindows() && key switch
            {
                RSACng rsa => rsa.Key.IsEphemeral,
                ECDsaCng ecdsa => ecdsa.Key.IsEphemeral,
                _ => false,
            };
        }
    }

    private X509Certificate2 RequireCertificate() =>
        _certificate ?? throw new SqlProtocolException("the client asks for TLS, but the server has no certificate");

    /// <summary>Runs the connection sequence; null when the client is not to be served.</summary>
    private async ValueTask<LoginInfo?> LogInAsync(
        ServerTransport transport,
        PacketWriter writer,
        bool strict,
        ILoginAuthenticator? authenticator,
        CancellationToken cancellationToken)
    {
        var options = _options.Acceptor;
        if (_certificate is null)
        {
            options = options with { Encryption = ServerEncryption.NotSupported };
        }

        var acceptor = new ServerAcceptor(options, strict);
        var step = acceptor.Step();
        while (true)
        {
            switch (step)
            {
                case AcceptorStep.Receive:
                    var message = await Framing.ReadMessageAsync(
                        transport,
                        ServerAcceptor.MaxLoginMessageLength,
                        acceptor.TlsEndsAfterFirstPacket ? transport.DisableTls : null,
                        cancellationToken).ConfigureAwait(false);
                    if (message is null)
                    {
                        return null;
                    }

                    step = acceptor.Step(message.Type, message.Payload);
                    CryptographicOperations.ZeroMemory(message.Payload);
                    continue;
                case AcceptorStep.Send send:
                    await writer.WriteAsync(send.Type, send.Payload, isLast: true, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case AcceptorStep.TlsHandshake:
                    await transport.AcceptTlsAsync(RequireCertificate(), inPreLogin: true, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case AcceptorStep.DisableTls:
                    transport.DisableTls();
                    break;
                case AcceptorStep.Authenticate authenticate:
                    acceptor.Decide(authenticator is null
                        ? _handler.Login(authenticate.Request)
                        : await authenticator.AuthenticateAsync(authenticate.Request, cancellationToken)
                            .ConfigureAwait(false));
                    break;
                case AcceptorStep.Close:
                    await transport.CloseAsync(cancellationToken).ConfigureAwait(false);
                    return null;
                case AcceptorStep.Accepted accepted:
                    return accepted.Info;
            }

            step = acceptor.Step();
        }
    }

    private async Task AcceptAsync(Socket listener)
    {
        try
        {
            while (true)
            {
                var socket = await AcceptNextAsync(() => listener.AcceptAsync(_stop.Token), _stop.Token)
                    .ConfigureAwait(false);
                lock (_lock)
                {
                    var connection = ServeAsync(socket, _drop.Token);
                    _connections.Add(connection);
                    _ = connection.ContinueWith(
                        done =>
                        {
                            lock (_lock)
                            {
                                _connections.Remove(done);
                            }
                        },
                        CancellationToken.None,
                        TaskContinuationOptions.None,
                        TaskScheduler.Default);
                }
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException)
        {
            // The server was disposed of.
        }
    }

    private async Task ServeAsync(Socket socket, CancellationToken drop)
    {
        await Task.Yield();
        try
        {
            socket.NoDelay = true;
            await ServeAsync(new NetworkStream(socket, ownsSocket: true), drop).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            if (!drop.IsCancellationRequested && !_stop.IsCancellationRequested)
            {
                _options.OnConnectionError?.Invoke(exception);
            }
        }
        finally
        {
            socket.Dispose();
        }
    }
}
