using System.ComponentModel;
using System.IO.Pipes;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>A connection that is logged in.</summary>
/// <param name="Mux">The sessions of the connection, when it has Multiple Active Result Sets.</param>
/// <param name="Transport">The connection, or its first session.</param>
/// <param name="Certificate">The certificate of the server (DER), when there was TLS.</param>
/// <param name="Address">What was connected to, for connections that Azure SQL redirected.</param>
internal sealed record Established(
    SmpMux? Mux,
    Transport Transport,
    ConnectionResult Result,
    byte[]? Certificate,
    string Address);

/// <summary>Makes connections: finds the server, does what <see cref="ClientConnector"/> says, and follows redirections.</summary>
internal static class Establish
{
    private const string TcpProvider = "TCP Provider";
    private const string PipeProvider = "Named Pipes Provider";

    /// <summary>The database is there, but the partner serves it.</summary>
    private const int DatabaseIsMirror = 954;
    private static readonly TimeSpan BrowserTimeout = TimeSpan.FromSeconds(5);
    private static readonly EntraTokenCache Tokens = new();
    private static readonly SemaphoreSlim[] TokenRequests = [.. Enumerable.Range(0, 16).Select(_ => new SemaphoreSlim(1))];

    /// <summary>Connects to the server of <paramref name="config"/>, or else to its failover partner.</summary>
    public static async ValueTask<Established> Connect(
        bool async,
        SqlConfig config,
        ClientOptions options,
        byte[]? recovery,
        Deadline deadline)
    {
        config = CurrentUser.Keep(config);
        if (string.IsNullOrEmpty(config.FailoverPartner))
        {
            return await ConnectTo(async, config, options, recovery, deadline).ConfigureAwait(false);
        }

        try
        {
            // A server that is off does not even refuse: its partner needs time too.
            using var half = deadline.Half();
            return await ConnectTo(async, config, options, recovery, half).ConfigureAwait(false);
        }
        catch (SqlException e) when (
            (e.IsConnectionError || e.Number == DatabaseIsMirror) && !deadline.Token.IsCancellationRequested)
        {
            return await ConnectTo(async, config.WithServer(config.FailoverPartner), options, recovery, deadline)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Connects to the server of <paramref name="config"/>, for others to talk to it.</summary>
    public static async ValueTask<ConnectedStream> OpenStream(SqlConfig config, ClientOptions options, Deadline deadline) =>
        (await Open(async: true, config, options, deadline).ConfigureAwait(false)).Connection;

    /// <summary>Logs in over a stream of the caller, which cannot be redirected.</summary>
    public static async ValueTask<Established> Over(
        bool async,
        ConnectedStream stream,
        SqlConfig config,
        ClientOptions options,
        byte[]? recovery,
        Deadline deadline)
    {
        config = CurrentUser.Keep(config);
        var endpoint = new Endpoint(stream, config.Port ?? SqlConfig.DefaultPort, "Stream");
        var established = await Login(async, endpoint, config, options, recovery, deadline).ConfigureAwait(false);
        if (established.Result.Routing is { } routing)
        {
            await established.Transport.Close(async).ConfigureAwait(false);
            throw SqlErrors.Login(
                config.Host,
                TcpProvider,
                new SqlProtocolException($"the server redirects to {routing.Host}, which a caller's stream cannot follow"),
                isAnswered: true);
        }

        return established;
    }

    private static async ValueTask<Established> ConnectTo(
        bool async,
        SqlConfig config,
        ClientOptions options,
        byte[]? recovery,
        Deadline deadline)
    {
        for (var redirections = 0; ; redirections++)
        {
            var endpoint = await Open(async, config, options, deadline).ConfigureAwait(false);
            var established = await Login(async, endpoint, config, options, recovery, deadline).ConfigureAwait(false);
            if (established.Result.Routing is not { } routing)
            {
                return established;
            }

            await established.Transport.Close(async).ConfigureAwait(false);
            if (redirections == config.MaxRedirections)
            {
                throw SqlErrors.Login(
                    config.Host,
                    endpoint.Provider,
                    new SqlProtocolException($"more than {config.MaxRedirections} redirections"),
                    isAnswered: true);
            }

            config = config.FollowRouting(routing);
        }
    }

    /// <summary>A connection to log in over.</summary>
    /// <param name="Port">Null for a named pipe.</param>
    /// <param name="Provider">What SqlClient calls it in its messages.</param>
    private sealed record Endpoint(ConnectedStream Connection, int? Port, string Provider)
    {
        public Stream Stream => Connection.Stream;

        public bool IsTlsTerminated => Connection.IsTlsTerminated;
    }

    private static async ValueTask<Endpoint> Open(bool async, SqlConfig config, ClientOptions options, Deadline deadline)
    {
        var server = config.Host;
        var provider = config.Transport == SqlTransport.NamedPipe ? PipeProvider : TcpProvider;
        try
        {
            if (options.StreamConnector is null)
            {
                if (config.Transport == SqlTransport.NamedPipe)
                {
                    return await OpenPipe(async, config, deadline).ConfigureAwait(false);
                }

                if (config.Transport == SqlTransport.Auto && config.Port is null && HasLocalPipe(config))
                {
                    try
                    {
                        return await OpenPipe(async, config, deadline).ConfigureAwait(false);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        // TCP may do.
                    }
                }
            }

            var port = config.Port ?? SqlConfig.DefaultPort;
            if (config.Port is null && config.Instance is { } instance)
            {
                port = await FindPort(async, config.Host, instance, deadline).ConfigureAwait(false);
            }

            if (options.StreamConnector is { } connector)
            {
                // It has no synchronous form.
                var connecting = connector.ConnectAsync(config.Host, port, deadline.Token);
                var stream = async ? await connecting.ConfigureAwait(false) : connecting.AsTask().GetAwaiter().GetResult();
                return new Endpoint(stream, port, TcpProvider);
            }

            var tcp = await OpenTcp(async, config, port, deadline).ConfigureAwait(false);
            return new Endpoint(new ConnectedStream(tcp), port, TcpProvider);
        }
        catch (Exception e) when (e is not SqlException)
        {
            if (deadline.IsExpired)
            {
                throw SqlErrors.Unreachable(server, provider);
            }

            ThrowIfOver(deadline, server, e);
            throw e is SocketException or IOException or UnauthorizedAccessException or PlatformNotSupportedException
                ? SqlErrors.Connect(
                    server,
                    e,
                    provider,
                    config.Transport == SqlTransport.NamedPipe && FindWindowsError(e) is { } code ? code : null)
                : e;
        }
    }

    private static int? FindWindowsError(Exception e) =>
        OperatingSystem.IsWindows() && (e.HResult & 0xFFFF_0000) == 0x8007_0000 ? e.HResult & 0xFFFF : null;

    private static async ValueTask<int> FindPort(bool async, string host, string instance, Deadline deadline)
    {
        try
        {
            var asking = SqlServerBrowser.FindInstanceAsync(host, instance, BrowserTimeout, deadline.Token);
            var found = async ? await asking.ConfigureAwait(false) : asking.GetAwaiter().GetResult();
            return found.TcpPort
                ?? throw new SqlProtocolException($"instance {instance} does not listen on TCP");
        }
        catch (Exception e) when (e is SocketException or TimeoutException or WireFormatException)
        {
            if (!deadline.IsExpired)
            {
                ThrowIfOver(deadline, host, e);
            }

            throw SqlErrors.Instance($@"{host}\{instance}", e);
        }
    }

    private static async ValueTask<Stream> OpenTcp(bool async, SqlConfig config, int port, Deadline deadline)
    {
        IPAddress[] addresses;
        if (IPAddress.TryParse(config.Host, out var literal))
        {
            addresses = [literal];
        }
        else
        {
            // Name resolution has no synchronous form that can be given up.
            var resolving = HostNames.FindAddressesAsync(config.Host, deadline.Token);
            addresses = async ? await resolving.ConfigureAwait(false) : resolving.GetAwaiter().GetResult();
        }

        if (config.MultiSubnetFailover && addresses.Length > 1)
        {
            var racing = Race(addresses, port, deadline.Token);
            return async ? await racing.ConfigureAwait(false) : racing.GetAwaiter().GetResult();
        }

        Exception? error = null;
        foreach (var address in addresses)
        {
            try
            {
                return await OpenTcp(async, new IPEndPoint(address, port), deadline).ConfigureAwait(false);
            }
            catch (SocketException e) when (!deadline.Token.IsCancellationRequested)
            {
                error = e;
            }
        }

        throw error ?? new SocketException((int)SocketError.HostNotFound);
    }

    private static async ValueTask<Stream> OpenTcp(bool async, IPEndPoint endpoint, Deadline deadline)
    {
        var socket = NewSocket(endpoint.AddressFamily);
        try
        {
            if (async)
            {
                await socket.ConnectAsync(endpoint, deadline.Token).ConfigureAwait(false);
            }
            else
            {
                using var abort = deadline.Attach(socket);
                socket.Connect(endpoint);
            }

            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Connects to every address of an availability group's listener at once: only one of its subnets is up.
    /// </summary>
    private static async Task<Stream> Race(IPAddress[] addresses, int port, CancellationToken cancellationToken)
    {
        using var others = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var attempts = addresses.Take(64).Select(address => ConnectSocket(address, port, others.Token)).ToList();
        Exception? error = null;
        Socket? winner = null;
        while (attempts.Count != 0)
        {
            var attempt = await Task.WhenAny(attempts).ConfigureAwait(false);
            attempts.Remove(attempt);
            try
            {
                var socket = await attempt.ConfigureAwait(false);
                if (winner is null)
                {
                    winner = socket;
                    await others.CancelAsync().ConfigureAwait(false);
                }
                else
                {
                    socket.Dispose();
                }
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException)
            {
                error ??= e;
            }
        }

        return winner is null ? throw error! : new NetworkStream(winner, ownsSocket: true);
    }

    private static async Task<Socket> ConnectSocket(IPAddress address, int port, CancellationToken cancellationToken)
    {
        var socket = NewSocket(address.AddressFamily);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static Socket NewSocket(AddressFamily family)
    {
        var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };

        // An idle connection of a pool finds out that the server, or a firewall on the way, forgot it.
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 30);
        socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 1);
        return socket;
    }

    private static bool IsLocal(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
        || host.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether the server is an instance of this computer that has a named pipe. It is looked for in the list of pipes: to
    /// ask about it in another way would open it.
    /// </summary>
    private static bool HasLocalPipe(SqlConfig config)
    {
        if (!OperatingSystem.IsWindows() || !IsLocal(config.Host))
        {
            return false;
        }

        try
        {
            const string Pipes = @"\\.\pipe\";
            var path = Pipes + config.EffectivePipeName;
            return Directory.EnumerateFiles(Pipes).Any(pipe => pipe.Equals(path, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static async ValueTask<Endpoint> OpenPipe(bool async, SqlConfig config, Deadline deadline)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("named pipes of SQL Server need Windows");
        }

        // The login happens inside TDS: whoever owns the pipe may know who the user is, and no more.
        var pipe = new NamedPipeClientStream(
            IsLocal(config.Host) ? "." : config.Host,
            config.EffectivePipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough,
            TokenImpersonationLevel.Identification);
        try
        {
            // It waits while every instance of the pipe is busy, which is normal, but also while there is none.
            var limit = deadline.Remaining is { } left ? (int)Math.Min(int.MaxValue, left.TotalMilliseconds) : Timeout.Infinite;
            if (async)
            {
                // Windows logs in to the computer of a remote pipe as the user of the thread.
                await CurrentUser.Run(config.Credentials, () => pipe.ConnectAsync(limit, deadline.Token)).ConfigureAwait(false);
            }
            else
            {
                _ = CurrentUser.Run(config.Credentials, () =>
                {
                    pipe.Connect(limit);
                    return true;
                });
            }

            return new Endpoint(new ConnectedStream(pipe), null, PipeProvider);
        }
        catch (TimeoutException e)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            const int FileNotFound = 2;
            throw SqlErrors.Connect(config.Host, new Win32Exception(FileNotFound, e.Message), PipeProvider, FileNotFound);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async ValueTask<Established> Login(
        bool async,
        Endpoint endpoint,
        SqlConfig config,
        ClientOptions options,
        byte[]? recovery,
        Deadline deadline)
    {
        // What closes when the time is up. Closing twice does no harm.
        using var abort = deadline.Attach(endpoint.Stream);
        LoginDriver? driver = null;
        try
        {
            config = config with { Credentials = CredentialsFor(endpoint.Connection, config.Credentials) };
            driver = new LoginDriver(endpoint, config, options, deadline);
            return await driver.Run(async, recovery).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            await endpoint.Stream.DisposeAsync().ConfigureAwait(false);
            ThrowIfOver(deadline, config.Host, e);
            var isAnswered = driver is { IsAnswered: true };
            throw e switch
            {
                SqlLoginException login => SqlErrors.Server(login.Errors),
                AuthenticationException when e is SecurityContextException security =>
                    SqlErrors.Authentication(config.Host, security, security.Status),
                AuthenticationException => SqlErrors.Login(
                    config.Host,
                    "SSL Provider",
                    e,
                    isAnswered,
                    e is CertificateRefusedException refused ? refused.Number : 0),
                SqlEncryptionException => SqlErrors.Login(config.Host, "SSL Provider", e, isAnswered),
                WireFormatException => SqlErrors.Login(config.Host, endpoint.Provider, e, isAnswered),
                IOException or SocketException or ObjectDisposedException =>
                    SqlErrors.Login(config.Host, endpoint.Provider, e, isAnswered, SqlErrors.FindNumber(e)),
                _ => e,
            };
        }
        finally
        {
            driver?.Dispose();
        }
    }

    /// <summary>What to log in with on this connection, whose connector may give an account and a KDC of its own.</summary>
    private static SqlCredentials CredentialsFor(ConnectedStream connection, SqlCredentials own)
    {
        var credentials = own;
        if (connection.Credential is { } account)
        {
            if (string.IsNullOrWhiteSpace(account.UserName))
            {
                throw new InvalidOperationException("the account of the connection has no user name");
            }

            credentials = own is SqlCredentials.Integrated windows
                ? new SqlCredentials.Integrated(windows.Options with
                {
                    UserName = account.UserName,
                    Password = account.Password,
                    Domain = account.Domain.Length == 0 ? null : account.Domain,
                    UseCurrentUser = false,
                })
                : new SqlCredentials.Login(account.UserName, account.Password);
        }

        if (credentials is not SqlCredentials.Integrated { Options: var login }
            || (connection.Credential is null && connection.KdcUrl is null))
        {
            return credentials;
        }

        return new SqlCredentials.Integrated(login with
        {
            KdcUrl = connection.KdcUrl?.OriginalString ?? login.KdcUrl,

            // As ClientSecurityOptions.For: the system's library finds the KDC itself. Only it has the current user.
            Backend = login.Backend == SecurityBackend.System && !login.UseCurrentUser
                ? SecurityBackend.Portable
                : login.Backend,
        });
    }

    /// <summary>Throws what the end of the connect timeout, or of the caller's patience, caused.</summary>
    private static void ThrowIfOver(Deadline deadline, string server, Exception cause)
    {
        if (deadline.IsExpired)
        {
            throw SqlErrors.ConnectTimeout(server);
        }

        if (deadline.Token.IsCancellationRequested)
        {
            throw new OperationCanceledException("the connection was given up", cause, deadline.Caller);
        }
    }

    /// <summary>Does the steps of a <see cref="ClientConnector"/>.</summary>
    private sealed class LoginDriver(Endpoint endpoint, SqlConfig config, ClientOptions options, Deadline deadline) : IDisposable
    {
        private readonly PacketChannel _channel = new(
            new StreamTransport(endpoint.Stream, endpoint.Stream, endpoint.IsTlsTerminated),
            Math.Min(Packet.DefaultSize, Tls.MaxWrite));

        private WindowsLogin? _windows;
        private TlsStream? _tls;
        private PreLoginStream? _inner;
        private ChannelBinding? _binding;
        private byte[]? _certificate;

        /// <summary>Whether the server said anything yet.</summary>
        public bool IsAnswered { get; private set; }

        public async ValueTask<Established> Run(bool async, byte[]? recovery)
        {
            // With MARS, the record also holds the header of SMP.
            var largest = Tls.MaxWrite - (config.Mars ? SmpHeader.Size : 0);
            var connector = new ClientConnector(
                OperatingSystem.IsAndroid() ? config with { PacketSize = Math.Min(config.PacketSize, largest) } : config,
                config.Host,
                endpoint.Port)
            {
                CanonicalHost = await FindCanonicalHost(async).ConfigureAwait(false),
                IsTlsTransport = endpoint.IsTlsTerminated,
                Recovery = recovery,
            };

            var step = connector.Step();
            while (true)
            {
                switch (step)
                {
                    case ConnectorStep.Send send:
                        await Send(async, send).ConfigureAwait(false);
                        step = connector.Step();
                        break;
                    case ConnectorStep.Receive:
                        var message = await _channel.ReadMessage(async, ClientConnector.MaxLoginResponseLength).ConfigureAwait(false);
                        IsAnswered = true;
                        step = connector.Step(message);
                        break;
                    case ConnectorStep.TlsHandshake handshake:
                        await StartTls(async, handshake.InPreLogin, connector.Encryption).ConfigureAwait(false);
                        connector.TlsEstablished();
                        step = connector.Step();
                        break;
                    case ConnectorStep.Authenticate authenticate:
                        var token = await Authenticate(async, authenticate.ServerToken, connector).ConfigureAwait(false);
                        step = connector.ProvideSecurityToken(token);
                        break;
                    case ConnectorStep.AcquireToken acquire:
                        var access = await AcquireToken(async, acquire.Info).ConfigureAwait(false);
                        step = connector.ProvideFedAuthToken(access.Token);
                        break;
                    case ConnectorStep.Connected connected:
                        return await Finish(async, connected.Result).ConfigureAwait(false);
                    default:
                        throw new InvalidOperationException("unknown step");
                }
            }
        }

        public void Dispose()
        {
            _windows?.Dispose();
            _binding?.Dispose();
        }

        private async ValueTask Send(bool async, ConnectorStep.Send send)
        {
            try
            {
                if (send.ThenDisableTls)
                {
                    await _channel.SendThenDisableTls(async, send.Type, send.Payload, Downgrade).ConfigureAwait(false);
                }
                else
                {
                    await _channel.Send(async, send.Type, send.Payload).ConfigureAwait(false);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(send.Payload);
            }
        }

        private StreamTransport Downgrade()
        {
            _inner!.Detach();
            _tls!.Dispose();
            return new StreamTransport(endpoint.Stream, endpoint.Stream, endpoint.IsTlsTerminated);
        }

        private async ValueTask StartTls(bool async, bool inPreLogin, NegotiatedEncryption encryption)
        {
            if (!inPreLogin && endpoint.IsTlsTerminated)
            {
                // Whoever opened the stream checked the certificate, and only it could: one to compare with is of no use.
                if (config.ServerCertificate is not null || config.ServerCertificateSha256 is not null)
                {
                    throw new SqlEncryptionException(
                        "the certificate of the server cannot be compared over a stream that already is TLS");
                }

                return;
            }

            (_tls, _inner) = await Tls.Handshake(
                async,
                endpoint.Stream,
                config,
                options,
                inPreLogin,
                encryption == NegotiatedEncryption.LoginOnly,
                deadline).ConfigureAwait(false);
            _certificate = _tls.RemoteCertificate?.GetRawCertData();
            _channel.Transport = new StreamTransport(_tls, endpoint.Stream, encrypted: true);
        }

        private async ValueTask<string?> FindCanonicalHost(bool async)
        {
            if (!ClientConnector.NeedsCanonicalHost(config))
            {
                return null;
            }

            if (IsLocal(config.Host))
            {
                return Dns.GetHostName();
            }

            if (IPAddress.TryParse(config.Host, out _))
            {
                return null;
            }

            try
            {
                var resolving = HostNames.FindCanonicalAsync(config.Host, deadline.Token);
                var name = async ? await resolving.ConfigureAwait(false) : resolving.GetAwaiter().GetResult();
                return name.Length == 0 || IPAddress.TryParse(name, out _) ? null : name;
            }
            catch (SocketException)
            {
                // Only a tunnel knows it, maybe.
                return null;
            }
        }

        private async ValueTask<byte[]> Authenticate(bool async, byte[] serverToken, ClientConnector connector)
        {
            if (_windows is not null)
            {
                return await _windows.Step(async, serverToken, deadline.Token).ConfigureAwait(false);
            }

            var credentials = ((SqlCredentials.Integrated)config.Credentials).Options;
            var bound = credentials.ChannelBinding && _tls is not null;
            if (bound)
            {
                _binding = _tls!.TransportContext.GetChannelBinding(ChannelBindingKind.Endpoint);
            }

            (_windows, var token) = await WindowsLogin.Start(
                async,
                credentials,
                connector.ServicePrincipalNames,
                bound ? _certificate : null,
                _binding,
                options,
                deadline.Token).ConfigureAwait(false);
            return token;
        }

        /// <summary>
        /// Gets a token from the cache, or from the application: one request at a time for an identity, for those that wait
        /// find it in the cache.
        /// </summary>
        private async ValueTask<EntraToken> AcquireToken(bool async, FedAuthInfoToken info)
        {
            var credentials = ((SqlCredentials.Entra)config.Credentials).Options;
            var provider = options.TokenProvider ?? throw new InvalidOperationException(
                $"a login with {credentials.Method} needs a token provider: see {nameof(ClientOptions)}.{nameof(ClientOptions.TokenProvider)}");
            var request = EntraTokenRequest.Create(credentials, info, config);
            var turn = TokenRequests[(int)((uint)request.CacheKey.GetHashCode() % (uint)TokenRequests.Length)];

            deadline.Pause();
            try
            {
                if (async)
                {
                    await turn.WaitAsync(deadline.Token).ConfigureAwait(false);
                }
                else
                {
                    turn.Wait(deadline.Token);
                }

                try
                {
                    if (Tokens.Get(request, DateTimeOffset.UtcNow) is { } cached)
                    {
                        return cached;
                    }

                    var asking = provider(request, deadline.Token);
                    var token = async ? await asking.ConfigureAwait(false) : asking.AsTask().GetAwaiter().GetResult();
                    Tokens.Add(request, token);
                    return token;
                }
                finally
                {
                    turn.Release();
                }
            }
            finally
            {
                deadline.Resume();
            }
        }

        private async ValueTask<Established> Finish(bool async, ConnectionResult result)
        {
            var transport = _channel.Transport;
            var mux = result.Mars && result.Routing is null ? new SmpMux(transport) : null;
            if (mux is not null)
            {
                transport = await mux.Open(async).ConfigureAwait(false);
            }

            return new Established(
                mux,
                transport,
                result,
                _certificate,
                endpoint.Port is { } port ? $"{config.Host},{port}" : config.Host);
        }
    }
}
