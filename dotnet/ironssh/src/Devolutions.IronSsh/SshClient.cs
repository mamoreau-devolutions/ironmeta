using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>What a program printed, and how it ended.</summary>
public sealed record SshExecResult(byte[] Output, byte[] ErrorOutput, SshExit Exit);

/// <summary>
/// An SSH connection of a logged-in user. All its members, and its channels, can be used from several threads at once.
/// </summary>
/// <remarks>
/// Everything that waits on the connection fails with an <see cref="SshException"/> when it ends; <see cref="Closed"/> tells
/// about it as it happens. Disposing of the client ends the connection, its channels and its forwardings.
/// </remarks>
public sealed class SshClient : IDisposable, IAsyncDisposable
{
    private readonly Connection _connection;

    private SshClient(Connection connection)
    {
        _connection = connection;
        (HostKey, ServerIdentification, Algorithms, StreamConnector) = (
            connection.Connector.HostKey!,
            connection.Connector.ServerIdentification!,
            connection.Connector.Negotiated!,
            new TunnelConnector(this));
    }

    /// <summary>The host key of the server.</summary>
    public HostKey HostKey { get; }

    /// <summary>What the server says it is, such as <c>SSH-2.0-OpenSSH_9.6</c>.</summary>
    public string ServerIdentification { get; }

    /// <summary>The algorithms of the first key exchange.</summary>
    public NegotiatedAlgorithms Algorithms { get; }

    /// <summary>The messages that the server had for the user before the login.</summary>
    public IReadOnlyList<string> Banners => _connection.Banners;

    /// <summary>
    /// Whether the server can log in elsewhere as the user, which <see cref="SshKerberosOptions.Delegate"/> asks for. The login
    /// succeeds without it.
    /// </summary>
    public bool IsDelegated => _connection.IsDelegated;

    /// <summary>
    /// Completes when the connection ends: with the reason, or null when this side ended it. It does not fail.
    /// </summary>
    public Task<SshException?> Closed => _connection.Ended;

    /// <summary>
    /// Opens connections from the server, for the clients of other protocols, or for a second SSH connection through this one
    /// (<see cref="SshClientOptions.StreamConnector"/>), as <c>ssh -J</c> does. They end with this client.
    /// </summary>
    public IStreamConnector StreamConnector { get; }

    // ---- Connection ----

    /// <summary>Connects to a server and logs in.</summary>
    /// <exception cref="SshException">See <see cref="SshException.Error"/>.</exception>
    public static async Task<SshClient> ConnectAsync(
        string host, int port, SshClientOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        Check(options);

        // Before anything is awaited: the rest may run on another thread.
        using var user = options.Kerberos?.CaptureUser();
        using var timer = new LoginTimer(options.ConnectTimeout, cancellationToken);
        ConnectedStream connection;
        try
        {
            connection = await timer.RunAsync(
                token => options.StreamConnector.ConnectAsync(host, port, token),
                late => late.Stream.Dispose()).ConfigureAwait(false);
        }
        catch (SshException e) when (e.Error == SshError.Network)
        {
            throw new SshException(SshError.Unreachable, $"cannot connect to {host}:{port}: {e.Message}", e.InnerException);
        }

        return await LogInAsync(connection, options, user, timer).ConfigureAwait(false);
    }

    /// <summary>
    /// Logs in over a stream, such as a tunnel, which the client owns from then on, also when it fails. The stream is read and
    /// written at the same time.
    /// </summary>
    /// <exception cref="SshException">See <see cref="SshException.Error"/>.</exception>
    public static Task<SshClient> ConnectAsync(
        Stream stream, SshClientOptions options, CancellationToken cancellationToken = default) =>
        ConnectAsync(new ConnectedStream(stream), options, cancellationToken);

    /// <summary>
    /// The same, with the account and the KDC of that connection alone, if it has them: see
    /// <see cref="SshClientOptions.StreamConnector"/>.
    /// </summary>
    /// <exception cref="SshException">See <see cref="SshException.Error"/>.</exception>
    public static async Task<SshClient> ConnectAsync(
        ConnectedStream connection, SshClientOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection.Stream, nameof(connection));
        Check(options);

        // Before anything is awaited: the rest may run on another thread.
        using var user = options.Kerberos?.CaptureUser();
        using var timer = new LoginTimer(options.ConnectTimeout, cancellationToken);
        return await LogInAsync(connection, options, user, timer).ConfigureAwait(false);
    }

    private static void Check(SshClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Config.HostKeyPolicy is HostKeyPolicy.Ask && options.HostKeyCallback is null)
        {
            throw new ArgumentException("The policy for host keys needs a callback.", nameof(options));
        }
    }

    private static async Task<SshClient> LogInAsync(
        ConnectedStream connection, SshClientOptions options, CapturedUser? user, LoginTimer timer)
    {
        var stream = connection.Stream;
        try
        {
            if (user is not null)
            {
                options = options with { Kerberos = options.Kerberos?.As(user) };
            }

            options = options.For(connection);
            if (options.Agent is { } agent)
            {
                // The agent may have to be unlocked first.
                var identities = await timer.AskAsync(
                    token => new ValueTask<IReadOnlyList<SshAgentIdentity>>(agent.GetIdentitiesAsync(token))).ConfigureAwait(false);
                var credentials = options.Config.Credentials;
                options = options with
                {
                    Config = options.Config with
                    {
                        Credentials = credentials with
                        {
                            ExternalKeys = [.. credentials.ExternalKeys, .. identities.Select(identity => identity.PublicKey)],
                        },
                    },
                };
            }
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        try
        {
            return new SshClient(await Connection.OpenAsync(stream, options, timer).ConfigureAwait(false));
        }
        catch (Exception e) when (e is SshConnectionException or SshCryptoException)
        {
            throw SshException.From(e);
        }
    }

    /// <summary>
    /// The host keys that the server proved to hold (<c>hostkeys-00@openssh.com</c>), after the login: with
    /// <see cref="ClientConfig.UpdateHostKeys"/>. Null when the connection ends first. A server without the extension never
    /// says so: bound the wait.
    /// </summary>
    public Task<IReadOnlyList<byte[]>?> GetHostKeysAsync(CancellationToken cancellationToken = default) =>
        _connection.HostKeys.WaitAsync(cancellationToken);

    /// <summary>
    /// Asks the server for a sign of life, and waits for it. <see cref="ClientConfig.KeepaliveInterval"/> does it by itself.
    /// </summary>
    public Task SendKeepaliveAsync(CancellationToken cancellationToken = default) =>
        _connection.CheckAliveAsync(cancellationToken);

    /// <summary>
    /// Starts a new key exchange. The connection does it by itself (<see cref="ClientConfig.RekeyAfterBytes"/>).
    /// </summary>
    public void Rekey()
    {
        lock (_connection.Gate)
        {
            _connection.ThrowIfEnded();
            _connection.Connector.Rekey();
            _connection.AfterChange();
        }
    }

    /// <summary>
    /// Tells the server, and ends the connection. What is queued still goes out: it may take two minutes, but not five seconds
    /// without any progress.
    /// </summary>
    /// <param name="cancellationToken">Ends the connection at once.</param>
    public Task DisconnectAsync(CancellationToken cancellationToken = default) => _connection.CloseAsync(cancellationToken);

    /// <summary>Starts to end the connection as <see cref="DisconnectAsync"/> does, without waiting for it.</summary>
    public void Dispose() => _ = _connection.CloseAsync();

    /// <summary>Ends the connection as <see cref="DisconnectAsync"/> does.</summary>
    public ValueTask DisposeAsync() => new(_connection.CloseAsync());

    // ---- Channels ----

    /// <summary>Opens a session: a channel for one program, shell or subsystem.</summary>
    /// <exception cref="SshException">The server refused (<see cref="SshError.ChannelRefused"/>).</exception>
    public Task<SshChannel> OpenSessionAsync(CancellationToken cancellationToken = default) =>
        _connection.OpenChannelAsync(new ChannelType.Session(), cancellationToken);

    /// <summary>
    /// Runs a program, waits for it, and collects its output, in memory. To talk to it, or for a long output, use
    /// <see cref="StartAsync"/>.
    /// </summary>
    /// <param name="command">The command line, for the shell of the user.</param>
    /// <param name="input">What the program reads from its standard input.</param>
    /// <param name="cancellationToken">Closes the channel, which ends the program on most servers.</param>
    /// <exception cref="SshException">The server refused, or the connection was lost.</exception>
    public async Task<SshExecResult> ExecuteAsync(
        string command, ReadOnlyMemory<byte> input = default, CancellationToken cancellationToken = default)
    {
        using var channel = await StartAsync(command, cancellationToken).ConfigureAwait(false);
        using var output = new MemoryStream();
        using var errorOutput = new MemoryStream();
        await Task.WhenAll(
            channel.StandardOutput.CopyToAsync(output, cancellationToken),
            channel.StandardError.CopyToAsync(errorOutput, cancellationToken),
            WriteInputAsync()).ConfigureAwait(false);
        return new SshExecResult(
            output.ToArray(),
            errorOutput.ToArray(),
            await channel.WaitForExitAsync(cancellationToken).ConfigureAwait(false));

        async Task WriteInputAsync()
        {
            try
            {
                await channel.StandardInput.WriteAsync(input, cancellationToken).ConfigureAwait(false);
                channel.EndInput();
            }
            catch (SshException e) when (e.Error == SshError.ChannelClosed)
            {
                // The program ended without reading it all.
            }
        }
    }

    /// <summary>Starts a program. Dispose of the channel in the end.</summary>
    /// <exception cref="SshException">The server refused.</exception>
    public Task<SshChannel> StartAsync(string command, CancellationToken cancellationToken = default) =>
        StartAsync(channel => channel.ExecuteAsync(command, cancellationToken), cancellationToken);

    /// <summary>Starts a shell on a terminal. Dispose of the channel in the end.</summary>
    /// <exception cref="SshException">The server refused.</exception>
    public Task<SshChannel> StartShellAsync(SshTerminal? terminal = null, CancellationToken cancellationToken = default) =>
        StartAsync(
            async channel =>
            {
                await channel.RequestTerminalAsync(terminal ?? new SshTerminal(), cancellationToken).ConfigureAwait(false);
                await channel.StartShellAsync(cancellationToken).ConfigureAwait(false);
            },
            cancellationToken);

    /// <summary>Starts a subsystem of the server. Dispose of the channel in the end.</summary>
    /// <exception cref="SshException">The server refused.</exception>
    public Task<SshChannel> StartSubsystemAsync(string name, CancellationToken cancellationToken = default) =>
        StartAsync(channel => channel.StartSubsystemAsync(name, cancellationToken), cancellationToken);

    /// <summary>Starts an SFTP session. Dispose of it in the end.</summary>
    /// <exception cref="SshException">The server refused.</exception>
    public async Task<SftpClient> OpenSftpAsync(CancellationToken cancellationToken = default)
    {
        var channel = await StartSubsystemAsync("sftp", cancellationToken).ConfigureAwait(false);
        return await SftpClient.ConnectAsync(channel.AsStream(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Copies a file, or a directory with <see cref="ScpOptions.Recursive"/>, to the server with its <c>scp</c>, for servers
    /// without SFTP. Links are followed. To send from a stream, use <see cref="ScpSender"/>.
    /// </summary>
    /// <param name="localPath">The file or directory.</param>
    /// <param name="remotePath">
    /// Like that program, this puts it into <paramref name="remotePath"/> when that is a directory, under its own name, and
    /// otherwise gives it that name.
    /// </param>
    /// <param name="options">Null for the defaults.</param>
    /// <param name="cancellationToken">Ends the transfer.</param>
    /// <exception cref="SshException">
    /// <see cref="SshError.Scp"/>: files could not be copied. They did not keep the others from it, and the message tells which.
    /// </exception>
    public Task UploadWithScpAsync(
        string localPath, string remotePath, ScpOptions? options = null, CancellationToken cancellationToken = default) =>
        ScpTree.UploadAsync(this, localPath, remotePath, options ?? new(), cancellationToken);

    /// <summary>
    /// Copies a file, or a directory with <see cref="ScpOptions.Recursive"/>, from the server with its <c>scp</c>. To receive into
    /// a stream, use <see cref="ScpReceiver"/>.
    /// </summary>
    /// <param name="remotePath">The file or directory.</param>
    /// <param name="localPath">
    /// Its new name: a file there is replaced, and a directory gets the files besides those it has.
    /// </param>
    /// <param name="options">Null for the defaults.</param>
    /// <param name="cancellationToken">Ends the transfer.</param>
    /// <exception cref="SshException">As with <see cref="UploadWithScpAsync"/>.</exception>
    public Task DownloadWithScpAsync(
        string remotePath, string localPath, ScpOptions? options = null, CancellationToken cancellationToken = default) =>
        ScpTree.DownloadAsync(this, remotePath, localPath, options ?? new(), cancellationToken);

    private async Task<SshChannel> StartAsync(Func<SshChannel, Task> start, CancellationToken cancellationToken)
    {
        var channel = await OpenSessionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await start(channel).ConfigureAwait(false);
            return channel;
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    /// <summary>Has the server connect to a host and port, as it sees them.</summary>
    /// <exception cref="SshException">The server refused, or could not (<see cref="SshError.ChannelRefused"/>).</exception>
    public Task<SshChannel> OpenDirectTcpAsync(string host, int port, CancellationToken cancellationToken = default) =>
        OpenDirectTcpAsync(host, port, null, cancellationToken);

    /// <summary>Has the server connect to a Unix socket of its own.</summary>
    /// <exception cref="SshException">The server refused, or could not (<see cref="SshError.ChannelRefused"/>).</exception>
    public Task<SshChannel> OpenDirectSocketAsync(string path, CancellationToken cancellationToken = default) =>
        _connection.OpenChannelAsync(new ChannelType.DirectStreamlocal(path), cancellationToken);

    private Task<SshChannel> OpenDirectTcpAsync(
        string host, int port, EndPoint? originator, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
        var (address, originatorPort) = originator is IPEndPoint ip ? (ip.Address.ToString(), ip.Port) : ("127.0.0.1", 0);
        return _connection.OpenChannelAsync(
            new ChannelType.DirectTcpip(host, (uint)port, address, (uint)originatorPort), cancellationToken);
    }

    // ---- Forwarding ----

    /// <summary>
    /// Listens on this side, and has the server connect to a host and port for each connection (<c>ssh -L</c>).
    /// </summary>
    /// <param name="listen">
    /// Where to listen: an <see cref="IPEndPoint"/>, whose port 0 takes a free one, or a <see cref="UnixDomainSocketEndPoint"/>.
    /// </param>
    /// <param name="host">The host, as the server sees it.</param>
    /// <param name="port">Its port.</param>
    /// <exception cref="SocketException">This side cannot listen there.</exception>
    public PortForward ForwardLocal(EndPoint listen, string host, int port) =>
        Forward(listen, (client, token) => OpenDirectTcpAsync(host, port, client.RemoteEndPoint, token));

    /// <summary>The same, to a Unix socket of the server.</summary>
    /// <inheritdoc cref="ForwardLocal(EndPoint, string, int)"/>
    public PortForward ForwardLocal(EndPoint listen, string remoteSocketPath) =>
        Forward(listen, (_, token) => OpenDirectSocketAsync(remoteSocketPath, token));

    /// <summary>
    /// Listens on this side as a SOCKS proxy (SOCKS5 without authentication, SOCKS4 and SOCKS4a), and has the server connect
    /// where each client asks (<c>ssh -D</c>). Anyone who can reach the port can use it. A client that
    /// has not said where after 30 seconds is hung up on.
    /// </summary>
    /// <inheritdoc cref="ForwardLocal(EndPoint, string, int)"/>
    public PortForward ForwardDynamic(EndPoint listen) => PortForward.Listen(listen, _connection, async (client, token) =>
    {
        var stream = new NetworkStream(client, ownsSocket: true);
        await using (stream.ConfigureAwait(false))
        {
            var request = await SocksRequest.AcceptAsync(stream, token).ConfigureAwait(false);
            SshChannel channel;
            try
            {
                channel = await OpenDirectTcpAsync(request.Host, request.Port, client.RemoteEndPoint, token)
                    .ConfigureAwait(false);
            }
            catch (SshException)
            {
                await request.ReplyAsync(stream, false, token).ConfigureAwait(false);
                throw;
            }

            using (channel)
            {
                await request.ReplyAsync(stream, true, token).ConfigureAwait(false);
                await Relay.JoinAsync(channel, stream).ConfigureAwait(false);
            }
        }
    });

    private PortForward Forward(EndPoint listen, Func<Socket, CancellationToken, Task<SshChannel>> open) =>
        PortForward.Listen(listen, _connection, async (client, token) =>
        {
            var channel = await open(client, token).ConfigureAwait(false);
            await Relay.JoinAsync(channel, new NetworkStream(client, ownsSocket: true)).ConfigureAwait(false);
        });

    /// <summary>Has the server listen on a port, and hand its connections to this side.</summary>
    /// <param name="address">Where the server listens: often it allows only <c>localhost</c>.</param>
    /// <param name="port">The port, 0 for one that the server chooses (see <see cref="RemoteListener.Port"/>).</param>
    /// <param name="cancellationToken">Gives up; a forwarding granted later is cancelled.</param>
    /// <exception cref="SshException">The server refused (<see cref="SshError.RequestRefused"/>).</exception>
    public Task<RemoteListener> ListenAsync(string address, int port, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
        return ListenAsync(new RemoteListener(_connection, address, (uint)port, null), cancellationToken);
    }

    /// <summary>Has the server listen on a Unix socket of its own, and hand its connections to this side.</summary>
    /// <exception cref="SshException">The server refused (<see cref="SshError.RequestRefused"/>).</exception>
    public Task<RemoteListener> ListenOnSocketAsync(string path, CancellationToken cancellationToken = default) =>
        ListenAsync(new RemoteListener(_connection, "", 0, path), cancellationToken);

    private async Task<RemoteListener> ListenAsync(RemoteListener listener, CancellationToken cancellationToken)
    {
        await _connection.ForwardAsync(listener, cancellationToken).ConfigureAwait(false);
        return listener;
    }

    /// <summary>
    /// Has the server listen on a port, and connects from this side to a host and port for each connection (<c>ssh -R</c>).
    /// </summary>
    /// <inheritdoc cref="ListenAsync(string, int, CancellationToken)"/>
    public async Task<PortForward> ForwardRemoteAsync(
        string address, int port, string localHost, int localPort, CancellationToken cancellationToken = default)
    {
        var listener = await ListenAsync(address, port, cancellationToken).ConfigureAwait(false);
        return PortForward.Accept(listener, _connection, async token =>
            await LocalSocket.ConnectAsync(new DnsEndPoint(localHost, localPort), token).ConfigureAwait(false));
    }

    /// <summary>
    /// Lets the server's side use an agent of this side, in the sessions that ask for it with
    /// <see cref="SshChannel.RequestAgentForwardingAsync"/>. Whoever controls the server can then log in elsewhere with the
    /// keys, as long as the session lasts.
    /// </summary>
    /// <param name="connect">Opens a connection to the agent, by default as <see cref="SshAgent.OpenAsync"/> does.</param>
    public void ForwardAgent(Func<CancellationToken, ValueTask<Stream>>? connect = null)
    {
        connect ??= static token => new ValueTask<Stream>(SshAgent.OpenAsync(null, token));
        lock (_connection.Gate)
        {
            _connection.AgentHandler = channel => _ = Task.Run(() => PortForward.ServeAsync(channel, async () =>
                await Relay.JoinAsync(channel, await connect(CancellationToken.None).ConfigureAwait(false))
                    .ConfigureAwait(false)));
        }
    }

    /// <summary>
    /// Lets the server's side show windows on an X display, in the sessions that ask for it with
    /// <see cref="SshChannel.RequestX11ForwardingAsync"/>.
    /// </summary>
    /// <param name="display">The display.</param>
    /// <param name="cookie">The cookie that the X server wants, as <c>xauth list</c> prints it; null when it wants none.</param>
    public X11Forwarding ForwardX11(X11Display display, X11Cookie? cookie = null)
    {
        ArgumentNullException.ThrowIfNull(display);
        var forwarding = new X11Forwarding(X11Cookie.CreateRandom(), display.Screen);
        lock (_connection.Gate)
        {
            _connection.X11Handler = channel => _ = Task.Run(() => PortForward.ServeAsync(
                channel, () => forwarding.JoinAsync(channel, display, cookie)));
        }

        return forwarding;
    }

    private sealed class TunnelConnector(SshClient client) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            new((await client.OpenDirectTcpAsync(host, port, cancellationToken).ConfigureAwait(false)).AsStream());
    }
}
