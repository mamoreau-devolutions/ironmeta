using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;

namespace Devolutions.IronSql.Proxy;

/// <summary>One client of a terminating proxy, and its connection to the server.</summary>
internal sealed class TerminatedConnection : IAsyncDisposable
{
    private const int LoginFailed = 18456;

    // Only a server has to refuse the records that SQL Server refuses.
    private static readonly SqlServerOptions TransportOptions = new() { RequireOnePacketPerTlsRecord = false };

    private readonly SqlProxyOptions _options;
    private readonly ServerCertificate? _certificate;
    private readonly Stream _client;
    private readonly ConnectedStream? _given;
    private readonly ILoginAuthenticator _authenticator;
    private readonly IMessageFilter _filter;
    private readonly CancellationToken _caller;
    private readonly CancellationTokenSource _stop;

    /// <summary>What a side still sends is only read so that it can leave.</summary>
    private readonly CancellationTokenSource _ending;

    private readonly CancellationTokenRegistration _stopping;
    private readonly ServerTransport _transport;
    private readonly ReadAhead _fromClient;
    private readonly PacketWriter _toClient;
    private readonly SemaphoreSlim _responding = new(1);
    private readonly object _filtering = new();
    private Established? _server;
    private bool _clientLeft;

    /// <summary>The server takes no more requests. It may have said why.</summary>
    private volatile bool _isRefused;

    /// <summary>The server left in the middle of a response, whose rest does not come.</summary>
    private volatile bool _isCut;

    public TerminatedConnection(
        SqlProxyOptions options,
        ServerCertificate? certificate,
        Stream client,
        ConnectedStream? given,
        ILoginAuthenticator authenticator,
        IMessageFilter filter,
        CancellationToken cancellationToken)
    {
        _options = options;
        _certificate = certificate;
        _client = client;
        _given = given;
        _authenticator = authenticator;
        _filter = filter;
        _caller = cancellationToken;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _ending = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        _transport = new ServerTransport(client, TransportOptions);
        _fromClient = new ReadAhead(_transport, _stop.Token);
        _toClient = new PacketWriter(_transport);

        // Some streams do not look at the token.
        _stopping = _stop.Token.UnsafeRegister(static self => ((TerminatedConnection)self!).Abort(), this);
    }

    public async Task RunAsync()
    {
        try
        {
            if (await LogInAsync().ConfigureAwait(false) is { } info)
            {
                _toClient.PacketSize = info.PacketSize;
                await RelayAsync(_server!).ConfigureAwait(false);
            }
            else
            {
                await _transport.DrainAsync(_stop.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (_caller.IsCancellationRequested && e is not OperationCanceledException)
        {
            throw new OperationCanceledException("the proxy was stopped", e, _caller);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stopping.DisposeAsync().ConfigureAwait(false);
        await _stop.CancelAsync().ConfigureAwait(false);
        Abort();
        _transport.Dispose();
        _ending.Dispose();
        _stop.Dispose();
    }

    private void Abort()
    {
        _client.Dispose();
        _given?.Stream.Dispose();
        _server?.Transport.Abort();
    }

    /// <summary>Logs the client in; null when it left, or was refused.</summary>
    private async ValueTask<LoginInfo?> LogInAsync()
    {
        using var deadline = new Deadline(_options.LoginTimeout, _stop.Token);
        await using var expiring = deadline.Attach(_client).ConfigureAwait(false);
        try
        {
            if (await _transport.PeekAsync(deadline.Token).ConfigureAwait(false) is not { } first)
            {
                return null;
            }

            var strict = first == ServerTransport.TlsHandshakeRecord;
            if (strict)
            {
                await _transport.AcceptTlsAsync(_certificate, inPreLogin: false, deadline.Token).ConfigureAwait(false);
            }

            // Session recovery is offered once the server acknowledged it: see Adopt.
            var acceptor = new ServerAcceptor(
                _options.Acceptor with
                {
                    Encryption = _certificate is null ? ServerEncryption.NotSupported : _options.Acceptor.Encryption,
                    SessionRecovery = false,
                    Mars = false,
                    FedAuthRequired = false,
                },
                strict || _options.ClientTransportIsTls);
            return await ServerLogin.RunAsync(
                acceptor,
                _transport,
                _fromClient,
                _toClient,
                _certificate,
                (request, token) => DecideAsync(acceptor, request, deadline, token),
                deadline.Token).ConfigureAwait(false);
        }
        catch (Exception) when (_clientLeft)
        {
            return null;
        }
        catch (Exception e) when (deadline.IsExpired)
        {
            throw new TimeoutException("the client did not log in in time", e);
        }
    }

    private async ValueTask<LoginDecision> DecideAsync(
        ServerAcceptor acceptor,
        LoginRequest request,
        Deadline deadline,
        CancellationToken cancellationToken)
    {
        var decision = await _authenticator.AuthenticateAsync(request, cancellationToken).ConfigureAwait(false);
        if (decision is LoginDecision.Route)
        {
            throw new InvalidOperationException("a terminating proxy does not redirect clients");
        }

        if (decision is not LoginDecision.Accept)
        {
            return decision;
        }

        if (WhyUnsupported(request.Login) is { } reason)
        {
            return Refuse($"Login failed: {reason}.");
        }

        var recovery = _options.Acceptor.SessionRecovery
            ? request.Login.Features.Find(feature => feature.Id == FeatureId.SessionRecovery)?.Data
            : null;
        if (recovery is { Length: > 0 })
        {
            try
            {
                RecoverEnvironment(request.Login, recovery);
            }
            catch (WireFormatException e)
            {
                return Refuse($"Login failed: invalid session recovery data ({e.Message}).");
            }
        }

        var config = ConfigFor(_options.Upstream, request.Login);
        if (_options.CredentialsFor is { } credentialsFor)
        {
            var credentials = _authenticator.Identity is { } identity
                ? await credentialsFor(identity, request, cancellationToken).ConfigureAwait(false)
                : null;
            if (credentials is null)
            {
                return Refuse("Login failed: no server credentials for this client.");
            }

            config = config with { Credentials = credentials };
        }

        deadline.Pause();
        try
        {
            _server = await ConnectAsync(config, recovery).ConfigureAwait(false);
        }
        catch (Exception e) when (!_clientLeft && !_stop.IsCancellationRequested)
        {
            _options.OnUpstreamFailure?.Invoke(e);
            return Refuse(WhatToTell(e));
        }
        finally
        {
            deadline.Resume();
        }

        acceptor.Options = Adopt(acceptor.Options, _server.Result, _options.Acceptor.SessionRecovery);
        return decision;
    }

    /// <summary>Logs in to the server, unless the client leaves first: nobody would wait for the login then.</summary>
    private async Task<Established> ConnectAsync(SqlConfig config, byte[]? recovery)
    {
        using var abandon = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        using var deadline = new Deadline(config.ConnectTimeout, abandon.Token);
        using var connected = new CancellationTokenSource();
        var connecting = (_given is { } stream
            ? Establish.Over(async: true, stream, config, _options.Client, recovery, deadline)
            : Establish.Connect(async: true, config, _options.Client, recovery, deadline)).AsTask();
        var leaving = _fromClient.WaitForEndAsync(connected.Token);
        if (await Task.WhenAny(connecting, leaving).ConfigureAwait(false) == leaving)
        {
            _clientLeft = true;
            await abandon.CancelAsync().ConfigureAwait(false);
            try
            {
                (await connecting.ConfigureAwait(false)).Transport.Abort();
            }
            catch (Exception e) when (e is SqlException or OperationCanceledException)
            {
                // It was abandoned.
            }

            throw new EndOfStreamException("the client left during its login", leaving.Exception);
        }

        // What was read stays, and an error comes back with the next read.
        await connected.CancelAsync().ConfigureAwait(false);
        await leaving.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        return await connecting.ConfigureAwait(false);
    }

    /// <summary>
    /// What a client is told of a failed login to the server. The server's errors name the account of the proxy, which is no
    /// business of the client; only those about the database, which it chose, are passed on.
    /// </summary>
    private static string WhatToTell(Exception failure)
    {
        if (failure is not SqlException { IsConnectionError: false, InnerException: null } answer)
        {
            return "Login failed: the proxy could not reach the server.";
        }

        // 4060: cannot open the database; 4063 and 4064: nor the default one.
        return answer.Errors.FirstOrDefault(error => error.Number is 4060 or 4063 or 4064)?.Message
            ?? "Login failed: the server refused the login of the proxy.";
    }

    private LoginDecision.Reject Refuse(string message) =>
        new(new ServerMessage(LoginFailed, 1, 14, message, _options.Acceptor.ServerName, Line: 1));

    /// <summary>
    /// What the login asks for that the server would not get, and the client would not know; null when there is no such thing.
    /// </summary>
    private static string? WhyUnsupported(Login7 login)
    {
        // The server speaks TDS 7.4, whose responses pass as they are. Clients before 7.3 revision B misread them.
        if (login.TdsVersion != TdsVersion.V8_0 && login.TdsVersion.Value < TdsVersion.V7_3B.Value)
        {
            return $"the proxy needs TDS 7.3 or later, and the client has {login.TdsVersion}";
        }

        if (login.ChangePassword.Length != 0)
        {
            return "the proxy does not change passwords";
        }

        return login.AttachDbFile.Length != 0 ? "the proxy does not attach databases" : null;
    }

    /// <summary>
    /// The server gives a recovered session the database and the language of the recovery data in place of those of the login:
    /// the login then has them too, for what decides on it.
    /// </summary>
    private static void RecoverEnvironment(Login7 login, byte[] recovery)
    {
        var (initial, current) = SessionRecoveryFeature.Decode(recovery);
        login.Database = current.Database ?? initial.Database ?? login.Database;
        login.Language = current.Language ?? initial.Language ?? login.Language;
    }

    /// <summary>The login to the server: with what the client chose for its session.</summary>
    private static SqlConfig ConfigFor(SqlConfig config, Login7 login)
    {
        return config with
        {
            Database = login.Database.Length > 0 ? login.Database : config.Database,
            Language = login.Language.Length > 0 ? login.Language : config.Language,
            ApplicationName = login.AppName.Length > 0 ? login.AppName : config.ApplicationName,

            // The connector lowers it to what the encryption of this side allows.
            PacketSize = login.PacketSize >= Packet.MinSize
                ? (int)Math.Min(login.PacketSize, Packet.MaxSize)
                : config.PacketSize,

            // An availability group sends the session to a readable secondary.
            ApplicationIntent = (login.TypeFlags & LoginTypeFlags.ReadOnlyIntent) != 0
                ? ApplicationIntent.ReadOnly
                : config.ApplicationIntent,
            Mars = false,

            // Features change what the server sends: ask for those of the client only, and tell it which ones it got.
            Features = config.Features with
            {
                Utf8 = config.Features.Utf8 && Asks(FeatureId.Utf8Support) is not null,
                Json = config.Features.Json && Asks(FeatureId.JsonSupport) is not null,
                Vector = config.Features.Vector && Asks(FeatureId.VectorSupport) is not null,

                // The login asks for version 2, whose tokens a client of version 1 does not know.
                DataClassification = Asks(FeatureId.DataClassification) is [>= 2, ..],

                // The client's own request goes through.
                SessionRecovery = false,
            },
            ConnectRetryCount = 0,

            // The client has the keys, and decrypts.
            ColumnEncryption = Asks(FeatureId.ColumnEncryption) is null ? null : new ColumnEncryption(),
        };

        byte[]? Asks(byte id) => login.Features.Find(feature => feature.Id == id)?.Data;
    }

    /// <summary>
    /// Gives the client the session that the server opened. Each side has its own packet size, since encryption limits it and
    /// messages are cut again on their way.
    /// </summary>
    private static AcceptorOptions Adopt(AcceptorOptions options, ConnectionResult server, bool sessionRecovery)
    {
        options = options with
        {
            FeatureAcks = server.Features,
            DefaultDatabase = server.Database ?? options.DefaultDatabase,
            DefaultLanguage = server.Language ?? options.DefaultLanguage,
            Collation = server.Collation ?? options.Collation,
        };
        if (sessionRecovery && server.Feature(FeatureId.SessionRecovery) is { } states)
        {
            try
            {
                return options with
                {
                    SessionRecovery = true,
                    InitialSessionState = SessionStateEntry.DecodeSet(states),
                };
            }
            catch (WireFormatException)
            {
                // The session cannot be recovered, but it works.
            }
        }

        return options;
    }

    private async Task RelayAsync(Established server)
    {
        var channel = new PacketChannel(server.Transport, server.Result.PacketSize);
        var requests = SendRequestsAsync(channel);
        var responses = SendResponsesAsync(channel);
        var ended = await Task.WhenAny(requests, responses).ConfigureAwait(false);
        try
        {
            if (_isRefused)
            {
                await ((Task)responses).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }

            // What was written last still gets there, also when the other side failed.
            await _ending.CancelAsync().ConfigureAwait(false);
            var leavesServer = ended == requests && !_isRefused && server.Transport is StreamTransport transport
                ? transport.EndAsync(responses, _stop.Token)
                : Task.CompletedTask;
            await CloseClientAsync(requests).ConfigureAwait(false);
            await leavesServer.ConfigureAwait(false);
            await ended.ConfigureAwait(false);
        }
        finally
        {
            Abort();
            await Task.WhenAll(requests, responses).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>Gives the client the time to get what was written last, unless a response is still being written.</summary>
    /// <param name="requests">What reads the client, one at a time: it goes first.</param>
    private async Task CloseClientAsync(Task requests)
    {
        if (!_responding.Wait(0, CancellationToken.None) && !_isCut)
        {
            return;
        }

        await _transport.CloseAsync(_stop.Token).ConfigureAwait(false);
        if (!_transport.HasEnded)
        {
            return;
        }

        await LastWrites.WaitAsync(requests, () => _transport.Received, _stop.Token).ConfigureAwait(false);
        if (requests.IsCompleted)
        {
            await _transport.DrainAsync(_stop.Token).ConfigureAwait(false);
        }
    }

    /// <summary>Sends the client's requests to the server, until the client leaves or the filter disconnects it.</summary>
    private async Task SendRequestsAsync(PacketChannel server)
    {
        var pendingReset = new PendingReset();
        var maxLength = _options.Messages.MaxMessageLength;
        while (await Framing.ReadMessageAsync(_fromClient, maxLength, null, _stop.Token).ConfigureAwait(false) is { } incoming)
        {
            if (_ending.IsCancellationRequested)
            {
                continue;
            }

            if (incoming.IsIgnored)
            {
                pendingReset.Withheld(new TdsMessage(incoming.Type, [], incoming.Status));

                // The client abandoned it ([MS-TDS] 2.2.1.6): so does the proxy, whatever it held, for it must not run.
                await SendToServerAsync(incoming.Type, default, PacketStatus.Ignore).ConfigureAwait(false);
                continue;
            }

            var message = new TdsMessage(incoming.Type, incoming.Payload, incoming.Status & ~PacketStatus.EndOfMessage);
            var content = MessageContent.OfRequest(message);
            switch (Filter(Direction.ClientToServer, message, content))
            {
                case Verdict.Forward:
                    await SendAsync(message).ConfigureAwait(false);
                    break;
                case Verdict.Rewrite rewrite:
                    await SendAsync(rewrite.Message).ConfigureAwait(false);
                    break;
                case Verdict.Deny deny:
                    pendingReset.Withheld(message);
                    if (content is not MessageContent.Attention)
                    {
                        await RespondAsync(TdsMessage.ErrorResponse(deny.Error)).ConfigureAwait(false);
                    }

                    break;
                case Verdict.Drop:
                    pendingReset.Withheld(message);
                    break;
                case Verdict.Disconnect:
                    return;
            }
        }

        Task SendAsync(TdsMessage message) => SendToServerAsync(
            message.Type,
            message.Payload,
            pendingReset.Apply(message.Type, message.Status & ~PacketStatus.EndOfMessage));

        async Task SendToServerAsync(PacketType type, ReadOnlyMemory<byte> payload, PacketStatus status)
        {
            try
            {
                await server.Send(async: true, type, payload, status).ConfigureAwait(false);
            }
            catch (IOException)
            {
                _isRefused = true;
                throw;
            }
        }
    }

    /// <summary>
    /// Sends the server's responses to the client: packet by packet, or whole when they are filtered. Ends when the filter
    /// disconnects the client.
    /// </summary>
    private async Task SendResponsesAsync(PacketChannel server)
    {
        var received = new ByteQueue();
        while (true)
        {
            var header = await server.ReadPacket(async: true, received).ConfigureAwait(false);
            if (!_options.Messages.FilterResponses)
            {
                await StreamAsync(header).ConfigureAwait(false);
                continue;
            }

            if (received.Length > _options.Messages.MaxMessageLength)
            {
                throw new SqlProtocolException(
                    $"a response is larger than {_options.Messages.MaxMessageLength} bytes, the most the filter gets");
            }

            if (!header.IsEndOfMessage)
            {
                continue;
            }

            var message = new TdsMessage(header.Type, received.Take(received.Length));
            switch (Filter(Direction.ServerToClient, message, new MessageContent.Response()))
            {
                case Verdict.Forward:
                    await RespondAsync(message).ConfigureAwait(false);
                    break;
                case Verdict.Rewrite rewrite:
                    await RespondAsync(rewrite.Message).ConfigureAwait(false);
                    break;
                case Verdict.Deny deny:
                    await RespondAsync(TdsMessage.ErrorResponse(deny.Error)).ConfigureAwait(false);
                    break;
                case Verdict.Disconnect:
                    return;
            }
        }

        async ValueTask StreamAsync(PacketHeader first)
        {
            // Nothing goes among the packets of a response.
            await _responding.WaitAsync(_ending.Token).ConfigureAwait(false);
            for (var header = first; ; header = await ReadNextAsync().ConfigureAwait(false))
            {
                await _toClient
                    .WriteAsync(header.Type, received.Take(received.Length), header.IsEndOfMessage, _stop.Token)
                    .ConfigureAwait(false);
                if (header.IsEndOfMessage)
                {
                    break;
                }
            }

            _responding.Release();
        }

        async ValueTask<PacketHeader> ReadNextAsync()
        {
            try
            {
                return await server.ReadPacket(async: true, received).ConfigureAwait(false);
            }
            catch
            {
                _isCut = true;
                throw;
            }
        }
    }

    private Verdict Filter(Direction direction, TdsMessage message, MessageContent content)
    {
        lock (_filtering)
        {
            return _filter.Filter(direction, message, content);
        }
    }

    private async ValueTask RespondAsync(TdsMessage message)
    {
        await _responding.WaitAsync(_ending.Token).ConfigureAwait(false);
        await _toClient.WriteAsync(message.Type, message.Payload, isLast: true, _stop.Token).ConfigureAwait(false);
        _responding.Release();
    }
}
