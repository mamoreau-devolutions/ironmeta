using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>What the driver of a <see cref="ServerAcceptor"/> must do next.</summary>
public abstract record AcceptorStep
{
    private AcceptorStep()
    {
    }

    /// <summary>
    /// Read a whole message and give it to <see cref="ServerAcceptor.Step(PacketType, ReadOnlySpan{byte})"/>. See also
    /// <see cref="ServerAcceptor.TlsEndsAfterFirstPacket"/>.
    /// </summary>
    public sealed record Receive : AcceptorStep;

    /// <summary>Send a message.</summary>
    public sealed record Send(PacketType Type, byte[] Payload) : AcceptorStep;

    /// <summary>Do the server side of the TLS handshake, which travels in PRELOGIN packets.</summary>
    public sealed record TlsHandshake : AcceptorStep;

    /// <summary>
    /// Stop using TLS (login-only encryption): nothing is encrypted from now on. Nothing to do for a driver that
    /// already did after the first packet of LOGIN7.
    /// </summary>
    public sealed record DisableTls : AcceptorStep;

    /// <summary>Decide on a login, then call <see cref="ServerAcceptor.Decide"/>.</summary>
    public sealed record Authenticate(LoginRequest Request) : AcceptorStep;

    /// <summary>Close the connection: the login was refused or routed, or the client must give up.</summary>
    public sealed record Close : AcceptorStep;

    /// <summary>The client is logged in.</summary>
    public sealed record Accepted(LoginInfo Info) : AcceptorStep;
}

/// <summary>
/// The server side of the connection sequence without I/O ([MS-TDS] 3.3.5): PRELOGIN, TLS, LOGIN7, authentication and
/// the login response. The driver calls <see cref="Step()"/> and does what each <see cref="AcceptorStep"/> says.
/// </summary>
/// <param name="strict">
/// Whether this is a TDS 8.0 connection, which starts with a TLS handshake that the driver has already done.
/// </param>
public sealed class ServerAcceptor(AcceptorOptions options, bool strict = false)
{
    /// <summary>
    /// The largest message to accept during the login: that of LOGIN7, and nothing else of the login is larger.
    /// </summary>
    public const int MaxLoginMessageLength = Login7.MaxLength;

    private const int DefaultPacketSize = Packet.DefaultSize;

    private readonly Queue<AcceptorStep> _pending = new();
    private State _state = State.PreLogin;
    private NegotiatedEncryption _encryption = strict ? NegotiatedEncryption.Strict : NegotiatedEncryption.None;
    private bool _mars;
    private Login7? _login;
    private LoginRequest? _request;

    private enum State
    {
        PreLogin,
        Login,
        FedAuthToken,
        Sspi,
        Decision,
        Done,
    }

    /// <summary>
    /// The settings. They may change until the login is accepted: a proxy that logs in to the real server first gives
    /// the client the database and the collation of that server.
    /// </summary>
    public AcceptorOptions Options { get; set; } = options;

    /// <summary>
    /// Whether the message to receive is a LOGIN7 with login-only encryption: only its first packet is encrypted. The
    /// driver stops using TLS before it reads the others ([MS-TDS] 3.2.5.3).
    /// </summary>
    public bool TlsEndsAfterFirstPacket => _encryption == NegotiatedEncryption.LoginOnly && _state == State.Login;

    /// <summary>What to do next.</summary>
    public AcceptorStep Step()
    {
        if (_pending.TryDequeue(out var step))
        {
            return step;
        }

        return _state switch
        {
            State.Decision => throw new InvalidOperationException("the login decision is missing"),
            State.Done => throw new InvalidOperationException("the connection sequence is over"),
            _ => new AcceptorStep.Receive(),
        };
    }

    /// <summary>Takes the message read after <see cref="AcceptorStep.Receive"/>, and says what to do next.</summary>
    /// <exception cref="WireFormatException">The client broke the protocol: close the connection.</exception>
    public AcceptorStep Step(PacketType type, ReadOnlySpan<byte> payload)
    {
        if (_pending.Count > 0)
        {
            throw new InvalidOperationException("a message was given while steps were pending");
        }

        // A sequence that failed cannot go on.
        var state = _state;
        _state = State.Done;
        switch (state)
        {
            case State.PreLogin:
                Expect(type, PacketType.PreLogin);
                OnPreLogin(PreLogin.Decode(payload));
                break;
            case State.Login:
                Expect(type, PacketType.Login7);
                OnLogin(Login7.Decode(payload));
                break;
            case State.FedAuthToken:
                Expect(type, PacketType.FedAuthToken);
                Authenticate(_login!, new LoginCredentials.AccessToken(FedAuthToken(payload)));
                break;
            case State.Sspi:
                Expect(type, PacketType.Sspi);
                Authenticate(_login!, new LoginCredentials.Sspi(payload.ToArray()));
                break;
            default:
                throw new InvalidOperationException($"a {type} message was given, but none is expected");
        }

        return Step();
    }

    /// <summary>Answers <see cref="AcceptorStep.Authenticate"/>.</summary>
    /// <exception cref="WireFormatException">
    /// The response cannot be made from what the client sent, such as the name of its database: close the connection.
    /// </exception>
    public void Decide(LoginDecision decision)
    {
        if (_state != State.Decision || _request is not { } request)
        {
            throw new InvalidOperationException("no login decision was asked for");
        }

        _state = State.Done;
        _request = null;
        if (_pending.TryPeek(out var step) && step is AcceptorStep.Authenticate)
        {
            throw new InvalidOperationException("the login was decided before it was looked at");
        }

        try
        {
            switch (decision)
            {
                case LoginDecision.Accept accept:
                    Accept(request, accept.Token.Span);
                    break;
                case LoginDecision.Route route:
                    Send(LoginResponse(LoginInfo(request, null, false), route.Target));
                    _pending.Enqueue(new AcceptorStep.Close());
                    break;
                case LoginDecision.Reject reject:
                    Reject(reject.Message);
                    break;
                case LoginDecision.ContinueSspi next:
                    var writer = new WireWriter();
                    new SspiToken(next.Token.ToArray()).Encode(writer);
                    Send(writer);
                    _login = request.Login;
                    _state = State.Sspi;
                    break;
            }
        }
        catch (EncodeException exception)
        {
            _state = State.Done;
            throw new SqlProtocolException($"the login cannot be answered: {exception.Message}");
        }
    }

    private static void Expect(PacketType type, PacketType expected)
    {
        if (type != expected)
        {
            throw new SqlProtocolException($"expected a {expected} message, got {type}");
        }
    }

    // FEDAUTH_TOKEN ([MS-TDS] 2.2.6.3): DataLen, FedAuthToken, and maybe a nonce.
    private static string FedAuthToken(ReadOnlySpan<byte> payload)
    {
        var reader = new TdsReader(payload);
        reader.ReadUInt32();
        return TdsStrings.DecodeUtf16(reader.ReadLVarByte());
    }

    private void OnPreLogin(PreLogin client)
    {
        // The table of [MS-TDS] 2.2.6.5.
        PreLoginEncryption answer;
        (answer, _encryption) = (Options.Encryption, client.Encryption) switch
        {
            _ when strict => (PreLoginEncryption.On, NegotiatedEncryption.Strict),
            (ServerEncryption.NotSupported, _) => (PreLoginEncryption.NotSupported, NegotiatedEncryption.None),
            (ServerEncryption.Off, PreLoginEncryption.Off) => (PreLoginEncryption.Off, NegotiatedEncryption.LoginOnly),
            (ServerEncryption.Off, PreLoginEncryption.NotSupported) =>
                (PreLoginEncryption.NotSupported, NegotiatedEncryption.None),
            (ServerEncryption.Off, _) => (PreLoginEncryption.On, NegotiatedEncryption.Full),
            (_, PreLoginEncryption.NotSupported) => (PreLoginEncryption.Required, NegotiatedEncryption.None),
            _ => (PreLoginEncryption.Required, NegotiatedEncryption.Full),
        };
        var clientGivesUp = (answer, client.Encryption) is
            (PreLoginEncryption.Required, PreLoginEncryption.NotSupported) or
            (PreLoginEncryption.NotSupported, PreLoginEncryption.On or PreLoginEncryption.Required);
        _mars = Options.Mars && client.Mars;

        Send(new PreLogin
        {
            Version = Options.Version,
            Encryption = answer,
            Instance = [0],
            Mars = _mars,
            FedAuthRequired = client.FedAuthRequired is null ? null : Options.FedAuthRequired,
        }.Encode());
        if (clientGivesUp)
        {
            _pending.Enqueue(new AcceptorStep.Close());
            return;
        }

        if (_encryption is NegotiatedEncryption.LoginOnly or NegotiatedEncryption.Full)
        {
            _pending.Enqueue(new AcceptorStep.TlsHandshake());
        }

        _state = State.Login;
    }

    private void OnLogin(Login7 login)
    {
        if (_encryption == NegotiatedEncryption.LoginOnly)
        {
            _pending.Enqueue(new AcceptorStep.DisableTls());
        }

        if (login.Features.Find(feature => feature.Id == FeatureId.FedAuth) is not { } fedAuth)
        {
            Authenticate(login, login.Sspi.Length == 0
                ? new LoginCredentials.SqlLogin(login.UserName, login.Password)
                : new LoginCredentials.Sspi(login.Sspi));
            return;
        }

        // The library, above the bit that echoes FEDAUTHREQUIRED.
        switch (fedAuth.Data is [var library, ..] ? library >> 1 : 0)
        {
            case 0x01:
                // The client has a token, and maybe sends a nonce after it.
                var reader = new TdsReader(fedAuth.Data.AsSpan(1));
                Authenticate(login, new LoginCredentials.AccessToken(TdsStrings.DecodeUtf16(reader.ReadLVarByte())));
                break;
            case 0x02:
                // It asks where to get one.
                if (Options.FedAuthInfo is not { } info)
                {
                    Reject(new ServerMessage(
                        18456,
                        1,
                        14,
                        "Login failed: Microsoft Entra ID authentication is not available.",
                        Options.ServerName,
                        Line: 1));
                    return;
                }

                var writer = new WireWriter();
                info.Encode(writer);
                Send(writer);
                _login = login;
                _state = State.FedAuthToken;
                break;
            default:
                throw new SqlProtocolException("unsupported federated authentication library");
        }
    }

    private void Authenticate(Login7 login, LoginCredentials credentials)
    {
        _request = new LoginRequest(login, credentials);
        _pending.Enqueue(new AcceptorStep.Authenticate(_request));
        _state = State.Decision;
    }

    private void Accept(LoginRequest request, ReadOnlySpan<byte> token)
    {
        SessionRecoveryFeature? recovered;
        bool recovery;
        try
        {
            recovery = AsksForRecovery(request.Login, out recovered);
        }
        catch (WireFormatException exception)
        {
            Reject(new ServerMessage(
                18456,
                1,
                14,
                $"Login failed: invalid session recovery data ({exception.Message}).",
                Options.ServerName,
                Line: 1));
            return;
        }

        var info = LoginInfo(request, recovered, recovery);
        var writer = new WireWriter();
        if (!token.IsEmpty)
        {
            new SspiToken(token.ToArray()).Encode(writer);
        }

        writer.WriteBytes(LoginResponse(info, routing: null));
        Send(writer);
        _pending.Enqueue(new AcceptorStep.Accepted(info));
    }

    private void Reject(ServerMessage message)
    {
        var writer = new WireWriter();
        new MessageToken(message, IsError: true).Encode(writer);
        new DoneToken(DoneKind.Statement, DoneStatus.Error).Encode(writer);
        Send(writer);
        _pending.Enqueue(new AcceptorStep.Close());
    }

    private void Send(WireWriter writer) => Send(writer.ToArray());

    private void Send(byte[] payload) => _pending.Enqueue(new AcceptorStep.Send(PacketType.TabularResult, payload));

    /// <summary>
    /// Whether the client asks for session recovery, and the session to recover when this is not a new one.
    /// </summary>
    private bool AsksForRecovery(Login7 login, out SessionRecoveryFeature? recovered)
    {
        recovered = null;
        if (!Options.SessionRecovery ||
            login.Features.Find(feature => feature.Id == FeatureId.SessionRecovery) is not { } feature)
        {
            return false;
        }

        if (feature.Data.Length > 0)
        {
            var reader = new TdsReader(feature.Data);
            recovered = new SessionRecoveryFeature(
                SessionRecoveryData.Decode(ref reader),
                SessionRecoveryData.Decode(ref reader));
            reader.EnsureEnd();
        }

        return true;
    }

    private LoginInfo LoginInfo(LoginRequest request, SessionRecoveryFeature? recovered, bool recovery)
    {
        var login = request.Login;
        var sessionEncrypted = _encryption is NegotiatedEncryption.Full or NegotiatedEncryption.Strict;
        long packetSize = login.PacketSize == 0 ? DefaultPacketSize : login.PacketSize;
        packetSize = Math.Min(packetSize, Math.Min(Packet.MaxSizeFor(sessionEncrypted, _mars), Options.MaxPacketSize));

        return new LoginInfo
        {
            Login = login,
            Credentials = request.Credentials,
            Encryption = _encryption,
            PacketSize = (int)Math.Max(packetSize, Packet.MinSize),
            Database = recovered?.Current.Database ?? recovered?.Initial.Database
                ?? NonEmpty(login.Database) ?? Options.DefaultDatabase,
            Language = recovered?.Current.Language ?? recovered?.Initial.Language
                ?? NonEmpty(login.Language) ?? Options.DefaultLanguage,

            // TDS 8.0 clients may send 8.0, to be ignored: answer with what they can read.
            TdsVersion = login.TdsVersion.Is74OrLater ? TdsVersion.V7_4 : login.TdsVersion,
            Mars = _mars,
            SessionRecovery = recovery,
            ColumnEncryption = FeatureAcks(login).Exists(ack => ack.Id == FeatureId.ColumnEncryption),
            Recovered = recovered,
        };

        static string? NonEmpty(string text) => text.Length > 0 ? text : null;
    }

    private byte[] LoginResponse(LoginInfo info, EnvChangeToken.Routing? routing)
    {
        var writer = new WireWriter();
        if (routing is null)
        {
            new EnvChangeToken.Text(EnvChangeToken.TextKind.Database, info.Database, Options.DefaultDatabase)
                .Encode(writer);
            var changed = $"Changed database context to '{info.Database}'.";
            new MessageToken(new ServerMessage(5701, 2, 0, changed, Options.ServerName, Line: 1), IsError: false)
                .Encode(writer);
            new EnvChangeToken.SqlCollation(Options.Collation, null).Encode(writer);
            new EnvChangeToken.Text(EnvChangeToken.TextKind.Language, info.Language).Encode(writer);
        }

        var version = Options.Version;
        new LoginAckToken(info.TdsVersion, Options.ProgramName, version.Major, version.Minor, version.Build)
            .Encode(writer);
        if (routing is not null)
        {
            // Only the clients that ask for it understand a route with a database.
            var enhanced = info.Login.Features.Exists(feature => feature.Id == FeatureId.EnhancedRoutingSupport);
            (enhanced ? routing : routing with { Database = null }).Encode(writer);
        }
        else
        {
            new EnvChangeToken.PacketSize((uint)info.PacketSize, (uint)info.PacketSize).Encode(writer);
            var acks = FeatureAcks(info.Login);
            if (info.SessionRecovery)
            {
                // How the session started: for a recovery, what the client says.
                var initial = info.Recovered?.Initial.States ?? Options.InitialSessionState;
                acks.Add(new FeatureAck(FeatureId.SessionRecovery, EncodeStates(initial)));
            }

            if (acks.Count > 0)
            {
                new FeatureExtAckToken(acks).Encode(writer);
            }
        }

        new DoneToken(DoneKind.Statement).Encode(writer);
        return writer.ToArray();
    }

    /// <summary>The <c>SessionStateDataSet</c> a SESSIONSTATE token ends with.</summary>
    private static byte[] EncodeStates(IReadOnlyList<SessionStateEntry> states)
    {
        const int Header = 1 + 4 + 4 + 1; // The type, the length, the sequence number and the status.
        var writer = new WireWriter();
        new SessionStateToken(0, IsRecoverable: true, states).Encode(writer);
        return writer.WrittenSpan[Header..].ToArray();
    }

    private List<FeatureAck> FeatureAcks(Login7 login)
    {
        var acks = new List<FeatureAck>();
        foreach (var id in login.Features.Select(feature => feature.Id))
        {
            if (id == FeatureId.SessionRecovery)
            {
                continue; // Acknowledged with the state of the session.
            }

            var ack = Options.FeatureAcks is { } granted && id != FeatureId.FedAuth
                ? granted.FirstOrDefault(ack => ack.Id == id)
                : id switch
                {
                    FeatureId.FedAuth => new FeatureAck(id, []),
                    FeatureId.DataClassification => new FeatureAck(id, [1, 0]),
                    FeatureId.Utf8Support or
                        FeatureId.JsonSupport or
                        FeatureId.VectorSupport or
                        FeatureId.ColumnEncryption or // Without enclaves.
                        FeatureId.EnhancedRoutingSupport or
                        FeatureId.UserAgent => new FeatureAck(id, [1]),
                    _ => null,
                };
            if (ack is not null)
            {
                acks.Add(ack);
            }
        }

        return acks;
    }
}
