using System.Buffers.Binary;
using System.Reflection;
using System.Runtime.InteropServices;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>What the driver of a <see cref="ClientConnector"/> must do next.</summary>
public abstract record ConnectorStep
{
    private ConnectorStep()
    {
    }

    /// <summary>
    /// Send a message, then call <see cref="ClientConnector.Step()"/>. LOGIN7 and federated tokens hold secrets: clear
    /// <paramref name="Payload"/> once it is sent.
    /// </summary>
    /// <param name="ThenDisableTls">
    /// Stop using TLS once the first packet is sent (login-only encryption): the server resets a connection that encrypts
    /// the others.
    /// </param>
    public sealed record Send(PacketType Type, byte[] Payload, bool ThenDisableTls = false) : ConnectorStep
    {
        public override string ToString() => $"send {Type} ({Payload.Length} bytes)";
    }

    /// <summary>Read a whole message and give it to <see cref="ClientConnector.Step(ReadOnlySpan{byte})"/>.</summary>
    public sealed record Receive : ConnectorStep;

    /// <summary>Do the TLS handshake, then call <see cref="ClientConnector.TlsEstablished"/>.</summary>
    /// <param name="InPreLogin">
    /// Whether the handshake travels in PRELOGIN packets (TDS 7.x). Otherwise it starts on the connection itself, with
    /// the ALPN protocol of TDS 8.0.
    /// </param>
    public sealed record TlsHandshake(bool InPreLogin) : ConnectorStep;

    /// <summary>
    /// Give the server's token to the security library, then call <see cref="ClientConnector.ProvideSecurityToken"/>. The
    /// first time, <paramref name="ServerToken"/> is empty: create the context, for the names of
    /// <see cref="ClientConnector.ServicePrincipalNames"/> in turn.
    /// </summary>
    public sealed record Authenticate(byte[] ServerToken) : ConnectorStep;

    /// <summary>
    /// Acquire a token for <paramref name="Info"/>, then call <see cref="ClientConnector.ProvideFedAuthToken"/>.
    /// </summary>
    public sealed record AcquireToken(FedAuthInfoToken Info) : ConnectorStep;

    /// <summary>The login is complete. With <see cref="ConnectionResult.Routing"/>, reconnect there.</summary>
    public sealed record Connected(ConnectionResult Result) : ConnectorStep;
}

/// <summary>How a connection is encrypted.</summary>
public enum NegotiatedEncryption
{
    None,

    /// <summary>TLS for the login only.</summary>
    LoginOnly,

    /// <summary>TLS for the whole connection, negotiated in PRELOGIN.</summary>
    Full,

    /// <summary>TDS 8.0: TLS from the first byte.</summary>
    Strict,
}

/// <summary>The outcome of a login.</summary>
public sealed record ConnectionResult
{
    public required LoginAckToken LoginAck { get; init; }

    public PreLoginVersion ServerVersion { get; init; }

    public NegotiatedEncryption Encryption { get; init; }

    /// <summary>The size of packets, within <see cref="MaxPacketSize"/>.</summary>
    public int PacketSize { get; init; } = Packet.DefaultSize;

    /// <summary>The largest packet the connection may send, whatever size the server sets.</summary>
    public int MaxPacketSize { get; init; } = Packet.MaxSize;

    public string? Database { get; init; }

    public string? Language { get; init; }

    public Collation? Collation { get; init; }

    public IReadOnlyList<FeatureAck> Features { get; init; } = [];

    /// <summary>The informational messages of the login.</summary>
    public IReadOnlyList<ServerMessage> Messages { get; init; } = [];

    /// <summary>The server to reconnect to instead.</summary>
    public EnvChangeToken.Routing? Routing { get; init; }

    public SessionStateToken? SessionState { get; init; }

    /// <summary>Whether requests go through [MC-SMP] sessions from now on.</summary>
    public bool Mars { get; init; }

    public TdsVersion TdsVersion => LoginAck.TdsVersion;

    /// <summary>Whether requests and responses are encrypted, not just the login.</summary>
    public bool IsSessionEncrypted => Encryption is NegotiatedEncryption.Full or NegotiatedEncryption.Strict;

    /// <summary>The data the server acknowledged a feature with; null when it did not.</summary>
    public byte[]? Feature(byte id) => Features.FirstOrDefault(feature => feature.Id == id)?.Data;

    /// <summary>The first byte of that data: a version, usually; 0 when the server did not acknowledge the feature.</summary>
    public byte FeatureVersion(byte id) => Feature(id) is [var version, ..] ? version : (byte)0;

    /// <summary>
    /// The packet size to use once the server set it to <paramref name="size"/>, within <see cref="MaxPacketSize"/>; null
    /// when that is not a packet size.
    /// </summary>
    public int? EffectivePacketSize(uint size) => ClientConnector.EffectivePacketSize(size, MaxPacketSize);
}

/// <summary>
/// The connection sequence without I/O: PRELOGIN, TLS, LOGIN7, authentication and LOGINACK ([MS-TDS] 3.2.5). The driver
/// calls <see cref="Step()"/> and does what each <see cref="ConnectorStep"/> says.
/// </summary>
/// <param name="host">Who the server is, for its SPN and LOGIN7: not necessarily where the driver connects.</param>
/// <param name="port">Its port, already resolved; null for a named pipe.</param>
public sealed class ClientConnector(SqlConfig config, string host, int? port)
{
    /// <summary>
    /// The largest message to accept during the login. Its messages are a few kilobytes: a server must not make the
    /// client buffer without bound.
    /// </summary>
    public const int MaxLoginResponseLength = 4 * 1024 * 1024;

    private readonly TokenDecoder _decoder = new(TdsVersion.V7_4);
    private readonly List<FeatureAck> _features = [];
    private readonly List<ServerMessage> _messages = [];
    private State _state = State.Start;
    private PreLogin? _serverPreLogin;
    private LoginAckToken? _loginAck;
    private uint? _packetSize;
    private string? _database;
    private string? _language;
    private Collation? _collation;
    private EnvChangeToken.Routing? _routing;
    private SessionStateToken? _sessionState;
    private byte[]? _outgoing;
    private bool _authenticating;

    private enum State
    {
        Start,
        WaitStrictTls,
        SendPreLogin,
        WaitPreLogin,
        WaitTls,
        SendLogin,
        WaitSecurityToken,
        WaitLoginResponse,
        WaitFedAuthToken,
        SendFedAuthToken,
        SendSspi,
        Connected,
        Failed,
    }

    public SqlConfig Config { get; } = config;

    /// <summary>The encryption negotiated so far.</summary>
    public NegotiatedEncryption Encryption { get; private set; }

    /// <summary>
    /// The canonical name of the server, resolved by the driver: the default SPN uses it, as other Windows clients do.
    /// </summary>
    public string? CanonicalHost { get; init; }

    /// <summary>
    /// Whether whoever opened the connection already does TLS: packets are kept within a TLS record even when the
    /// connection negotiates no encryption of its own.
    /// </summary>
    public bool IsTlsTransport { get; init; }

    /// <summary>
    /// The data of the session to recover (<see cref="SessionRecovery.FeatureData"/>); null for a new session.
    /// </summary>
    public byte[]? Recovery { get; init; }

    /// <summary>Whether the SPN derives from the name of the host, so that <see cref="CanonicalHost"/> matters.</summary>
    public static bool NeedsCanonicalHost(SqlConfig config) =>
        config.Credentials is SqlCredentials.Integrated { Options.Spn: null };

    /// <summary>
    /// The names to authenticate to, in order. The driver tries the next one when the KDC does not know one: a named
    /// instance may be registered under its name instead of its port.
    /// </summary>
    public IReadOnlyList<string> ServicePrincipalNames
    {
        get
        {
            if (Config.Credentials is SqlCredentials.Integrated { Options.Spn: { } spn })
            {
                return [spn];
            }

            var name = CanonicalHost ?? host;
            return (port, Config.Instance) switch
            {
                (null, null) => [$"MSSQLSvc/{name}"],
                (null, { } instance) => [$"MSSQLSvc/{name}:{instance}"],
                (_, null) => [$"MSSQLSvc/{name}:{port}"],
                (_, { } instance) => [$"MSSQLSvc/{name}:{port}", $"MSSQLSvc/{name}:{instance}"],
            };
        }
    }

    private bool Mars => Config.Mars && _serverPreLogin is { Mars: true };

    private bool IsSessionEncrypted =>
        IsTlsTransport || Encryption is NegotiatedEncryption.Full or NegotiatedEncryption.Strict;

    /// <summary>Goes on without a message.</summary>
    public ConnectorStep Step()
    {
        switch (_state)
        {
            case State.Start when Config.Encryption == EncryptionMode.Strict:
                _state = State.WaitStrictTls;
                return new ConnectorStep.TlsHandshake(InPreLogin: false);
            case State.Start or State.SendPreLogin:
                return Guard(SendPreLogin);
            case State.WaitPreLogin or State.WaitLoginResponse:
                return new ConnectorStep.Receive();
            case State.SendLogin:
                return Guard(StartLogin);
            case State.SendFedAuthToken:
                return SendOutgoing(PacketType.FedAuthToken);
            case State.SendSspi:
                return SendOutgoing(PacketType.Sspi);
            default:
                throw new InvalidOperationException($"unexpected step in state {_state}");
        }
    }

    /// <summary>Goes on with the message read after <see cref="ConnectorStep.Receive"/>.</summary>
    public ConnectorStep Step(ReadOnlySpan<byte> message)
    {
        var state = _state;
        if (state is not (State.WaitPreLogin or State.WaitLoginResponse))
        {
            throw new InvalidOperationException($"no message is expected in state {state}");
        }

        _state = State.Failed;
        return state == State.WaitPreLogin ? OnPreLogin(message) : OnLoginResponse(message);
    }

    /// <summary>The TLS handshake is complete.</summary>
    public void TlsEstablished()
    {
        switch (_state)
        {
            case State.WaitStrictTls:
                Encryption = NegotiatedEncryption.Strict;
                _state = State.SendPreLogin;
                break;
            case State.WaitTls:
                _state = State.SendLogin;
                break;
            default:
                throw new InvalidOperationException("no TLS handshake was requested");
        }
    }

    /// <summary>
    /// The security library's token, for <see cref="ConnectorStep.Authenticate"/>; empty when it has nothing to send.
    /// </summary>
    public ConnectorStep ProvideSecurityToken(ReadOnlySpan<byte> token)
    {
        if (_state != State.WaitSecurityToken)
        {
            throw new InvalidOperationException("no security token was requested");
        }

        if (!_authenticating)
        {
            _authenticating = true;
            var first = token.ToArray();
            return Guard(() => SendLogin(first));
        }

        if (token.IsEmpty)
        {
            // The server sent its last token on its own, such as a Kerberos AP-REP: LOGINACK follows with nothing from
            // the client. An empty SSPI message would make the server drop the connection.
            _state = State.WaitLoginResponse;
            return new ConnectorStep.Receive();
        }

        _outgoing = token.ToArray();
        _state = State.SendSspi;
        return Step();
    }

    /// <summary>The access token, for <see cref="ConnectorStep.AcquireToken"/>.</summary>
    public ConnectorStep ProvideFedAuthToken(string token)
    {
        if (_state != State.WaitFedAuthToken)
        {
            throw new InvalidOperationException("no access token was requested");
        }

        // FEDAUTH_TOKEN ([MS-TDS] 2.2.6.3): the length of the data, the token with its length, then the nonce.
        var nonce = _serverPreLogin?.Nonce ?? [];
        var length = token.Length * 2;
        var payload = new byte[8 + length + nonce.Length];
        BinaryPrimitives.WriteInt32LittleEndian(payload, payload.Length - 4);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(4), length);
        TdsStrings.Utf16Bytes(token).CopyTo(payload, 8);
        nonce.CopyTo(payload, 8 + length);
        _outgoing = payload;
        _state = State.SendFedAuthToken;
        return Step();
    }

    /// <summary>
    /// The packet size within <paramref name="max"/>; null when <paramref name="size"/> is not one.
    /// </summary>
    /// <remarks>
    /// [MS-TDS] 2.2.3 wants packets exactly as large as the server set, so smaller ones break that rule. But the login
    /// never asks for more than the limit: only a server that ignores the request gets there, and its packets would each
    /// span two TLS records, which SQL Server misreads.
    /// </remarks>
    internal static int? EffectivePacketSize(uint size, int max) =>
        Packet.IsValidSize(size) ? Math.Min((int)size, max) : null;

    /// <summary>The negotiation table of [MS-TDS] 2.2.6.5.</summary>
    internal static NegotiatedEncryption Negotiate(EncryptionMode client, PreLoginEncryption server) =>
        (client, server) switch
        {
            (EncryptionMode.Strict, _) => NegotiatedEncryption.Strict,
            (EncryptionMode.On, PreLoginEncryption.NotSupported) => throw new SqlEncryptionException(
                "encryption is required but the server does not support it"),
            (EncryptionMode.NotSupported, PreLoginEncryption.On or PreLoginEncryption.Required) =>
                throw new SqlEncryptionException("the server requires encryption"),
            (EncryptionMode.On, _) => NegotiatedEncryption.Full,
            (EncryptionMode.Off, PreLoginEncryption.On or PreLoginEncryption.Required) => NegotiatedEncryption.Full,
            (EncryptionMode.Off, PreLoginEncryption.Off) => NegotiatedEncryption.LoginOnly,
            _ => NegotiatedEncryption.None,
        };

    /// <summary>
    /// The encryption to negotiate: the configured one, but the whole connection at least when an Entra ID token is sent,
    /// as SqlClient does. Encrypting only the login covers its first packet: a token is often longer, or sent later in a
    /// message of its own, and whoever reads it can log in with it.
    /// </summary>
    private EncryptionMode Mode()
    {
        if (IsTlsTransport || !Config.Credentials.IsFederated)
        {
            return Config.Encryption;
        }

        return Config.Encryption switch
        {
            EncryptionMode.Off => EncryptionMode.On,
            EncryptionMode.NotSupported => throw new SqlEncryptionException(
                "a Microsoft Entra ID token is not sent without encryption"),
            var mode => mode,
        };
    }

    /// <summary>Runs a transition; the connector is of no more use when it fails.</summary>
    private ConnectorStep Guard(Func<ConnectorStep> transition)
    {
        _state = State.Failed;
        return transition();
    }

    private ConnectorStep.Send SendOutgoing(PacketType type)
    {
        var payload = _outgoing!;
        _outgoing = null;
        _state = State.WaitLoginResponse;
        return new ConnectorStep.Send(type, payload);
    }

    private ConnectorStep.Send SendPreLogin()
    {
        var preLogin = new PreLogin
        {
            Version = ClientVersion(),
            Encryption = Mode() switch
            {
                EncryptionMode.Off => PreLoginEncryption.Off,
                EncryptionMode.NotSupported => PreLoginEncryption.NotSupported,

                // In strict mode TLS is already there, and the server ignores the value.
                _ => PreLoginEncryption.On,
            },
            Instance = Config.Instance is { } instance ? [.. System.Text.Encoding.UTF8.GetBytes(instance), 0] : null,
            ThreadId = (uint)Environment.ProcessId,
            FedAuthRequired = Config.Credentials.IsFederated ? true : null,
            Mars = Config.Mars,
        };
        var payload = preLogin.Encode();
        _state = State.WaitPreLogin;
        return new ConnectorStep.Send(PacketType.PreLogin, payload);
    }

    private ConnectorStep OnPreLogin(ReadOnlySpan<byte> message)
    {
        var response = PreLogin.Decode(message);
        if (response.InstanceMismatch)
        {
            throw new SqlProtocolException("the server is not the requested instance");
        }

        if (Encryption != NegotiatedEncryption.Strict)
        {
            Encryption = Negotiate(Mode(), response.Encryption);
        }

        _serverPreLogin = response;
        if (Encryption is NegotiatedEncryption.Full or NegotiatedEncryption.LoginOnly)
        {
            _state = State.WaitTls;
            return new ConnectorStep.TlsHandshake(InPreLogin: true);
        }

        return StartLogin();
    }

    private ConnectorStep StartLogin()
    {
        if (Config.Credentials is SqlCredentials.Integrated)
        {
            _state = State.WaitSecurityToken;
            return new ConnectorStep.Authenticate([]);
        }

        return SendLogin([]);
    }

    private ConnectorStep.Send SendLogin(byte[] securityToken)
    {
        var login = new Login7
        {
            TdsVersion = Encryption == NegotiatedEncryption.Strict ? TdsVersion.V8_0 : TdsVersion.V7_4,
            PacketSize = (uint)Math.Clamp(Config.PacketSize, 0, Packet.MaxSizeFor(IsSessionEncrypted, Mars)),
            ClientPid = (uint)Environment.ProcessId,
            HostName = Config.WorkstationId,
            AppName = Config.ApplicationName,
            ServerName = host,
            Language = Config.Language ?? "",
            Database = Config.Database ?? "",
            Sspi = securityToken,
        };
        if (Config.ApplicationIntent == ApplicationIntent.ReadOnly)
        {
            login.TypeFlags |= LoginTypeFlags.ReadOnlyIntent;
        }

        var echo = _serverPreLogin?.FedAuthRequired ?? false;
        switch (Config.Credentials)
        {
            case SqlCredentials.Login credentials:
                login.UserName = credentials.UserName;
                login.Password = credentials.Password;
                break;
            case SqlCredentials.AccessToken credentials:
                login.Features.Add(FeatureExt.FedAuthToken(
                    echo,
                    TdsStrings.Utf16Bytes(credentials.Token),
                    _serverPreLogin?.Nonce ?? []));
                break;
            case SqlCredentials.Entra credentials:
                login.Features.Add(FeatureExt.FedAuthDeferred(echo, credentials.Options.Method.Workflow()));
                break;
        }

        AddFeatures(login.Features);
        if (Encryption == NegotiatedEncryption.LoginOnly
            && login.Password.Length != 0
            && login.PasswordEnd > Packet.DefaultSize - PacketHeader.Size)
        {
            throw new ArgumentException(
                "the workstation id, user name and password are too long for the one packet that login-only encryption protects");
        }

        var payload = login.Encode();
        _state = State.WaitLoginResponse;
        return new ConnectorStep.Send(PacketType.Login7, payload, Encryption == NegotiatedEncryption.LoginOnly);
    }

    private void AddFeatures(List<FeatureExt> features)
    {
        var asked = Config.Features;
        if (Recovery is not null)
        {
            features.Add(FeatureExt.SessionRecovery(Recovery));
        }
        else if (asked.SessionRecovery || Config.ConnectRetryCount > 0)
        {
            features.Add(FeatureExt.SessionRecovery([]));
        }

        if (asked.Utf8)
        {
            features.Add(FeatureExt.Utf8Support());
        }

        if (asked.DataClassification)
        {
            features.Add(FeatureExt.DataClassification(2));
        }

        if (asked.Json)
        {
            features.Add(FeatureExt.JsonSupport(1));
        }

        if (asked.Vector)
        {
            features.Add(FeatureExt.VectorSupport(1));
        }

        if (Config.ColumnEncryption is not null)
        {
            features.Add(FeatureExt.ColumnEncryption(1)); // Without enclaves.
        }

        if (asked.EnhancedRouting)
        {
            features.Add(FeatureExt.EnhancedRoutingSupport());
        }

        if (asked.UserAgent)
        {
            features.Add(FeatureExt.UserAgent(UserAgent()));
        }
    }

    private ConnectorStep OnLoginResponse(ReadOnlySpan<byte> message)
    {
        var reader = new TdsReader(message);
        List<ServerMessage>? errors = null;
        byte[]? securityToken = null;
        FedAuthInfoToken? fedAuthInfo = null;
        while (!reader.IsEmpty)
        {
            switch (_decoder.Decode(ref reader))
            {
                case LoginAckToken ack:
                    _decoder.Version = ack.TdsVersion;
                    _loginAck = ack;
                    break;
                case EnvChangeToken change:
                    OnEnvChange(change);
                    break;
                case MessageToken { IsError: true } error:
                    (errors ??= []).Add(error.Message);
                    break;
                case MessageToken info:
                    _messages.Add(info.Message);
                    break;
                case FeatureExtAckToken acks:
                    OnFeatures(acks.Features);
                    break;
                case FedAuthInfoToken info:
                    fedAuthInfo = info;
                    break;
                case SspiToken token:
                    securityToken = token.Data;
                    break;
                case SessionStateToken state:
                    _sessionState = state;
                    break;
            }
        }

        if (_loginAck is not null)
        {
            // A last security token would only complete a context that protects nothing: the server has decided.
            var result = CreateResult(_loginAck);
            _state = State.Connected;
            return new ConnectorStep.Connected(result);
        }

        if (errors is not null)
        {
            throw new SqlLoginException(errors);
        }

        if (fedAuthInfo is not null)
        {
            if (Config.Credentials is not SqlCredentials.Entra)
            {
                throw new SqlProtocolException("the server asks for an access token of its own accord");
            }

            _state = State.WaitFedAuthToken;
            return new ConnectorStep.AcquireToken(fedAuthInfo);
        }

        if (securityToken is not null)
        {
            if (!_authenticating)
            {
                throw new SqlProtocolException("the server sent a security token of its own accord");
            }

            _state = State.WaitSecurityToken;
            return new ConnectorStep.Authenticate(securityToken);
        }

        throw new SqlProtocolException("the server neither accepted nor refused the login");
    }

    private void OnFeatures(IReadOnlyList<FeatureAck> features)
    {
        foreach (var feature in features)
        {
            if (feature is { Id: FeatureId.DataClassification, Data: [var version, ..] })
            {
                _decoder.DataClassificationVersion = version;
            }
            else if (feature.Id == FeatureId.ColumnEncryption)
            {
                _decoder.ColumnEncryption = true;
            }

            _features.Add(feature);
        }
    }

    private void OnEnvChange(EnvChangeToken change)
    {
        switch (change)
        {
            case EnvChangeToken.PacketSize size:
                _packetSize = Packet.IsValidSize(size.New)
                    ? size.New
                    : throw new SqlProtocolException($"the server set a packet size of {size.New} bytes");
                break;
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Database } text:
                _database = text.New;
                break;
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Language } text:
                _language = text.New;
                break;
            case EnvChangeToken.SqlCollation collation:
                _collation = collation.New;
                break;
            case EnvChangeToken.Routing routing:
                _routing = routing;
                break;
        }
    }

    private ConnectionResult CreateResult(LoginAckToken ack)
    {
        var max = Packet.MaxSizeFor(IsSessionEncrypted, Mars);
        var size = _packetSize ?? (uint)Math.Clamp(Config.PacketSize, 0, max);
        var enhancedRouting = _features.All(f => f is not { Id: FeatureId.EnhancedRoutingSupport, Data: [0] });
        return new ConnectionResult
        {
            LoginAck = ack,
            ServerVersion = _serverPreLogin?.Version ?? default,
            Encryption = Encryption,
            PacketSize = EffectivePacketSize(size, max) ?? Packet.DefaultSize,
            MaxPacketSize = max,
            Database = _database,
            Language = _language,
            Collation = _collation,
            Features = _features,
            Messages = _messages,

            // A server that turned Enhanced Routing off is not followed to another database ([MS-TDS] 2.2.7.11).
            Routing = _routing is { Database: null } || enhancedRouting ? _routing : null,
            SessionState = _sessionState,
            Mars = Mars,
        };
    }

    private static PreLoginVersion ClientVersion()
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(0, 0, 0);
        return new PreLoginVersion((byte)version.Major, (byte)version.Minor, (ushort)Math.Max(0, version.Build));
    }

    /// <summary>
    /// What the client is. The server ignores the extension when it holds other characters than letters, digits, spaces
    /// and <c>.+_-|</c> ([MS-TDS] 2.2.6.4).
    /// </summary>
    private static string UserAgent()
    {
        var system = OperatingSystem.IsWindows() ? "windows"
            : OperatingSystem.IsAndroid() ? "android"
            : OperatingSystem.IsLinux() ? "linux"
            : OperatingSystem.IsMacOS() ? "macos"
            : OperatingSystem.IsIOS() ? "ios"
            : "other";
        var version = ClientVersion();
        var architecture = RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
        return $"ironsql|{version.Major}.{version.Minor}.{version.Build}|{system}|{architecture}";
    }
}
