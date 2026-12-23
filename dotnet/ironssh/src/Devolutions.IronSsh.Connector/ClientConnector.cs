using System.Diagnostics.CodeAnalysis;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>
/// The client side of an SSH connection, without I/O: give it what the server sends with <see cref="Receive"/>, write what
/// <see cref="TakeOutput"/> returns, and handle the events of <see cref="TryGetEvent"/>. Not thread-safe.
/// </summary>
/// <remarks>
/// What the server does wrong fails with <see cref="WireFormatException"/> or a class derived from it, and ends the
/// connection. A call that is not valid in the current state fails with <see cref="InvalidOperationException"/>, and changes
/// nothing.
/// </remarks>
public sealed class ClientConnector : IDisposable
{
    /// <summary>The channel type of a forwarded agent connection.</summary>
    public const string AgentChannel = "auth-agent@openssh.com";

    /// <summary>The window granted to the server on each channel.</summary>
    internal const uint LocalWindow = 2 * 1024 * 1024;

    /// <summary>The largest data packet accepted.</summary>
    internal const uint LocalMaxPacket = 32 * 1024;

    /// <summary>The rounds of <c>keyboard-interactive</c> prompts answered before giving the method up.</summary>
    private const int MaxInfoRequests = 8;

    /// <summary>The longest text accepted before the server's identification.</summary>
    private const int MaxPreamble = 64 * 1024;

    /// <summary>The attempts of a method that must not be tried again, whatever the limit.</summary>
    private const int Abandoned = int.MaxValue / 2;

    /// <summary>
    /// How often a server may take a method and ask for more: past it, its answers are failures like others.
    /// </summary>
    private const int MaxPartialSuccesses = 8;

    private readonly Identification _identification;
    private readonly ByteQueue _input = new();
    private readonly ByteQueue _output = new();
    private readonly PacketLayer _packets = new();
    private readonly Queue<ClientEvent> _events = new();

    /// <summary>The messages held back while a key exchange runs.</summary>
    private readonly DeferredMessages _deferred = new();

    private readonly SortedDictionary<uint, Channel> _channels = [];
    private readonly LinkedList<PendingGlobal> _pendingGlobal = new();

    /// <summary>
    /// The sequence numbers of those that went out, in the same order: the others wait for a key exchange.
    /// </summary>
    private readonly Queue<uint> _globalRequestSequences = new();

    /// <summary>The ports the server listens on for us: channels to others are refused.</summary>
    private readonly List<uint> _forwardedPorts = [];
    private readonly HashSet<string> _forwardedSockets = [];

    /// <summary>How often each method failed.</summary>
    private readonly Dictionary<AuthMethodKind, int> _attempts = [];

    private int _preambleLength;

    /// <summary>What the banners of the server may still take; the others are dropped.</summary>
    private int _bannerRoom = 1 << 20;

    /// <summary>The key exchange under way.</summary>
    private Kex? _kex;
    private bool _isInitialKexDone;
    private bool _isStrictKex;

    /// <summary>The sequence number of the server's last <c>KEXINIT</c>: 0 the first time in a strict key exchange.</summary>
    private uint _peerKexInitSequence;
    private long _bytesSinceKex;

    private AuthState _auth;
    private AuthMethodKind? _method;
    private int _infoRequests;

    /// <summary>The next key <c>publickey</c> tries.</summary>
    private int _nextKey;

    /// <summary>The keys that the server took with a partial success.</summary>
    private readonly HashSet<int> _usedKeys = [];
    private int _partialSuccesses;

    /// <summary>The method of the last partial success.</summary>
    private AuthMethodKind? _lastSuccess;
    private UserauthRequest? _pendingSignature;
    private bool _awaitsPassword;
    private int? _awaitedAnswers;
    private GssapiPhase _gssapi;

    /// <summary>The methods the server last said can continue.</summary>
    private NameList _canContinue = [];

    private bool _wereHostKeysSeen;
    private bool _isAgentForwarded;
    private bool _isX11Forwarded;
    private uint _nextChannel;

    /// <summary>Starts a connection: the identification and the first <c>KEXINIT</c> are ready to send.</summary>
    public ClientConnector(ClientConfig config)
    {
        Config = config;
        _identification = new Identification(config.SoftwareVersion);
        _output.Append(_identification.ToArray());
        StartKex();
    }

    private enum AuthState
    {
        /// <summary>The first key exchange is still running.</summary>
        NotStarted,
        AwaitServiceAccept,

        /// <summary>A request is outstanding; the first one is <c>none</c>, without a method.</summary>
        Pending,
        Done,
    }

    private enum GssapiPhase
    {
        None,

        /// <summary>The server's choice of mechanism is awaited.</summary>
        AwaitResponse,
        AwaitApplication,
        AwaitServerToken,
        MicSent,
    }

    public ClientConfig Config { get; }

    public bool HasOutput => _output.Length != 0;

    /// <summary>
    /// The bytes that <see cref="TakeOutput"/> would return. A server may open its windows as far as it likes: hold the writers
    /// back while much waits here or for the connection.
    /// </summary>
    public int OutputLength => _output.Length;

    public bool IsAuthenticated => _auth == AuthState.Done;

    /// <summary>The server's identification line, once received.</summary>
    public string? ServerIdentification { get; private set; }

    /// <summary>The server's host key, once the first key exchange checked it.</summary>
    public HostKey? HostKey { get; private set; }

    /// <summary>The algorithms of the last key exchange.</summary>
    public NegotiatedAlgorithms? Negotiated { get; private set; }

    /// <summary>The signature algorithms the server accepts from users, if it said.</summary>
    public NameList? ServerSignatureAlgorithms { get; private set; }

    /// <summary>The exchange hash of the first key exchange.</summary>
    public byte[]? SessionId { get; private set; }

    /// <summary>The payload bytes sent and received since the last key exchange started.</summary>
    internal long BytesSinceKex => _bytesSinceKex;

    /// <summary>The bytes to write to the server.</summary>
    public byte[] TakeOutput()
    {
        ControlOutputLength = 0;
        return _output.Take(_output.Length);
    }

    /// <summary>
    /// The bytes that <see cref="TakeOutput"/> would return besides channel data, most of them answers. Data waits for the
    /// server's window, but nothing holds the answers to a server that asks and does not read them: stop reading from it while
    /// too many are not written yet.
    /// </summary>
    public int ControlOutputLength { get; private set; }

    public bool TryGetEvent([NotNullWhen(true)] out ClientEvent? value) =>
        _events.TryDequeue(out value);

    /// <summary>Processes bytes received from the server.</summary>
    public void Receive(ReadOnlySpan<byte> data)
    {
        _input.Append(data);
        ProcessInput();
    }

    /// <summary>Starts a key exchange, if none is running.</summary>
    public void Rekey()
    {
        if (!_isInitialKexDone)
        {
            throw new InvalidOperationException("The first key exchange is not done.");
        }

        if (_kex is null)
        {
            StartKex();
        }
    }

    /// <summary>Sends <c>SSH_MSG_DISCONNECT</c>. Close the connection once the output is written.</summary>
    public void Disconnect(string description = "") =>
        Send(new Disconnect(DisconnectReason.ByApplication, description));

    /// <summary>
    /// Sends a <c>keepalive@openssh.com</c> request: any answer, an ordinary
    /// <see cref="ClientEvent.GlobalRequestResult"/>, shows that the connection is alive.
    /// </summary>
    public void SendKeepalive() => SendGlobalRequest(new GlobalRequestKind.Other("keepalive@openssh.com", []), true);

    /// <summary>
    /// Sends a payload as is, for tests: nothing checks it. It waits for a running key exchange as any message does.
    /// </summary>
    internal void SendRaw(byte[] payload)
    {
        if (_kex is not null && !IsKexMessage(payload[0]))
        {
            _deferred.Add(payload);
            return;
        }

        Transmit(payload);
        RekeyIfDue();
    }

    /// <summary>Sends anything but channel data, whatever the state.</summary>
    private void Transmit(byte[] payload)
    {
        CountBytes(payload);
        if (IsGlobalRequestToAnswer(payload))
        {
            _globalRequestSequences.Enqueue(_packets.NextSequenceNumber);
        }

        var before = _output.Length;
        _packets.Send(payload, _output);
        ControlOutputLength += _output.Length - before;
    }

    /// <summary>Whether this is a <c>SSH_MSG_GLOBAL_REQUEST</c> that wants an answer.</summary>
    private static bool IsGlobalRequestToAnswer(byte[] payload)
    {
        if (payload[0] != MessageNumber.GlobalRequest)
        {
            return false;
        }

        try
        {
            var reader = new WireReader(payload.AsSpan(1));
            reader.ReadSshBytes();
            return reader.ReadByte() != 0;
        }
        catch (WireFormatException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        _packets.Dispose();
        (_kex as Kex.AwaitReply)?.Client.Dispose();
        (_kex as Kex.AwaitNewKeys)?.Incoming.Dispose();
        (_kex as Kex.AwaitDecision)?.Output.Dispose();
        _kex = null;
    }

    /// <summary>
    /// Messages of the transport, except those for services, and of the key exchange may be sent while one runs (RFC 4253
    /// section 7.1). They do not count for <see cref="ClientConfig.RekeyAfterBytes"/> either, or a small limit would start
    /// one after another.
    /// </summary>
    private static bool IsKexMessage(byte number) => number is (>= 1 and <= 4) or (>= 20 and <= 49);

    private void ProcessInput()
    {
        if (ServerIdentification is null && !ReadIdentification())
        {
            return;
        }

        // What follows an undecided host key waits.
        while (_kex is not Kex.AwaitDecision && _packets.TryReceive(_input, out var sequence, out var payload))
        {
            if (payload.Length == 0)
            {
                throw SshConnectionException.Protocol("an empty packet");
            }

            CountBytes(payload);
            HandlePacket(sequence, payload);
        }

        RekeyIfDue();
    }

    private bool ReadIdentification()
    {
        while (Identification.TryReadLine(_input.Span, out var identification, out var consumed))
        {
            _input.Consume(consumed);
            if (identification is not null)
            {
                if (!identification.IsSsh2)
                {
                    throw SshConnectionException.Protocol("the server does not speak SSH 2.0");
                }

                ServerIdentification = identification.ToLine();
                return true;
            }

            _preambleLength += consumed;
            if (_preambleLength > MaxPreamble)
            {
                throw SshConnectionException.Protocol("no identification line from the server");
            }
        }

        return false;
    }

    private void CountBytes(byte[] payload)
    {
        if (!IsKexMessage(payload[0]))
        {
            _bytesSinceKex += payload.Length;
        }
    }

    private void RekeyIfDue()
    {
        if ((_bytesSinceKex >= Config.RekeyAfterBytes || _packets.AreKeysWorn) && _isInitialKexDone && _kex is null)
        {
            StartKex();
        }
    }

    /// <summary>Sends a message now, or holds it back until the running key exchange ends.</summary>
    private void Send(Message message) => SendRaw(message.ToArray());

    // ---- Key exchange ----

    /// <summary>
    /// The host key algorithms, those of the keys known for the host first, so that the server presents one that can be
    /// checked; and certificates before all when an authority is trusted for it, as OpenSSH does.
    /// </summary>
    private NameList GetHostKeyAlgorithms()
    {
        IEnumerable<string> algorithms = Config.HostKeyAlgorithms ?? Config.Algorithms.SignatureAlgorithms;
        if (Config.HostKeyPolicy.Lookup is not { } lookup)
        {
            return NameList.Create(algorithms);
        }

        var types = lookup.KnownHosts.KeyTypes(lookup.Name);
        algorithms = algorithms.OrderByDescending(name => types.Contains(NegotiatedAlgorithms.KeyTypeOf(name))).ToList();
        if (lookup.KnownHosts.HasAuthority(lookup.Name))
        {
            algorithms = algorithms.Any(IsCertificate)
                ? algorithms.OrderByDescending(IsCertificate)
                : Config.Algorithms.CertificateAlgorithms.Concat(algorithms);
        }

        return NameList.Create(algorithms);

        static bool IsCertificate(string name) => name.EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal);
    }

    private void StartKex()
    {
        // The markers are only sent in the first key exchange.
        var kexInit = NegotiatedAlgorithms.CreateKexInit(
            Config.Algorithms,
            Config.Compression,
            GetHostKeyAlgorithms(),
            _isInitialKexDone ? [] : [KexPseudoAlgorithm.ExtInfoClient, KexPseudoAlgorithm.StrictClient]);
        var payload = kexInit.ToArray();
        _packets.Send(payload, _output);
        _kex = new Kex.AwaitKexInit(kexInit, payload);
        _bytesSinceKex = 0;
    }

    private void HandleKex(Message message, byte[] payload)
    {
        if (_kex is null && message is KexInit)
        {
            // The server starts a key exchange: answer with ours.
            StartKex();
        }

        switch (_kex, message)
        {
            case (Kex.AwaitKexInit state, KexInit server):
                HandleKexInit(state, server, payload);
                break;
            case (Kex.AwaitReply { SkipNext: true } state, RawMessage { IsKexMethod: true }):
                state.SkipNext = false;
                break;
            case (Kex.AwaitReply state, RawMessage { IsKexMethod: true }):
                HandleKexReply(state, payload);
                break;
            case (Kex.AwaitNewKeys state, NewKeys):
                HandleNewKeys(state);
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected key exchange message {message.Number}");
        }
    }

    private void HandleKexInit(Kex.AwaitKexInit state, KexInit server, byte[] payload)
    {
        var client = state.Ours;
        var negotiated = NegotiatedAlgorithms.Negotiate(client, server, Config.Algorithms, server);
        if (!_isInitialKexDone)
        {
            _isStrictKex = server.KexAlgorithms.Contains(KexPseudoAlgorithm.StrictServer);
            if (_isStrictKex && _peerKexInitSequence != 0)
            {
                throw SshConnectionException.Protocol("strict key exchange: KEXINIT was not the first packet");
            }
        }

        var exchange = negotiated.Kex.CreateClient();
        _kex = new Kex.AwaitReply(state.Payload, payload, negotiated, exchange)
        {
            SkipNext = NegotiatedAlgorithms.IsWrongGuess(server, client),
        };
        _packets.Send(exchange.GetFirstMessage(), _output);
    }

    private void HandleKexReply(Kex.AwaitReply state, byte[] payload)
    {
        if (state.Client.GetNextMessage(payload) is { } next)
        {
            _packets.Send(next, _output);
            return;
        }

        var transcript = new KexTranscript(
            Encoding.UTF8.GetBytes(_identification.ToLine()),
            Encoding.UTF8.GetBytes(ServerIdentification!),
            state.Ours,
            state.Theirs);
        HostKey key;
        KexOutput output;
        using (state.Client)
        {
            (key, output) = state.Client.Finish(
                transcript, payload, state.Negotiated.HostKeyAlgorithm, Config.Algorithms);
        }

        _kex = new Kex.AwaitDecision(state.Negotiated, key, output);
        if (HostKey is not null)
        {
            // A later key exchange must not change the server's identity.
            if (!HostKey.Blob.AsSpan().SequenceEqual(key.Blob))
            {
                throw SshConnectionException.HostKeyRejected(key, null);
            }

            FinishKex();
            return;
        }

        var status = Config.HostKeyPolicy.Lookup is { } lookup ? lookup.KnownHosts.Check(lookup.Name, key) : (KnownHostStatus?)null;
        if (Config.HostKeyPolicy is HostKeyPolicy.Ask)
        {
            _events.Enqueue(new ClientEvent.HostKeyReceived(key, status!.Value));
            return;
        }

        var accepted = Config.HostKeyPolicy switch
        {
            HostKeyPolicy.AcceptAny => true,
            HostKeyPolicy.Fingerprints policy => policy.Accepted.Contains(key.Fingerprint),
            _ => status == KnownHostStatus.Trusted,
        };
        if (!accepted)
        {
            throw SshConnectionException.HostKeyRejected(key, status);
        }

        FinishKex();
    }

    /// <summary>Answers <see cref="ClientEvent.HostKeyReceived"/>: goes on with the connection.</summary>
    public void AcceptHostKey()
    {
        if (_kex is not Kex.AwaitDecision)
        {
            throw new InvalidOperationException("No host key is waiting for a decision.");
        }

        FinishKex();
        ProcessInput();
    }

    /// <summary>
    /// Answers <see cref="ClientEvent.HostKeyReceived"/>: tells the server, and returns the exception that ends the
    /// connection. Write the output, then close the connection.
    /// </summary>
    public SshConnectionException RejectHostKey()
    {
        if (_kex is not Kex.AwaitDecision state)
        {
            throw new InvalidOperationException("No host key is waiting for a decision.");
        }

        _packets.Send(
            new Disconnect(DisconnectReason.HostKeyNotVerifiable, "the host key was refused").ToArray(), _output);
        var status = Config.HostKeyPolicy.Lookup is { } lookup
            ? lookup.KnownHosts.Check(lookup.Name, state.Key)
            : (KnownHostStatus?)null;
        return SshConnectionException.HostKeyRejected(state.Key, status);
    }

    /// <summary>Derives the keys, once the host key is accepted, and starts sending with them.</summary>
    private void FinishKex()
    {
        var state = (Kex.AwaitDecision)_kex!;
        HostKey ??= state.Key;
        SessionId ??= state.Output.ExchangeHash;
        var (outgoing, incoming) = (state.Negotiated.ClientToServer, state.Negotiated.ServerToClient);
        using (state.Output)
        {
            using var sendKeys = SessionKeys.ClientToServer(state.Output, SessionId, outgoing.KeySizes);
            using var receiveKeys = SessionKeys.ServerToClient(state.Output, SessionId, incoming.KeySizes);
            _kex = new Kex.AwaitNewKeys(state.Negotiated, incoming.Cipher.Create(receiveKeys, incoming.Mac));
            _packets.Send(new NewKeys().ToArray(), _output);
            _packets.SetOutgoing(outgoing.Cipher.Create(sendKeys, outgoing.Mac), outgoing.Compression, _isStrictKex);
        }
    }

    private void HandleNewKeys(Kex.AwaitNewKeys state)
    {
        _packets.SetIncoming(state.Incoming, state.Negotiated.ServerToClient.Compression, _isStrictKex);
        Negotiated = state.Negotiated;
        _kex = null;
        var isFirst = !_isInitialKexDone;
        _isInitialKexDone = true;
        foreach (var payload in _deferred.TakeAll())
        {
            Transmit(payload);
        }

        foreach (var id in _channels.Keys.ToArray())
        {
            FlushChannel(id);
        }

        _events.Enqueue(new ClientEvent.KeyExchangeDone());
        if (isFirst)
        {
            _auth = AuthState.AwaitServiceAccept;
            Send(new ServiceRequest(ServiceName.Userauth));
        }
    }

    // ---- Messages ----

    private void HandlePacket(uint sequence, byte[] payload)
    {
        var message = Message.Decode(payload);
        switch (message)
        {
            case Disconnect disconnect:
                throw SshConnectionException.Disconnected(disconnect);
            case Ignore or DebugMessage or Unimplemented:
                // A strict key exchange tolerates nothing but the expected messages until the first NEWKEYS.
                if (!_isInitialKexDone && _isStrictKex)
                {
                    throw SshConnectionException.Protocol("unexpected message during a strict key exchange");
                }

                // Some servers answer the global requests they do not know with this. They answer in order.
                if (message is Unimplemented unimplemented
                    && _globalRequestSequences.TryPeek(out var asked)
                    && asked == unimplemented.SequenceNumber)
                {
                    HandleGlobalResult(false, []);
                }

                return;
            case KexInit:
                _peerKexInitSequence = sequence;
                HandleKex(message, payload);
                return;
            case NewKeys or RawMessage { IsKexMethod: true }:
                HandleKex(message, payload);
                return;
        }

        if (!_isInitialKexDone)
        {
            throw SshConnectionException.Protocol($"message {message.Number} before the first key exchange ended");
        }

        switch (message)
        {
            case ExtInfo extInfo:
                ServerSignatureAlgorithms = extInfo.ServerSigAlgs ?? ServerSignatureAlgorithms;
                break;
            case ServiceAccept:
                HandleServiceAccept();
                break;
            case UserauthBanner banner:
                // They come before the end of the login (RFC 4252 section 5.4), as many as the server likes. An empty one counts
                // too, for what it takes to keep it.
                if (!IsAuthenticated && _bannerRoom >= banner.Text.Length + 64)
                {
                    _bannerRoom -= banner.Text.Length + 64;
                    _events.Enqueue(new ClientEvent.Banner(banner.Text));
                }

                break;
            case UserauthFailure failure:
                HandleAuthFailure(failure);
                break;
            case UserauthSuccess:
                HandleAuthSuccess();
                break;
            case RawMessage { IsUserauthMethod: true }:
                HandleAuthMethod(message.Number, payload);
                break;
            case GlobalRequest { WantReply: false, Request: GlobalRequestKind.Other { Name: HostKeyRotation.ListRequest } list }:
                HandleHostKeys(list.Data);
                break;
            case GlobalRequest request:
                if (request.WantReply)
                {
                    Send(new RequestFailure());
                }

                break;
            case RequestSuccess success:
                HandleGlobalResult(true, success.Data);
                break;
            case RequestFailure:
                HandleGlobalResult(false, []);
                break;
            case RawMessage:
                Send(new Unimplemented(sequence));
                break;
            default:
                HandleChannelMessage(message);
                break;
        }
    }

    // ---- Authentication ----

    private UserauthRequest CreateAuthRequest(AuthMethod method) =>
        new(Config.Credentials.UserName, ServiceName.Connection, method);

    private void HandleServiceAccept()
    {
        if (_auth != AuthState.AwaitServiceAccept)
        {
            throw SshConnectionException.Protocol("unexpected SSH_MSG_SERVICE_ACCEPT");
        }

        // `none` first, to learn which methods the server accepts.
        _auth = AuthState.Pending;
        Send(CreateAuthRequest(new AuthMethod.None()));
    }

    /// <summary>Whether a request is with the server, rather than waiting for the application.</summary>
    private bool IsRequestOutstanding => _auth == AuthState.Pending
        && !_awaitsPassword
        && _awaitedAnswers is null
        && _pendingSignature is null
        && _gssapi != GssapiPhase.AwaitApplication;

    private void HandleAuthFailure(UserauthFailure failure)
    {
        // The server may also end a method while the application answers for it, but not one it was not asked for.
        if (_auth != AuthState.Pending || _awaitsPassword || _pendingSignature is not null)
        {
            throw SshConnectionException.Protocol("unexpected SSH_MSG_USERAUTH_FAILURE");
        }

        _canContinue = failure.CanContinue;
        if (failure.PartialSuccess && _method is { } method && _partialSuccesses < MaxPartialSuccesses)
        {
            StartOver(method);
            TryNextMethod();
        }
        else
        {
            FailMethod();
        }
    }

    /// <summary>
    /// After the server took a method, and wants more: what it refused before may do now, as in OpenSSH.
    /// </summary>
    private void StartOver(AuthMethodKind taken)
    {
        _partialSuccesses++;
        _lastSuccess = taken;
        _gssapi = GssapiPhase.None;
        _awaitedAnswers = null;
        foreach (var (method, attempts) in _attempts.ToArray())
        {
            // Not what the user gave up.
            if (attempts < Abandoned)
            {
                _attempts.Remove(method);
            }
        }

        if (taken == AuthMethodKind.PublicKey)
        {
            _usedKeys.Add(_nextKey);
        }

        _nextKey = 0;
        SkipUsedKeys();
    }

    /// <summary>Past the keys that the server took already: none counts twice.</summary>
    private void SkipUsedKeys()
    {
        while (_usedKeys.Contains(_nextKey))
        {
            _nextKey++;
        }
    }

    /// <summary>Records that the current method failed, and tries the next one.</summary>
    private void FailMethod()
    {
        _gssapi = GssapiPhase.None;
        _awaitedAnswers = null;
        if (_method == AuthMethodKind.PublicKey)
        {
            // Each key is an attempt of its own.
            _nextKey++;
            SkipUsedKeys();
        }
        else if (_method is { } method)
        {
            _attempts[method] = _attempts.GetValueOrDefault(method) + 1;
        }

        TryNextMethod();
    }

    private bool CanTry(AuthMethodKind method)
    {
        var credentials = Config.Credentials;
        var attempts = _attempts.GetValueOrDefault(method);
        return method switch
        {
            AuthMethodKind.PublicKey => _nextKey < credentials.PrivateKeys.Count + credentials.ExternalKeys.Count,
            AuthMethodKind.GssapiWithMic => attempts == 0,
            _ => Config.AskUser ? attempts < Config.MaxPasswordAttempts : attempts == 0 && credentials.Password is not null,
        };
    }

    private void TryNextMethod()
    {
        // The method that the server took last comes after the others: it rarely wants the same one twice.
        _method = Config.AuthMethods
            .Where(method => _canContinue.Contains(method.GetName()) && CanTry(method))
            .OrderBy(method => method == _lastSuccess)
            .Select(method => (AuthMethodKind?)method)
            .FirstOrDefault();

        _infoRequests = 0;
        switch (_method)
        {
            case AuthMethodKind.PublicKey:
                SendPublicKeyRequest();
                break;
            case AuthMethodKind.Password:
                var attempt = _attempts.GetValueOrDefault(AuthMethodKind.Password) + 1;
                if (Config.Credentials.Password is { } password && attempt == 1)
                {
                    Send(CreateAuthRequest(new AuthMethod.Password(password)));
                }
                else
                {
                    _awaitsPassword = true;
                    _events.Enqueue(new ClientEvent.PasswordRequest(attempt));
                }

                break;
            case AuthMethodKind.KeyboardInteractive:
                Send(CreateAuthRequest(new AuthMethod.KeyboardInteractive()));
                break;
            case AuthMethodKind.GssapiWithMic:
                _gssapi = GssapiPhase.AwaitResponse;
                Send(CreateAuthRequest(new AuthMethod.GssapiWithMic([AuthMethod.Krb5MechanismOid.ToArray()])));
                break;
            default:
                throw SshConnectionException.AuthenticationFailed(_canContinue);
        }
    }

    /// <summary>
    /// Answers <see cref="ClientEvent.PasswordRequest"/>; null gives the method up, and goes on with the next one, or fails
    /// when there is none.
    /// </summary>
    public void ProvidePassword(string? password)
    {
        if (!_awaitsPassword)
        {
            throw new InvalidOperationException("No password was asked for.");
        }

        _awaitsPassword = false;
        if (password is null)
        {
            _attempts[AuthMethodKind.Password] = Abandoned;
            TryNextMethod();
            return;
        }

        Send(CreateAuthRequest(new AuthMethod.Password(password)));
    }

    /// <summary>
    /// Answers <see cref="ClientEvent.PromptRequest"/>, with one answer per prompt; null gives the method up, and goes on
    /// with the next one, or fails when there is none. Ignored when the server ended the method in the meantime.
    /// </summary>
    public void AnswerPrompts(IReadOnlyList<string>? answers)
    {
        if (_awaitedAnswers is not { } count)
        {
            return;
        }

        if (answers is not null && answers.Count != count)
        {
            throw new ArgumentException($"{count} answers are expected.", nameof(answers));
        }

        _awaitedAnswers = null;
        if (answers is null)
        {
            // A new request abandons the method (RFC 4252 section 5).
            _attempts[AuthMethodKind.KeyboardInteractive] = Abandoned;
            TryNextMethod();
            return;
        }

        Send(new UserauthInfoResponse(answers));
    }

    /// <summary>
    /// Sends a signed request with the current key right away, without asking first whether the server would accept it; for
    /// an external key, asks for the signature.
    /// </summary>
    private void SendPublicKeyRequest()
    {
        var credentials = Config.Credentials;
        if (_nextKey >= credentials.PrivateKeys.Count)
        {
            RequestSignature(credentials.ExternalKeys[_nextKey - credentials.PrivateKeys.Count]);
            return;
        }

        var key = credentials.PrivateKeys[_nextKey];
        var algorithm = key.SignatureAlgorithm(ServerSignatureAlgorithms, Config.Algorithms);

        // With a certificate, the request names its algorithm, but the signature itself keeps the plain one.
        var method = new AuthMethod.PublicKey(key.AuthenticationAlgorithm(algorithm), key.AuthenticationBlob);
        var signature = key.Sign(algorithm, CreateAuthRequest(method).SignedData(SessionId), Config.Algorithms);
        Send(CreateAuthRequest(method with { Signature = signature }));
    }

    private void RequestSignature(byte[] publicKey)
    {
        string type;
        try
        {
            var reader = new WireReader(publicKey);
            type = reader.ReadSshString();
        }
        catch (WireFormatException e)
        {
            throw SshConnectionException.Protocol("invalid external key", e);
        }

        const string OpenSsh = "@openssh.com";
        var isCertificate = type.EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal);
        if (isCertificate)
        {
            // A security key's certificate, `sk-ssh-ed25519-cert-v01@openssh.com`, is for `sk-ssh-ed25519@openssh.com`.
            type = type[..^KeyType.CertificateSuffix.Length];
            type = type.StartsWith("sk-", StringComparison.Ordinal) ? type + OpenSsh : type;
        }

        var algorithm = type;
        if (type == KeyType.Rsa.Name)
        {
            var names = (Config.Algorithms.FindKeyType(type) ?? KeyType.Rsa).SignatureAlgorithms;
            algorithm = names.FirstOrDefault(name => ServerSignatureAlgorithms?.Contains(name) == true) ?? names[^1];
        }

        var plain = algorithm.EndsWith(OpenSsh, StringComparison.Ordinal) ? algorithm[..^OpenSsh.Length] : algorithm;
        _pendingSignature = CreateAuthRequest(
            new AuthMethod.PublicKey(isCertificate ? plain + KeyType.CertificateSuffix : algorithm, publicKey));
        _events.Enqueue(new ClientEvent.SignRequest(publicKey, algorithm, _pendingSignature.SignedData(SessionId)));
    }

    /// <summary>
    /// Answers <see cref="ClientEvent.SignRequest"/> with the signature blob (the algorithm, then the signature, as an agent
    /// returns it).
    /// </summary>
    public void ProvideSignature(byte[] signature)
    {
        var request = TakePendingSignature();
        Send(request with { Method = (AuthMethod.PublicKey)request.Method with { Signature = signature } });
    }

    /// <summary>Answers <see cref="ClientEvent.SignRequest"/> when the key cannot sign: goes on with the next one.</summary>
    public void SignatureFailed()
    {
        TakePendingSignature();
        FailMethod();
    }

    private UserauthRequest TakePendingSignature()
    {
        var request = _pendingSignature ?? throw new InvalidOperationException("No signature was asked for.");
        _pendingSignature = null;
        return request;
    }

    private void HandleAuthSuccess()
    {
        if (!IsRequestOutstanding)
        {
            throw SshConnectionException.Protocol("unexpected SSH_MSG_USERAUTH_SUCCESS");
        }

        _auth = AuthState.Done;
        _gssapi = GssapiPhase.None;
        _packets.SetAuthenticated();
        _events.Enqueue(new ClientEvent.Authenticated());
    }

    private void HandleAuthMethod(byte number, byte[] payload)
    {
        if (!IsRequestOutstanding)
        {
            throw SshConnectionException.Protocol($"unexpected user authentication message {number}");
        }

        switch (_method)
        {
            case AuthMethodKind.KeyboardInteractive:
                HandleInfoRequest(UserauthInfoRequest.Decode(payload));
                break;
            case AuthMethodKind.Password:
                // The password expired. Changing it is not supported: use another method.
                _attempts[AuthMethodKind.Password] = Abandoned;
                FailMethod();
                break;
            case AuthMethodKind.GssapiWithMic:
                HandleGssapi(number, payload);
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected user authentication message {number}");
        }
    }

    private void HandleInfoRequest(UserauthInfoRequest request)
    {
        if (_infoRequests >= MaxInfoRequests)
        {
            // Give the method up, not the login: a new request abandons it (RFC 4252 section 5).
            _attempts[AuthMethodKind.KeyboardInteractive] = Abandoned;
            FailMethod();
            return;
        }

        _infoRequests++;
        if (Config.AskUser)
        {
            _awaitedAnswers = request.Prompts.Count;
            _events.Enqueue(new ClientEvent.PromptRequest(request.Name, request.Instruction, request.Prompts));
            return;
        }

        var credentials = Config.Credentials;
        Send(new UserauthInfoResponse(
            [.. request.Prompts.Select(prompt => prompt.Echo ? credentials.UserName : credentials.Password ?? "")]));
    }

    private void HandleGssapi(byte number, byte[] payload)
    {
        switch (number, _gssapi)
        {
            case (MessageNumber.UserauthGssapiResponse, GssapiPhase.AwaitResponse):
                if (!UserauthGssapiResponse.Decode(payload).Mechanism.AsSpan().SequenceEqual(AuthMethod.Krb5MechanismOid))
                {
                    throw SshConnectionException.Protocol("the server chose a GSS-API mechanism that was not offered");
                }

                _gssapi = GssapiPhase.AwaitApplication;
                _events.Enqueue(new ClientEvent.GssapiStep([]));
                break;
            case (MessageNumber.UserauthGssapiToken, GssapiPhase.AwaitServerToken):
                var token = UserauthGssapiToken.Decode(payload).Token;
                _gssapi = GssapiPhase.AwaitApplication;
                _events.Enqueue(new ClientEvent.GssapiStep(token));
                break;
            case (MessageNumber.UserauthGssapiError or MessageNumber.UserauthGssapiErrtok, _):
                // Diagnostics: the failure that follows ends the method.
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected gssapi-with-mic message {number}");
        }
    }

    /// <summary>What to sign once the Kerberos context is complete (RFC 4462 section 3.5).</summary>
    public byte[] GetGssapiMicData() => UserauthGssapiMic.DataToSign(
        SessionId ?? throw new InvalidOperationException("There is no session yet."),
        Config.Credentials.UserName,
        ServiceName.Connection);

    /// <summary>Answers <see cref="ClientEvent.GssapiStep"/>.</summary>
    /// <param name="token">The output of the step, sent unless empty.</param>
    /// <param name="mic">
    /// The signature of <see cref="GetGssapiMicData"/> once the context is complete; null while it needs another token.
    /// </param>
    public void GssapiStep(byte[] token, byte[]? mic)
    {
        if (_gssapi != GssapiPhase.AwaitApplication)
        {
            // The server ended the method in the meantime.
            return;
        }

        if (token.Length != 0)
        {
            Send(new UserauthGssapiToken(token));
        }

        _gssapi = mic is null ? GssapiPhase.AwaitServerToken : GssapiPhase.MicSent;
        if (mic is not null)
        {
            Send(new UserauthGssapiMic(mic));
        }
    }

    /// <summary>Answers <see cref="ClientEvent.GssapiStep"/> when the context failed: goes on with the next method.</summary>
    public void GssapiFailed()
    {
        // A new request abandons the method (RFC 4462 section 3.3).
        if (_gssapi == GssapiPhase.AwaitApplication)
        {
            FailMethod();
        }
    }

    // ---- Global requests ----

    /// <summary>
    /// Sends a global request (RFC 4254 section 4), such as a remote forwarding. With <paramref name="wantReply"/>,
    /// <see cref="ClientEvent.GlobalRequestResult"/> follows.
    /// </summary>
    public void SendGlobalRequest(GlobalRequestKind request, bool wantReply)
    {
        EnsureAuthenticated();
        var isForward = request is GlobalRequestKind.TcpipForward or GlobalRequestKind.StreamlocalForward;
        if (wantReply)
        {
            _pendingGlobal.AddLast(new PendingGlobal { Forward = isForward ? request : null });
        }
        else if (isForward)
        {
            // No answer will tell: the server may open its channels from now on.
            AddForward(request, 0);
        }

        switch (request)
        {
            case GlobalRequestKind.CancelTcpipForward cancel:
                // One of them: another address may be forwarded on the same port.
                if (!_forwardedPorts.Remove(cancel.Port))
                {
                    CancelPending(forward => forward is GlobalRequestKind.TcpipForward f && f.Port == cancel.Port);
                }

                break;
            case GlobalRequestKind.CancelStreamlocalForward cancel:
                _forwardedSockets.Remove(cancel.SocketPath);
                CancelPending(forward => forward is GlobalRequestKind.StreamlocalForward f && f.SocketPath == cancel.SocketPath);
                break;
        }

        Send(new GlobalRequest(wantReply, request));

        // A forwarding cancelled before its answer would otherwise allow its channels.
        void CancelPending(Predicate<GlobalRequestKind> isCancelled)
        {
            var pending = _pendingGlobal.FirstOrDefault(p => p.Forward is not null && isCancelled(p.Forward));
            if (pending is not null)
            {
                pending.Forward = null;
            }
        }
    }

    private void AddForward(GlobalRequestKind forward, uint boundPort)
    {
        if (forward is GlobalRequestKind.TcpipForward tcpip)
        {
            _forwardedPorts.Add(tcpip.Port == 0 ? boundPort : tcpip.Port);
        }
        else if (forward is GlobalRequestKind.StreamlocalForward streamlocal)
        {
            _forwardedSockets.Add(streamlocal.SocketPath);
        }
    }

    private void HandleGlobalResult(bool success, byte[] data)
    {
        if (_pendingGlobal.First is not { } first)
        {
            throw SshConnectionException.Protocol("global request answer without a request");
        }

        _pendingGlobal.RemoveFirst();
        _globalRequestSequences.TryDequeue(out _);
        var pending = first.Value;
        if (pending.KeysToProve is not null)
        {
            if (success)
            {
                CheckHostKeyProofs(pending.KeysToProve, data);
            }

            return;
        }

        if (success && pending.Forward is not null)
        {
            AddForward(pending.Forward, data.Length >= sizeof(uint) ? new RequestSuccess(data).ReadBoundPort() : 0);
        }

        _events.Enqueue(new ClientEvent.GlobalRequestResult(success, data));
    }

    /// <summary>
    /// The server's list of host keys: those besides the key exchange's are sent for proof. A list that does not parse is
    /// ignored, like certificates and keys of unknown types.
    /// </summary>
    private void HandleHostKeys(byte[] data)
    {
        if (!Config.UpdateHostKeys || _wereHostKeysSeen || !IsAuthenticated)
        {
            return;
        }

        _wereHostKeysSeen = true;
        List<byte[]> blobs;
        try
        {
            blobs = HostKeyRotation.DecodeStrings(data);
        }
        catch (WireFormatException)
        {
            return;
        }

        var known = HostKey!.PublicKeyBlob;
        var toProve = new List<HostKey>();
        foreach (var blob in blobs)
        {
            if (blob.AsSpan().SequenceEqual(known) || toProve.Any(key => key.Blob.AsSpan().SequenceEqual(blob)))
            {
                continue;
            }

            try
            {
                var key = HostKey.Parse(blob, Config.Algorithms);
                if (key.Certificate is null)
                {
                    toProve.Add(key);
                }
            }
            catch (WireFormatException)
            {
                // Left out.
            }
        }

        if (toProve.Count == 0)
        {
            _events.Enqueue(new ClientEvent.HostKeys([known]));
            return;
        }

        _pendingGlobal.AddLast(new PendingGlobal { KeysToProve = toProve });
        Send(new GlobalRequest(
            true,
            new GlobalRequestKind.Other(
                HostKeyRotation.ProveRequest, HostKeyRotation.EncodeStrings(toProve.Select(key => key.Blob)))));
    }

    /// <summary>One signature per key, in order: any that fails discards the whole list, as OpenSSH does.</summary>
    private void CheckHostKeyProofs(List<HostKey> toProve, byte[] data)
    {
        try
        {
            var signatures = HostKeyRotation.DecodeStrings(data);
            if (signatures.Count != toProve.Count)
            {
                return;
            }

            foreach (var (key, signature) in toProve.Zip(signatures))
            {
                HostKeyRotation.VerifyProof(key, SessionId!, signature);
            }
        }
        catch (WireFormatException)
        {
            return;
        }

        _events.Enqueue(new ClientEvent.HostKeys([HostKey!.PublicKeyBlob, .. toProve.Select(key => key.Blob)]));
    }

    // ---- Channels ----

    /// <summary>
    /// Opens a channel: <see cref="ClientEvent.ChannelOpened"/> or <see cref="ClientEvent.ChannelOpenFailed"/> follows.
    /// </summary>
    public ChannelId OpenChannel(ChannelType type)
    {
        EnsureAuthenticated();
        var id = NewChannelId();
        _channels.Add(id, new Channel());
        Send(new ChannelOpen(type, id, LocalWindow, LocalMaxPacket));
        return new ChannelId(id);
    }

    /// <summary>
    /// Sends a channel request, such as a program to run. With <paramref name="wantReply"/>,
    /// <see cref="ClientEvent.ChannelRequestResult"/> follows.
    /// </summary>
    public void SendChannelRequest(ChannelId id, ChannelRequestKind request, bool wantReply)
    {
        var channel = GetUsableChannel(id);
        if (wantReply)
        {
            channel.OutstandingRequests++;
        }

        _isX11Forwarded |= request is ChannelRequestKind.X11;
        _isAgentForwarded |= request.Name == ChannelRequestKind.AuthAgentName;
        Send(new ChannelRequest(channel.RemoteId, wantReply, request));
    }

    /// <summary>Queues data, which goes out as the server's window allows.</summary>
    public void SendData(ChannelId id, ReadOnlySpan<byte> data)
    {
        var channel = GetUsableChannel(id);
        if (channel.IsEofRequested)
        {
            throw new InvalidOperationException("The end of the data was already sent on the channel.");
        }

        channel.Pending.Append(data);
        FlushChannel(id.Number);
    }

    /// <summary>Tells the server that no more data comes, once what is queued is out.</summary>
    public void SendEof(ChannelId id)
    {
        GetUsableChannel(id).IsEofRequested = true;
        FlushChannel(id.Number);
    }

    /// <summary>
    /// Closes the channel once the queued data is out: nothing more can be sent on it.
    /// <see cref="ClientEvent.ChannelClosed"/> follows when the server closes it too.
    /// </summary>
    /// <remarks>
    /// The server's window is not opened again. If the server fills it before it takes the queued data, the channel is
    /// closed without the rest.
    /// </remarks>
    public void CloseChannel(ChannelId id)
    {
        GetUsableChannel(id).IsCloseRequested = true;
        FlushChannel(id.Number);
    }

    /// <summary>
    /// With <see cref="ClientConfig.AutoWindowAdjust"/> off, reports data of any kind that the application has taken, so
    /// that the server may send more. A closed channel is ignored.
    /// </summary>
    public void Consume(ChannelId id, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (_channels.TryGetValue(id.Number, out var channel))
        {
            Credit(channel, (uint)count);
        }
    }

    /// <summary>Whether the channel is open and not closed by either side.</summary>
    public bool IsOpen(ChannelId id) =>
        _channels.TryGetValue(id.Number, out var channel) && channel is { IsOpen: true, IsCloseRequested: false };

    /// <summary>The bytes queued on a channel, waiting for the server's window.</summary>
    public int GetPendingLength(ChannelId id) =>
        _channels.TryGetValue(id.Number, out var channel) ? channel.Pending.Length : 0;

    /// <summary>Whether something is queued until the server does its part: opens a window, or ends a key exchange.</summary>
    public bool AwaitsServer =>
        _kex is not null || _channels.Values.Any(channel => !channel.IsCloseSent && channel.Pending.Length != 0);

    private void EnsureAuthenticated()
    {
        if (!IsAuthenticated)
        {
            throw new InvalidOperationException("The user is not authenticated.");
        }
    }

    /// <summary>
    /// A free number. They go up and are not reused: a late call for a closed channel must not reach a newer one.
    /// </summary>
    private uint NewChannelId()
    {
        while (_channels.ContainsKey(_nextChannel))
        {
            _nextChannel = unchecked(_nextChannel + 1);
        }

        var id = _nextChannel;
        _nextChannel = unchecked(_nextChannel + 1);
        return id;
    }

    /// <summary>The channel of a call of the application.</summary>
    private Channel GetUsableChannel(ChannelId id) => IsOpen(id)
        ? _channels[id.Number]
        : throw new InvalidOperationException($"The {id} is not open.");

    /// <summary>The channel of a message from the server.</summary>
    private Channel GetOpenChannel(uint id) => GetChannel(id) is { IsOpen: true } channel
        ? channel
        : throw SshConnectionException.Protocol($"channel {id} is not open");

    private Channel GetChannel(uint id) => _channels.TryGetValue(id, out var channel)
        ? channel
        : throw SshConnectionException.Protocol($"unknown channel {id}");

    private void HandleChannelMessage(Message message)
    {
        switch (message)
        {
            case ChannelOpen open:
                HandleChannelOpen(open);
                break;
            case ChannelOpenConfirmation m:
                var confirmed = GetChannel(m.RecipientChannel);
                if (confirmed.IsOpen)
                {
                    throw SshConnectionException.Protocol($"channel {m.RecipientChannel} confirmed twice");
                }

                confirmed.Open(m.SenderChannel, m.InitialWindowSize, m.MaximumPacketSize);
                _events.Enqueue(new ClientEvent.ChannelOpened(new ChannelId(m.RecipientChannel)));
                break;
            case ChannelOpenFailure m:
                if (GetChannel(m.RecipientChannel).IsOpen)
                {
                    throw SshConnectionException.Protocol($"channel {m.RecipientChannel} refused after its confirmation");
                }

                _channels.Remove(m.RecipientChannel);
                _events.Enqueue(new ClientEvent.ChannelOpenFailed(
                    new ChannelId(m.RecipientChannel), m.ReasonCode, m.Description));
                break;
            case ChannelWindowAdjust m:
                var adjusted = GetOpenChannel(m.RecipientChannel);
                adjusted.RemoteWindow = (uint)Math.Min(uint.MaxValue, (ulong)adjusted.RemoteWindow + m.BytesToAdd);
                FlushChannel(m.RecipientChannel);
                break;
            case ChannelData m:
                TakeWindow(m.RecipientChannel, m.Data.Length);

                // Without data it takes no window: nothing would limit what waits for the application.
                if (!m.Data.IsEmpty)
                {
                    _events.Enqueue(new ClientEvent.ChannelData(new ChannelId(m.RecipientChannel), m.Data));
                }

                break;
            case ChannelExtendedData m:
                TakeWindow(m.RecipientChannel, m.Data.Length);
                if (!m.Data.IsEmpty)
                {
                    _events.Enqueue(
                        new ClientEvent.ChannelExtendedData(new ChannelId(m.RecipientChannel), m.DataTypeCode, m.Data));
                }

                break;
            case ChannelEof m:
                var ended = GetOpenChannel(m.RecipientChannel);
                if (!ended.IsEofReceived)
                {
                    ended.IsEofReceived = true;
                    _events.Enqueue(new ClientEvent.ChannelEof(new ChannelId(m.RecipientChannel)));
                }

                break;
            case ChannelClose m:
                var closed = GetOpenChannel(m.RecipientChannel);
                if (!closed.IsCloseSent)
                {
                    closed.IsCloseSent = true;
                    Send(new ChannelClose(closed.RemoteId));
                }

                _channels.Remove(m.RecipientChannel);
                _events.Enqueue(new ClientEvent.ChannelClosed(new ChannelId(m.RecipientChannel)));
                break;
            case ChannelRequest m:
                HandleChannelRequest(m);
                break;
            case ChannelSuccess m:
                HandleRequestResult(m.RecipientChannel, true);
                break;
            case ChannelFailure m:
                HandleRequestResult(m.RecipientChannel, false);
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected message {message.Number} from the server");
        }
    }

    private void HandleChannelOpen(ChannelOpen open)
    {
        if (_channels.Count >= Config.MaxChannels)
        {
            Refuse(ChannelOpenFailureReason.ResourceShortage, "too many channels");
            return;
        }

        var refusal = open.Type switch
        {
            ChannelType.ForwardedTcpip type => _forwardedPorts.Contains(type.ConnectedPort)
                ? null
                : "no forwarding was requested for this port",
            ChannelType.ForwardedStreamlocal type => _forwardedSockets.Contains(type.SocketPath)
                ? null
                : "no forwarding was requested for this socket",
            ChannelType.X11 => _isX11Forwarded ? null : "X11 forwarding was not requested",
            ChannelType.Other { Name: AgentChannel } => _isAgentForwarded ? null : "agent forwarding was not requested",
            _ => "channels from the server are not accepted",
        };
        if (refusal is not null)
        {
            Refuse(ChannelOpenFailureReason.AdministrativelyProhibited, refusal);
            return;
        }

        var id = NewChannelId();
        var channel = new Channel();
        channel.Open(open.SenderChannel, open.InitialWindowSize, open.MaximumPacketSize);
        _channels.Add(id, channel);
        Send(new ChannelOpenConfirmation(open.SenderChannel, id, LocalWindow, LocalMaxPacket, []));
        _events.Enqueue(new ClientEvent.ServerChannelOpened(new ChannelId(id), open.Type));

        void Refuse(ChannelOpenFailureReason reason, string description) =>
            Send(new ChannelOpenFailure(open.SenderChannel, reason, description));
    }

    private void HandleChannelRequest(ChannelRequest request)
    {
        var channel = GetOpenChannel(request.RecipientChannel);
        var id = new ChannelId(request.RecipientChannel);
        switch (request.Request)
        {
            // Only the first: they take no window, so nothing would limit what waits for the application.
            case ChannelRequestKind.ExitStatus or ChannelRequestKind.ExitSignal when channel.IsExitReported:
                break;
            case ChannelRequestKind.ExitStatus exit:
                channel.IsExitReported = true;
                _events.Enqueue(new ClientEvent.ExitStatus(id, exit.Status));
                break;
            case ChannelRequestKind.ExitSignal exit:
                channel.IsExitReported = true;
                _events.Enqueue(new ClientEvent.ExitSignal(id, exit.SignalId, exit.CoreDumped, exit.ErrorMessage));
                break;
        }

        // Nothing more goes out on a channel once our CLOSE did (RFC 4254 section 5.3).
        if (request.WantReply && !channel.IsCloseSent)
        {
            Send(new ChannelFailure(channel.RemoteId));
        }
    }

    private void HandleRequestResult(uint id, bool success)
    {
        var channel = GetOpenChannel(id);
        if (channel.OutstandingRequests == 0)
        {
            throw SshConnectionException.Protocol("channel request answer without a request");
        }

        channel.OutstandingRequests--;
        _events.Enqueue(new ClientEvent.ChannelRequestResult(new ChannelId(id), success));
    }

    private void TakeWindow(uint id, int length)
    {
        var channel = GetOpenChannel(id);
        if (length > channel.LocalWindow || length > LocalMaxPacket)
        {
            throw SshConnectionException.Protocol("the server overran the channel window");
        }

        channel.LocalWindow -= (uint)length;
        if (channel.IsCloseRequested)
        {
            // The window is not opened again: once it is full, the server may be waiting for us.
            FlushChannel(id);
        }
        else if (Config.AutoWindowAdjust)
        {
            Credit(channel, (uint)length);
        }
    }

    /// <summary>Opens the server's window again for consumed bytes, in steps of half the window.</summary>
    private void Credit(Channel channel, uint count)
    {
        // Never more than what was received and not credited yet.
        channel.Consumed += Math.Min(count, LocalWindow - channel.LocalWindow - channel.Consumed);
        if (channel.Consumed >= LocalWindow / 2 && channel is { IsOpen: true, IsCloseRequested: false })
        {
            var add = channel.Consumed;
            channel.Consumed = 0;
            channel.LocalWindow += add;
            Send(new ChannelWindowAdjust(channel.RemoteId, add));
        }
    }

    /// <summary>
    /// Sends as much queued data as the window allows, then the requested EOF and CLOSE. During a key exchange the data
    /// stays queued, so that writes keep their backpressure instead of piling up in the deferred messages.
    /// </summary>
    private void FlushChannel(uint id)
    {
        // A data packet can start a key exchange: look before each one.
        while (_kex is null
            && _channels.TryGetValue(id, out var channel)
            && channel is { IsOpen: true, IsCloseSent: false })
        {
            var pending = channel.Pending;
            if (pending.Length == 0 && channel is { IsEofRequested: true, IsEofSent: false })
            {
                channel.IsEofSent = true;
                Send(new ChannelEof(channel.RemoteId));
                continue;
            }

            // A server that filled our window, which nobody empties any more, may never read the rest.
            if (channel.IsCloseRequested && (pending.Length == 0 || channel.LocalWindow == 0))
            {
                channel.IsCloseSent = true;
                pending.Clear();
                Send(new ChannelClose(channel.RemoteId));
                return;
            }

            // Never more than the server's maximum (0 is read as 1, or the channel would stall) nor ours.
            var limit = Math.Min(channel.RemoteWindow, Math.Min(Math.Max(channel.RemoteMaxPacket, 1), LocalMaxPacket));
            var count = (int)Math.Min(limit, (uint)pending.Length);
            if (count == 0)
            {
                return;
            }

            channel.RemoteWindow -= (uint)count;
            _bytesSinceKex += _packets.SendData(channel.RemoteId, null, pending, count, _output);
            RekeyIfDue();
        }
    }

    private abstract class Kex
    {
        /// <summary>Our <c>KEXINIT</c> is sent, the server's is awaited.</summary>
        public sealed class AwaitKexInit(KexInit ours, byte[] payload) : Kex
        {
            public KexInit Ours => ours;

            public byte[] Payload => payload;
        }

        public sealed class AwaitReply(byte[] ours, byte[] theirs, NegotiatedAlgorithms negotiated, KexClient client) : Kex
        {
            public byte[] Ours => ours;

            public byte[] Theirs => theirs;

            public NegotiatedAlgorithms Negotiated => negotiated;

            public KexClient Client => client;

            /// <summary>The next key exchange packet is a wrong guess of the server.</summary>
            public bool SkipNext { get; set; }
        }

        /// <summary>The host key waits for a decision, of the policy or of the application.</summary>
        public sealed class AwaitDecision(NegotiatedAlgorithms negotiated, HostKey key, KexOutput output) : Kex
        {
            public NegotiatedAlgorithms Negotiated => negotiated;

            public HostKey Key => key;

            public KexOutput Output => output;
        }

        public sealed class AwaitNewKeys(NegotiatedAlgorithms negotiated, PacketCipher incoming) : Kex
        {
            public NegotiatedAlgorithms Negotiated => negotiated;

            public PacketCipher Incoming => incoming;
        }
    }

    /// <summary>A global request that waits for its answer.</summary>
    private sealed class PendingGlobal
    {
        /// <summary>The forwarding that a success sets up; null once it is cancelled, and for other requests.</summary>
        public GlobalRequestKind? Forward { get; set; }

        /// <summary>For our own request to prove host keys.</summary>
        public List<HostKey>? KeysToProve { get; init; }
    }

    private sealed class Channel
    {
        public bool IsOpen { get; private set; }

        public uint RemoteId { get; private set; }

        public uint RemoteWindow { get; set; }

        public uint RemoteMaxPacket { get; private set; }

        /// <summary>What the server may still send.</summary>
        public uint LocalWindow { get; set; } = ClientConnector.LocalWindow;

        /// <summary>The bytes the application took, for which the window was not opened again yet.</summary>
        public uint Consumed { get; set; }

        public ByteQueue Pending { get; } = new();

        public bool IsEofRequested { get; set; }

        public bool IsEofSent { get; set; }

        public bool IsEofReceived { get; set; }

        /// <summary>An exit status or signal was reported: a command ends once.</summary>
        public bool IsExitReported { get; set; }

        public bool IsCloseRequested { get; set; }

        public bool IsCloseSent { get; set; }

        public int OutstandingRequests { get; set; }

        public void Open(uint remoteId, uint window, uint maxPacket)
        {
            IsOpen = true;
            RemoteId = remoteId;
            RemoteWindow = window;
            RemoteMaxPacket = maxPacket;
        }
    }
}
