using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>
/// The server side of an SSH connection, without I/O, for test servers and proxies: give it what the client sends with
/// <see cref="Receive"/>, write what <see cref="TakeOutput"/> returns, and handle the events of <see cref="TryGetEvent"/>.
/// Not thread-safe. It fails as <see cref="ClientConnector"/> does.
/// </summary>
/// <remarks>It runs no programs and makes no connections: the application does, on the events.</remarks>
public sealed class ServerConnector : IDisposable
{
    internal const uint LocalWindow = 1 << 20;
    internal const uint LocalMaxPacket = 32 * 1024;

    private const uint FirstForwardPort = 40000;

    /// <summary>The most login requests on a connection, those that never fail included, as in OpenSSH.</summary>
    private const int MaxAuthRequests = 1024;

    /// <summary>
    /// The most login requests held while the application decides on one, whatever <see cref="ServerConfig.MaxAuthTries"/>.
    /// </summary>
    private const int MaxQueuedAuth = 16;

    /// <summary>The certificate extension for forwarding ports and sockets, either way.</summary>
    private const string PermitPortForwarding = "permit-port-forwarding";

    private readonly Identification _identification;
    private readonly NameList _hostKeyAlgorithms;
    private readonly List<UserKey> _hostKeys;
    private readonly List<HostKey> _hostCertificates;
    private readonly ByteQueue _input = new();
    private readonly ByteQueue _output = new();
    private readonly PacketLayer _packets = new();
    private readonly Queue<ServerEvent> _events = new();

    /// <summary>The messages held back while a key exchange runs.</summary>
    private readonly DeferredMessages _deferred = new();

    private readonly SortedDictionary<uint, Channel> _channels = [];

    /// <summary>Proxy mode: the channels being decided on, by the number reserved for them.</summary>
    private readonly Dictionary<uint, ChannelOpen> _pendingOpens = [];

    private readonly List<(string Address, uint Port)> _forwards = [];
    private readonly List<string> _socketForwards = [];

    /// <summary>The requests that the client sent without waiting for the decision under way.</summary>
    private readonly Queue<UserauthRequest> _queuedAuth = new();

    /// <summary>What the certificate of the login permits; null after any other login, which may do everything.</summary>
    private IReadOnlyList<string>? _certificateExtensions;

    private string? _clientIdentification;
    private Kex? _kex;
    private bool _isInitialKexDone;
    private bool _isStrictKex;
    private bool _takesExtInfo;
    private bool _skipsGuess;
    private uint _peerKexInitSequence;
    private long _bytesSinceKex;

    /// <summary>What RSA host keys prove themselves with: OpenSSH's client accepts only the key exchange's algorithm.</summary>
    private string _rsaProofAlgorithm = "rsa-sha2-512";

    /// <summary>
    /// The deferred messages up to <c>SSH_MSG_USERAUTH_SUCCESS</c>, when it waits for a key exchange: delayed compression
    /// starts after them.
    /// </summary>
    private int? _deferredUntilAuthenticated;

    /// <summary>The login being decided on.</summary>
    private (string UserName, string Method)? _pendingAuth;

    /// <summary>The user whose <c>keyboard-interactive</c> prompts were sent, until the answers come.</summary>
    private string? _promptedUser;
    private Gssapi? _gssapi;
    private int _authFailures;
    private int _authRequests;

    /// <summary>Whether this connection counts among <see cref="ServerConfig.LoginSlots"/>.</summary>
    private bool _hasLoginSlot;
    private bool _doesFailureCount;

    private uint _nextForwardPort = FirstForwardPort;
    private uint _nextChannel;

    /// <summary>Starts a connection: the identification and the first <c>KEXINIT</c> are ready to send.</summary>
    /// <exception cref="SshConnectionException">Too many connections are not logged in yet: close this one.</exception>
    public ServerConnector(ServerConfig config)
    {
        Config = config;
        _hostKeys = [config.HostKey, .. config.ExtraHostKeys];
        _hostCertificates = [.. config.HostCertificates.Select(ParseHostCertificate)];
        _hostKeyAlgorithms = GetHostKeyAlgorithms();
        if (_hostKeyAlgorithms.Count == 0 || !NegotiatedAlgorithms.OfferedKex(config.Algorithms).Any())
        {
            throw new ArgumentException("There is no key exchange method or host key algorithm to offer.", nameof(config));
        }

        _identification = new Identification(config.SoftwareVersion);
        _output.Append(_identification.ToArray());
        if (!config.LoginSlots.TryTake())
        {
            throw new SshConnectionException(SshConnectionError.TooManyLogins, "too many connections are not logged in yet");
        }

        _hasLoginSlot = true;
        try
        {
            StartKex();
        }
        catch
        {
            ReleaseLoginSlot();
            throw;
        }
    }

    private enum GssapiPhase
    {
        AwaitToken,
        AwaitStep,
        AwaitMic,
        AwaitVerification,
    }

    public ServerConfig Config { get; }

    public bool HasOutput => _output.Length != 0;

    /// <summary>
    /// The bytes that <see cref="TakeOutput"/> would return. A client may open its windows as far as it likes: hold back what
    /// fills them while much waits here or for the connection.
    /// </summary>
    public int OutputLength => _output.Length;

    public bool IsAuthenticated { get; private set; }

    /// <summary>The exchange hash of the first key exchange.</summary>
    public byte[]? SessionId { get; private set; }

    /// <summary>The algorithms of the last key exchange.</summary>
    public NegotiatedAlgorithms? Negotiated { get; private set; }

    internal long BytesSinceKex => _bytesSinceKex;

    /// <summary>The bytes to write to the client.</summary>
    public byte[] TakeOutput() => _output.Take(_output.Length);

    public bool TryGetEvent([NotNullWhen(true)] out ServerEvent? value) => _events.TryDequeue(out value);

    /// <summary>Processes bytes received from the client.</summary>
    public void Receive(ReadOnlySpan<byte> data)
    {
        _input.Append(data);
        ProcessInput();
    }

    private void ProcessInput()
    {
        if (_clientIdentification is null && !ReadIdentification())
        {
            return;
        }

        // What follows a Kerberos step that the application runs waits: a client sends its last token and its signature
        // together.
        while (_gssapi is not { Phase: GssapiPhase.AwaitStep or GssapiPhase.AwaitVerification }
            && _packets.TryReceive(_input, out var sequence, out var payload))
        {
            if (payload.Length == 0)
            {
                throw SshConnectionException.Protocol("an empty packet");
            }

            if (_kex is null)
            {
                _bytesSinceKex += payload.Length;
            }

            HandlePacket(sequence, payload);
        }

        RekeyIfDue();
    }

    /// <summary>Starts a key exchange, if none is running.</summary>
    public void Rekey()
    {
        if (_kex is null)
        {
            StartKex();
        }
    }

    /// <summary>Sends <c>SSH_MSG_DISCONNECT</c>. Close the connection once the output is written.</summary>
    public void Disconnect(DisconnectReason reason, string description = "")
    {
        // At once, also during a key exchange (RFC 4253 section 7.1): nobody waits for its end.
        _packets.Send(new Disconnect(reason, description).ToArray(), _output);
    }

    /// <summary>Sends a payload as is, for tests: nothing checks it.</summary>
    internal void SendRaw(byte[] payload)
    {
        if (_kex is not null)
        {
            _deferred.Add(payload);
            return;
        }

        _bytesSinceKex += payload.Length;
        _packets.Send(payload, _output);
        RekeyIfDue();
    }

    public void Dispose()
    {
        ReleaseLoginSlot();
        _packets.Dispose();
        (_kex as Kex.AwaitNewKeys)?.Incoming.Dispose();
        _kex = null;
    }

    private void ReleaseLoginSlot()
    {
        if (_hasLoginSlot)
        {
            _hasLoginSlot = false;
            Config.LoginSlots.Release();
        }
    }

    private void Send(Message message) => SendRaw(message.ToArray());

    private void RekeyIfDue()
    {
        // As OpenSSH does, only after the login.
        if ((_bytesSinceKex >= Config.RekeyAfterBytes || _packets.AreKeysWorn) && IsAuthenticated && _kex is null)
        {
            StartKex();
        }
    }

    private bool ReadIdentification()
    {
        if (!Identification.TryReadLine(_input.Span, out var identification, out var consumed))
        {
            return false;
        }

        // Only a server may send other lines first (RFC 4253 section 4.2).
        if (identification is null)
        {
            throw SshConnectionException.Protocol("the client's first line is no identification");
        }

        if (identification.ProtoVersion != "2.0")
        {
            throw SshConnectionException.Protocol("the client does not speak SSH 2.0");
        }

        _input.Consume(consumed);
        _clientIdentification = identification.ToLine();
        return true;
    }

    // ---- Key exchange ----

    private HostKey ParseHostCertificate(byte[] blob)
    {
        try
        {
            var key = HostKey.Parse(blob, Config.Algorithms);
            if (key.Certificate is { IsHost: true } && FindHostKey(key.PublicKeyBlob) is not null)
            {
                return key;
            }
        }
        catch (WireFormatException e)
        {
            throw new ArgumentException("A host certificate is invalid.", nameof(blob), e);
        }

        throw new ArgumentException("A host certificate is not one of the host keys.", nameof(blob));
    }

    private UserKey? FindHostKey(byte[] blob) => _hostKeys.Find(key => key.PublicKeyBlob.AsSpan().SequenceEqual(blob));

    /// <summary>The algorithms of the host certificates, then those that the host keys sign with.</summary>
    private NameList GetHostKeyAlgorithms()
    {
        var certified = _hostCertificates.SelectMany(key => key.KeyType.SignatureAlgorithms).ToHashSet();
        var signed = _hostKeys.SelectMany(key => key.SignatureAlgorithms(Config.Algorithms)).ToHashSet();
        return NameList.Create(
            Config.Algorithms.SignatureAlgorithms.Where(certified.Contains).Select(name => name + KeyType.CertificateSuffix)
                .Concat((Config.HostKeyAlgorithms ?? Config.Algorithms.SignatureAlgorithms).Where(signed.Contains)));
    }

    /// <summary>The blob to send for an algorithm, the key that signs, and the algorithm of the signature.</summary>
    private (byte[] Blob, UserKey Signer, string Algorithm) SelectHostKey(string algorithm)
    {
        if (algorithm.EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal))
        {
            var plain = algorithm[..^KeyType.CertificateSuffix.Length];
            var certificate = _hostCertificates.First(key => key.KeyType.SignatureAlgorithms.Contains(plain));
            return (certificate.Blob, FindHostKey(certificate.PublicKeyBlob)!, plain);
        }

        var signer = _hostKeys.First(key => key.SignatureAlgorithms(Config.Algorithms).Contains(algorithm));
        return (signer.PublicKeyBlob, signer, algorithm);
    }

    private void StartKex()
    {
        var kexInit = NegotiatedAlgorithms.CreateKexInit(
            Config.Algorithms,
            Config.Compression,
            _hostKeyAlgorithms,
            _isInitialKexDone ? [] : [KexPseudoAlgorithm.StrictServer]);
        var payload = kexInit.ToArray();
        _packets.Send(payload, _output);
        _kex = new Kex.AwaitKexInit(kexInit, payload);
        _bytesSinceKex = 0;
    }

    private void HandleKex(Message message, byte[] payload)
    {
        if (_kex is null && message is KexInit)
        {
            // The client starts a key exchange: answer with ours.
            StartKex();
        }

        switch (_kex, message)
        {
            case (Kex.AwaitKexInit state, KexInit client):
                HandleKexInit(state, client, payload);
                break;
            case (Kex.AwaitInit state, RawMessage { IsKexMethod: true }):
                HandleKexMethod(state, payload);
                break;
            case (Kex.AwaitNewKeys state, NewKeys):
                HandleNewKeys(state);
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected message {message.Number} during the key exchange");
        }
    }

    private void HandleKexInit(Kex.AwaitKexInit state, KexInit client, byte[] payload)
    {
        var negotiated = NegotiatedAlgorithms.Negotiate(client, state.Ours, Config.Algorithms, client);
        _skipsGuess = NegotiatedAlgorithms.IsWrongGuess(client, state.Ours);
        if (!_isInitialKexDone)
        {
            _isStrictKex = client.KexAlgorithms.Contains(KexPseudoAlgorithm.StrictClient);
            _takesExtInfo = client.KexAlgorithms.Contains(KexPseudoAlgorithm.ExtInfoClient);
            if (_isStrictKex && _peerKexInitSequence != 0)
            {
                throw SshConnectionException.Protocol("strict key exchange: KEXINIT was not the first packet");
            }
        }

        _kex = new Kex.AwaitInit(state.Payload, payload, negotiated);
    }

    private void HandleKexMethod(Kex.AwaitInit state, byte[] payload)
    {
        var transcript = new KexTranscript(
            Encoding.UTF8.GetBytes(_clientIdentification!),
            Encoding.UTF8.GetBytes(_identification.ToLine()),
            state.Theirs,
            state.Ours);
        var negotiated = state.Negotiated;
        var (blob, signer, algorithm) = SelectHostKey(negotiated.HostKeyAlgorithm);
        var (reply, output) = state.Exchange.Answer(
            transcript, payload, blob, hash => signer.Sign(algorithm, hash, Config.Algorithms));
        if (output is null)
        {
            _packets.Send(reply, _output);
            return;
        }

        using (output)
        {
            _rsaProofAlgorithm = algorithm == "rsa-sha2-256" ? algorithm : "rsa-sha2-512";
            SessionId ??= output.ExchangeHash;
            var (incoming, outgoing) = (negotiated.ClientToServer, negotiated.ServerToClient);
            using var receiveKeys = SessionKeys.ClientToServer(output, SessionId, incoming.KeySizes);
            using var sendKeys = SessionKeys.ServerToClient(output, SessionId, outgoing.KeySizes);
            _kex = new Kex.AwaitNewKeys(negotiated, incoming.Cipher.Create(receiveKeys, incoming.Mac));
            _packets.Send(reply, _output);
            _packets.Send(new NewKeys().ToArray(), _output);
            _packets.SetOutgoing(outgoing.Cipher.Create(sendKeys, outgoing.Mac), outgoing.Compression, _isStrictKex);
        }

        // Right after the first NEWKEYS (RFC 8308 section 2.4). Without `server-sig-algs` a client cannot know that an RSA
        // key may sign with SHA-2, and OpenSSH then skips it.
        if (!_isInitialKexDone && _takesExtInfo)
        {
            var extension = Extension.WithNameList(Extension.ServerSigAlgs, Config.Algorithms.SignatureAlgorithms);
            _packets.Send(new ExtInfo([extension]).ToArray(), _output);
        }
    }

    private void HandleNewKeys(Kex.AwaitNewKeys state)
    {
        _packets.SetIncoming(state.Incoming, state.Negotiated.ClientToServer.Compression, _isStrictKex);
        Negotiated = state.Negotiated;
        _kex = null;
        _isInitialKexDone = true;
        var authenticatedAfter = _deferredUntilAuthenticated;
        _deferredUntilAuthenticated = null;
        var deferred = _deferred.TakeAll();
        for (var i = 0; i < deferred.Length; i++)
        {
            _bytesSinceKex += deferred[i].Length;
            _packets.Send(deferred[i], _output);
            if (authenticatedAfter == i + 1)
            {
                _packets.SetAuthenticated();
            }
        }

        foreach (var id in _channels.Keys.ToArray())
        {
            FlushChannel(id);
        }

        _events.Enqueue(new ServerEvent.KeyExchangeDone());
    }

    // ---- Messages ----

    private void HandlePacket(uint sequence, byte[] payload)
    {
        var message = Message.Decode(payload);
        switch (message)
        {
            case KexInit:
                _peerKexInitSequence = sequence;
                HandleKex(message, payload);
                return;
            case RawMessage { IsKexMethod: true } when _skipsGuess:
                _skipsGuess = false;
                return;
            case NewKeys or RawMessage { IsKexMethod: true }:
                HandleKex(message, payload);
                return;
            case Disconnect disconnect:
                throw SshConnectionException.Disconnected(disconnect);
            case Ignore or DebugMessage or Unimplemented:
                // A strict key exchange tolerates nothing but the expected messages until the first NEWKEYS.
                if (!_isInitialKexDone && _isStrictKex)
                {
                    throw SshConnectionException.Protocol("unexpected message during a strict key exchange");
                }

                return;
        }

        if (!_isInitialKexDone)
        {
            throw SshConnectionException.Protocol("a message before the key exchange");
        }

        switch (message)
        {
            case ServiceRequest request:
                if (request.Name != ServiceName.Userauth || IsAuthenticated)
                {
                    throw SshConnectionException.Protocol($"service `{request.Name}` refused");
                }

                Send(new ServiceAccept(request.Name));
                break;
            case UserauthRequest request:
                HandleAuthRequest(request);
                break;
            case RawMessage { IsUserauthMethod: true } when _gssapi is not null && !IsAuthenticated:
                HandleGssapi(_gssapi, message.Number, payload);
                break;
            case RawMessage { IsUserauthMethod: true } when _promptedUser is not null && !IsAuthenticated:
                HandleAnswers(UserauthInfoResponse.Decode(payload).Responses);
                break;
            case RawMessage:
                // Also a method's message that comes too late: an answer to the prompts of an exchange that ended.
                Send(new Unimplemented(sequence));
                break;
            case var _ when !IsAuthenticated:
                throw SshConnectionException.Protocol("a message before the authentication");
            case GlobalRequest request:
                HandleGlobalRequest(request);
                break;
            default:
                HandleChannelMessage(message);
                break;
        }
    }

    // ---- Authentication ----

    private NameList OfferedMethods => NameList.Create(Config.AuthMethods.Where(method => method switch
    {
        AuthMethod.PublicKeyName or AuthMethod.PasswordName => true,
        AuthMethod.GssapiWithMicName => Config.AcceptGssapi,
        AuthMethod.KeyboardInteractiveName => Config.KeyboardInteractive.Count != 0,
        _ => false,
    }));

    private void HandleAuthRequest(UserauthRequest request)
    {
        if (IsAuthenticated)
        {
            // Requests sent ahead of the success are to be ignored (RFC 4252 section 5.3).
            return;
        }

        if (request.Service != ServiceName.Connection)
        {
            throw SshConnectionException.Protocol("unexpected authentication request");
        }

        if (_pendingAuth is not null)
        {
            // A client need not wait for an answer before its next request (RFC 4252 section 5.1).
            if (_queuedAuth.Count >= Math.Min(Config.MaxAuthTries, MaxQueuedAuth))
            {
                throw SshConnectionException.Protocol("too many authentication requests at once");
            }

            _queuedAuth.Enqueue(request);
            return;
        }

        // Not all of them fail: a new request abandons the exchange of the last one.
        if (++_authRequests > MaxAuthRequests)
        {
            EndLogin("too many authentication requests");
        }

        _promptedUser = null;
        _gssapi = null;

        // The first request may be `none`, to learn the methods.
        _doesFailureCount = _authRequests > 1 || request.Method is not AuthMethod.None;
        if (!OfferedMethods.Contains(request.Method.Name))
        {
            FailAuth();
            return;
        }

        switch (request.Method)
        {
            case AuthMethod.KeyboardInteractive:
                _promptedUser = request.UserName;
                Send(new UserauthInfoRequest("", "", Config.KeyboardInteractive));
                break;
            case AuthMethod.GssapiWithMic gssapi:
                if (!gssapi.Mechanisms.Any(oid => oid.AsSpan().SequenceEqual(AuthMethod.Krb5MechanismOid)))
                {
                    FailAuth();
                    return;
                }

                _gssapi = new Gssapi(request.UserName);
                Send(new UserauthGssapiResponse(AuthMethod.Krb5MechanismOid.ToArray()));
                break;

            // To accept a new password would tell the client that it was changed.
            case AuthMethod.Password { NewValue: null } password:
                if (Config.Delegate)
                {
                    AskApplication(request.UserName, new AuthAttempt.Password(password.Value));
                    return;
                }

                CompleteAuth(request.UserName, AuthMethod.PasswordName, IsPassword(request.UserName, password.Value));
                break;
            case AuthMethod.PublicKey publicKey:
                HandlePublicKey(request, publicKey);
                break;
            default:
                FailAuth();
                break;
        }
    }

    private void HandlePublicKey(UserauthRequest request, AuthMethod.PublicKey method)
    {
        // Nor is a key worth a signature, which may take the user's touch, when this side cannot check it.
        SshCertificate? certificate = null;
        if (ParseUserKey(method) is not { } key
            || (!Config.Delegate && !IsAuthorized(request.UserName, method.Key, out certificate)))
        {
            FailAuth();
            return;
        }

        if (method.Signature is null)
        {
            // A query, as OpenSSH sends before signing (RFC 4252 section 7).
            Send(new UserauthPkOk(method.Algorithm, method.Key));
            return;
        }

        bool isVerified;
        try
        {
            key.Verify(method.Algorithm, request.SignedData(SessionId), method.Signature);
            isVerified = true;
        }
        catch (WireFormatException)
        {
            isVerified = false;
        }

        if (isVerified && Config.Delegate)
        {
            AskApplication(request.UserName, new AuthAttempt.PublicKey(method.Algorithm, method.Key));
            return;
        }

        _certificateExtensions = isVerified ? certificate?.Extensions : null;
        CompleteAuth(request.UserName, AuthMethod.PublicKeyName, isVerified);
    }

    /// <summary>The key of a request, if this side can check signatures of its algorithm with it.</summary>
    private HostKey? ParseUserKey(AuthMethod.PublicKey method)
    {
        try
        {
            var key = HostKey.Parse(method.Key, Config.Algorithms);
            var suffix = key.Certificate is null ? "" : KeyType.CertificateSuffix;
            return key.KeyType.SignatureAlgorithms.Any(name => name + suffix == method.Algorithm) ? key : null;
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    /// <summary>Whether the key may log in, with the certificate that says so, if one does.</summary>
    private bool IsAuthorized(string user, byte[] publicKey, out SshCertificate? certificate)
    {
        certificate = null;
        if (Config.AuthorizedKeys.Any(key => key.UserName == user && key.PublicKey.AsSpan().SequenceEqual(publicKey)))
        {
            return true;
        }

        var error = UserCertificates.Check(
            publicKey, user, Config.TrustedUserAuthorities, [], DateTimeOffset.UtcNow, out var key, Config.Algorithms);
        certificate = key?.Certificate;
        return error == UserCertificateError.None;
    }

    /// <summary>Whether the login permits what a certificate extension stands for.</summary>
    private bool Permits(string extension) => _certificateExtensions?.Contains(extension) ?? true;

    private bool IsPassword(string user, string password)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        return Config.Passwords.Any(accepted => accepted.UserName == user
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(accepted.Value), bytes));
    }

    private void HandleAnswers(IReadOnlyList<string> answers)
    {
        var user = _promptedUser!;
        _promptedUser = null;
        if (answers.Count != Config.KeyboardInteractive.Count)
        {
            FailAuth();
        }
        else if (Config.Delegate)
        {
            AskApplication(user, new AuthAttempt.KeyboardInteractive(answers));
        }
        else
        {
            var isAccepted = Config.KeyboardInteractive.Zip(answers).Any(a => !a.First.Echo && IsPassword(user, a.Second));
            CompleteAuth(user, AuthMethod.KeyboardInteractiveName, isAccepted);
        }
    }

    /// <summary>The client's context tokens, then its signature (RFC 4462 section 3).</summary>
    private void HandleGssapi(Gssapi gssapi, byte number, byte[] payload)
    {
        switch (number, gssapi.Phase)
        {
            case (MessageNumber.UserauthGssapiToken, GssapiPhase.AwaitToken):
                var token = UserauthGssapiToken.Decode(payload).Token;
                gssapi.Phase = GssapiPhase.AwaitStep;
                _events.Enqueue(new ServerEvent.GssapiStep(token, !gssapi.HasStarted));
                gssapi.HasStarted = true;
                break;
            case (MessageNumber.UserauthGssapiMic, GssapiPhase.AwaitMic):
                var mic = UserauthGssapiMic.Decode(payload).Mic;
                gssapi.Phase = GssapiPhase.AwaitVerification;
                _events.Enqueue(new ServerEvent.GssapiMic(
                    UserauthGssapiMic.DataToSign(SessionId, gssapi.UserName, ServiceName.Connection), mic));
                break;
            case (MessageNumber.UserauthGssapiExchangeComplete or MessageNumber.UserauthGssapiErrtok, _):
                // The first is for contexts without integrity, which are not taken; the second ends the attempt.
                _gssapi = null;
                FailAuth();
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected gssapi-with-mic message {number}");
        }
    }

    /// <summary>Answers <see cref="ServerEvent.GssapiStep"/> with the output of the step, sent unless empty.</summary>
    public void GssapiStep(byte[] token, bool isComplete)
    {
        GetGssapi(GssapiPhase.AwaitStep).Phase = isComplete ? GssapiPhase.AwaitMic : GssapiPhase.AwaitToken;
        if (token.Length != 0)
        {
            Send(new UserauthGssapiToken(token));
        }

        ProcessInput();
    }

    /// <summary>
    /// Answers <see cref="ServerEvent.GssapiMic"/>, whose signature verified, with the client's principal
    /// (<c>user@REALM</c>).
    /// </summary>
    public void GssapiVerified(string principal)
    {
        var user = GetGssapi(GssapiPhase.AwaitVerification).UserName;
        _gssapi = null;
        if (Config.Delegate)
        {
            AskApplication(user, new AuthAttempt.GssapiWithMic(principal));
        }
        else
        {
            CompleteAuth(user, AuthMethod.GssapiWithMicName, Config.KerberosPrincipals.Any(allowed =>
                allowed.UserName == user && allowed.Value.Equals(principal, StringComparison.OrdinalIgnoreCase)));
        }

        ProcessInput();
    }

    /// <summary>Answers either event when the context or the signature failed: refuses the login.</summary>
    public void GssapiFailed()
    {
        GetGssapi(_gssapi?.Phase == GssapiPhase.AwaitVerification ? GssapiPhase.AwaitVerification : GssapiPhase.AwaitStep);
        _gssapi = null;
        FailAuth();
        ProcessInput();
    }

    private Gssapi GetGssapi(GssapiPhase phase) => _gssapi?.Phase == phase
        ? _gssapi
        : throw new InvalidOperationException("There is no Kerberos step to answer.");

    private void AskApplication(string user, AuthAttempt attempt)
    {
        _pendingAuth = (user, attempt.Method);
        _events.Enqueue(new ServerEvent.AuthRequest(user, attempt));
    }

    /// <summary>Proxy mode: accepts the login of the last <see cref="ServerEvent.AuthRequest"/>.</summary>
    public void AcceptAuth()
    {
        var (user, method) = TakePendingAuth();
        CompleteAuth(user, method, true);
    }

    /// <summary>
    /// Proxy mode: refuses the login of the last <see cref="ServerEvent.AuthRequest"/>; the client may try again.
    /// </summary>
    public void RejectAuth()
    {
        TakePendingAuth();
        FailAuth();
        while (_pendingAuth is null && _queuedAuth.TryDequeue(out var request))
        {
            HandleAuthRequest(request);
        }
    }

    private (string UserName, string Method) TakePendingAuth()
    {
        var pending = _pendingAuth ?? throw new InvalidOperationException("There is no login to answer.");
        _pendingAuth = null;
        return pending;
    }

    private void CompleteAuth(string user, string method, bool isAccepted)
    {
        if (!isAccepted)
        {
            FailAuth();
            return;
        }

        IsAuthenticated = true;
        ReleaseLoginSlot();
        _queuedAuth.Clear();
        var payload = new UserauthSuccess().ToArray();
        if (_kex is not null)
        {
            _deferred.Add(payload);
            _deferredUntilAuthenticated = _deferred.Count;
        }
        else
        {
            // Delayed compression starts right after the message, before the key exchange it may make due.
            _bytesSinceKex += payload.Length;
            _packets.Send(payload, _output);
            _packets.SetAuthenticated();
            RekeyIfDue();
        }

        if (Config is { AnnounceHostKeys: true, Delegate: false })
        {
            var keys = HostKeyRotation.EncodeStrings(_hostKeys.Select(key => key.PublicKeyBlob));
            Send(new GlobalRequest(false, new GlobalRequestKind.Other(HostKeyRotation.ListRequest, keys)));
        }

        _events.Enqueue(new ServerEvent.Authenticated(user, method));
    }

    private void FailAuth()
    {
        if (_doesFailureCount)
        {
            _doesFailureCount = false;
            if (++_authFailures >= Config.MaxAuthTries)
            {
                EndLogin("too many authentication failures");
            }
        }

        Send(new UserauthFailure(OfferedMethods));
    }

    [DoesNotReturn]
    private void EndLogin(string reason)
    {
        Disconnect(DisconnectReason.NoMoreAuthMethodsAvailable, reason);
        throw SshConnectionException.Protocol(reason);
    }

    // ---- Global requests ----

    /// <summary>The remote forwardings of the client.</summary>
    public int ForwardCount => _forwards.Count + _socketForwards.Count;

    private void HandleGlobalRequest(GlobalRequest request)
    {
        if (Config.Delegate)
        {
            _events.Enqueue(new ServerEvent.GlobalRequest(request.Request, request.WantReply));
            return;
        }

        var data = RunGlobalRequest(request);
        if (request.WantReply)
        {
            Send(data is null ? new RequestFailure() : new RequestSuccess(data));
        }
    }

    /// <summary>The data of the success, or null to refuse the request.</summary>
    private byte[]? RunGlobalRequest(GlobalRequest request)
    {
        switch (request.Request)
        {
            case GlobalRequestKind.TcpipForward forward:
                if (!Config.AllowTcpipForward
                    || !Permits(PermitPortForwarding)
                    || ForwardCount >= Config.MaxForwards
                    || forward.Port > ushort.MaxValue
                    || _forwards.Contains((forward.Address, forward.Port))
                    || AllocatePort(forward.Address, forward.Port) is not { } port)
                {
                    return null;
                }

                _forwards.Add((forward.Address, port));
                _events.Enqueue(new ServerEvent.GlobalRequest(forward with { Port = port }, false));

                // The bound port is returned only when the client asked for port 0.
                return forward.Port == 0 ? RequestSuccess.WithBoundPort(port).Data : [];
            case GlobalRequestKind.CancelTcpipForward forward:
                if (!_forwards.Remove((forward.Address, forward.Port)))
                {
                    return null;
                }

                break;
            case GlobalRequestKind.StreamlocalForward forward:
                if (!Config.AllowStreamlocalForward
                    || !Permits(PermitPortForwarding)
                    || ForwardCount >= Config.MaxForwards
                    || _socketForwards.Contains(forward.SocketPath))
                {
                    return null;
                }

                _socketForwards.Add(forward.SocketPath);
                break;
            case GlobalRequestKind.CancelStreamlocalForward forward:
                if (!_socketForwards.Remove(forward.SocketPath))
                {
                    return null;
                }

                break;
            case GlobalRequestKind.Other { Name: HostKeyRotation.ProveRequest } prove:
                return ProveHostKeys(prove.Data);
            default:
                return null;
        }

        _events.Enqueue(new ServerEvent.GlobalRequest(request.Request, false));
        return [];
    }

    /// <summary>The requested port, or for 0 a free one for the address, taken in turn.</summary>
    private uint? AllocatePort(string address, uint requested)
    {
        if (requested != 0)
        {
            return requested;
        }

        for (var i = FirstForwardPort; i <= ushort.MaxValue; i++)
        {
            _nextForwardPort = _nextForwardPort >= ushort.MaxValue ? FirstForwardPort : _nextForwardPort + 1;
            if (!_forwards.Contains((address, _nextForwardPort)))
            {
                return _nextForwardPort;
            }
        }

        return null;
    }

    /// <summary>Signs for each key, which must all be ours; null otherwise.</summary>
    private byte[]? ProveHostKeys(byte[] data)
    {
        List<byte[]> blobs;
        try
        {
            blobs = HostKeyRotation.DecodeStrings(data);
        }
        catch (WireFormatException)
        {
            return null;
        }

        var signatures = new List<byte[]>();
        foreach (var blob in blobs)
        {
            if (FindHostKey(blob) is not { } key)
            {
                return null;
            }

            var algorithm = key.SignatureAlgorithm(NameList.Create([_rsaProofAlgorithm]));
            signatures.Add(key.Sign(algorithm, HostKeyRotation.DataToSign(SessionId!, blob)));
        }

        return HostKeyRotation.EncodeStrings(signatures);
    }

    /// <summary>
    /// Proxy mode: answers a <see cref="ServerEvent.GlobalRequest"/> that wants it, with the data of a success, such as
    /// the bound port of a forwarding to port 0, or null to refuse.
    /// </summary>
    public void ReplyToGlobalRequest(byte[]? data) => Send(data is null ? new RequestFailure() : new RequestSuccess(data));

    /// <summary>Proxy mode: records a forwarding that the application set up, for <see cref="OpenForwarded"/>.</summary>
    public void AddForward(string address, uint port) => _forwards.Add((address, port));

    /// <summary>Proxy mode: forgets a forwarding.</summary>
    public void RemoveForward(string address, uint port) => _forwards.RemoveAll(forward => forward == (address, port));

    /// <summary>
    /// Proxy mode: records a forwarding that the application set up, for <see cref="OpenForwardedStreamlocal"/>.
    /// </summary>
    public void AddSocketForward(string socketPath) => _socketForwards.Add(socketPath);

    /// <summary>Proxy mode: forgets a forwarding.</summary>
    public void RemoveSocketForward(string socketPath) => _socketForwards.RemoveAll(path => path == socketPath);

    // ---- Channels ----

    /// <summary>
    /// Opens a channel for a connection to a forwarded port. Data may be queued at once;
    /// <see cref="ServerEvent.ChannelConfirmed"/> or <see cref="ServerEvent.ChannelRefused"/> follows.
    /// </summary>
    public ChannelId OpenForwarded(string address, uint port, string originatorAddress, uint originatorPort)
    {
        // The server behind a proxy may report another form of the address than the one asked for.
        if (!_forwards.Any(forward => forward.Port == port && (forward.Address == address || Config.Delegate)))
        {
            throw new InvalidOperationException("That address and port are not forwarded.");
        }

        return OpenChannel(new ChannelType.ForwardedTcpip(address, port, originatorAddress, originatorPort));
    }

    /// <summary>Opens a channel for a connection to a forwarded Unix socket.</summary>
    public ChannelId OpenForwardedStreamlocal(string socketPath) => _socketForwards.Contains(socketPath)
        ? OpenChannel(new ChannelType.ForwardedStreamlocal(socketPath))
        : throw new InvalidOperationException("That socket is not forwarded.");

    /// <summary>
    /// Opens a channel to the client's display, for a session that asked for it; not checked in proxy mode.
    /// </summary>
    public ChannelId OpenX11(ChannelId session, string originatorAddress, uint originatorPort) =>
        Config.Delegate || (_channels.TryGetValue(session.Number, out var channel) && channel.HasX11)
            ? OpenChannel(new ChannelType.X11(originatorAddress, originatorPort))
            : throw new InvalidOperationException("The session did not ask for X11 forwarding.");

    /// <summary>
    /// Opens a channel to the client's agent, for a session that asked for it; not checked in proxy mode.
    /// </summary>
    public ChannelId OpenAgent(ChannelId session) =>
        Config.Delegate || (_channels.TryGetValue(session.Number, out var channel) && channel.HasAgent)
            ? OpenChannel(new ChannelType.Other(ClientConnector.AgentChannel, []))
            : throw new InvalidOperationException("The session did not ask for agent forwarding.");

    /// <summary>Proxy mode: accepts a channel of <see cref="ServerEvent.ChannelOpenRequest"/>.</summary>
    public void AcceptChannel(ChannelId id) => AcceptChannel(id.Number, TakePendingOpen(id));

    /// <summary>Proxy mode: refuses a channel of <see cref="ServerEvent.ChannelOpenRequest"/>.</summary>
    public void RejectChannel(ChannelId id, ChannelOpenFailureReason reason, string description = "") =>
        Send(new ChannelOpenFailure(TakePendingOpen(id).SenderChannel, reason, description));

    /// <summary>Proxy mode: answers a <see cref="ServerEvent.ChannelRequest"/> that wants it.</summary>
    public void ReplyToRequest(ChannelId id, bool success)
    {
        var remoteId = GetRemoteId(id);
        Send(success ? new ChannelSuccess(remoteId) : new ChannelFailure(remoteId));
    }

    /// <summary>
    /// Sends a channel request, such as the exit status of a program. With <paramref name="wantReply"/>,
    /// <see cref="ServerEvent.ChannelRequestResult"/> follows, unless the client closes the channel first.
    /// </summary>
    public void SendChannelRequest(ChannelId id, ChannelRequestKind request, bool wantReply = false)
    {
        var remoteId = GetRemoteId(id);
        if (wantReply)
        {
            GetUsableChannel(id).OutstandingRequests++;
        }

        Send(new ChannelRequest(remoteId, wantReply, request));
    }

    /// <summary>Queues data, which goes out as the client's window allows.</summary>
    public void SendData(ChannelId id, ReadOnlySpan<byte> data)
    {
        GetWritableChannel(id).Pending.Append(data);
        FlushChannel(id.Number);
    }

    /// <summary>Queues data of the standard error, which goes out after what is queued of the standard output.</summary>
    public void SendStderr(ChannelId id, ReadOnlySpan<byte> data)
    {
        GetWritableChannel(id).PendingStderr.Append(data);
        FlushChannel(id.Number);
    }

    /// <summary>Tells the client that no more data comes, once what is queued is out.</summary>
    public void SendEof(ChannelId id)
    {
        GetUsableChannel(id).IsEofRequested = true;
        FlushChannel(id.Number);
    }

    /// <summary>Closes the channel once the queued data is out.</summary>
    public void CloseChannel(ChannelId id)
    {
        var channel = GetUsableChannel(id);
        channel.IsEofRequested = true;
        channel.IsCloseRequested = true;
        FlushChannel(id.Number);
    }

    /// <summary>
    /// With <see cref="ServerConfig.AutoWindowAdjust"/> off, reports data that the application has taken, so that the client
    /// may send more. A closed channel is ignored.
    /// </summary>
    public void Consume(ChannelId id, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (_channels.TryGetValue(id.Number, out var channel))
        {
            Credit(channel, (uint)count);
        }
    }

    /// <summary>
    /// The bytes queued on a channel, waiting for the client's window. A relay holds its other side back while it grows.
    /// </summary>
    public int GetPendingLength(ChannelId id) =>
        _channels.TryGetValue(id.Number, out var channel) ? channel.Pending.Length + channel.PendingStderr.Length : 0;

    /// <summary>Whether something is queued until the client does its part: opens a window, or ends a key exchange.</summary>
    public bool AwaitsClient =>
        _kex is not null
        || _channels.Values.Any(channel => !channel.IsCloseSent && channel.Pending.Length + channel.PendingStderr.Length != 0);

    /// <summary>Whether the channel exists: the client did not close it.</summary>
    public bool IsOpen(ChannelId id) => _channels.ContainsKey(id.Number);

    private ChannelId OpenChannel(ChannelType type)
    {
        // A proxy has as many as the server behind it opens, which its own client limits.
        if (!Config.Delegate && _channels.Count >= Config.MaxChannels)
        {
            throw new InvalidOperationException("Too many channels are open.");
        }

        var id = NewChannelId();
        _channels.Add(id, new Channel());
        Send(new ChannelOpen(type, id, LocalWindow, LocalMaxPacket));
        return new ChannelId(id);
    }

    private ChannelOpen TakePendingOpen(ChannelId id) => _pendingOpens.Remove(id.Number, out var open)
        ? open
        : throw new InvalidOperationException($"The {id} does not wait for an answer.");

    /// <summary>
    /// A free number. They go up and are not reused: a late answer for a closed channel must not reach a newer one.
    /// </summary>
    private uint NewChannelId()
    {
        while (_channels.ContainsKey(_nextChannel) || _pendingOpens.ContainsKey(_nextChannel))
        {
            _nextChannel = unchecked(_nextChannel + 1);
        }

        var id = _nextChannel;
        _nextChannel = unchecked(_nextChannel + 1);
        return id;
    }

    /// <summary>The channel of a call of the application, which may come after the client closed it.</summary>
    private Channel GetUsableChannel(ChannelId id) => _channels.TryGetValue(id.Number, out var channel)
        ? channel
        : throw new InvalidOperationException($"The {id} is closed.");

    private Channel GetWritableChannel(ChannelId id) => GetUsableChannel(id) is { IsEofRequested: false } channel
        ? channel
        : throw new InvalidOperationException("The end of the data was already sent on the channel.");

    /// <summary>
    /// The client's number of a channel, to send a message on it: only once the client confirmed it (before that, 0 may be
    /// another channel of the client) and until our CLOSE went out.
    /// </summary>
    private uint GetRemoteId(ChannelId id) => GetUsableChannel(id) is { IsConfirmed: true, IsCloseSent: false } channel
        ? channel.RemoteId
        : throw new InvalidOperationException($"The {id} is not confirmed, or already closed.");

    /// <summary>
    /// The channel of a message from the client. Until it confirmed one that we opened, it has nothing else to say on it,
    /// and our answer would go to another channel.
    /// </summary>
    private Channel GetConfirmedChannel(uint id) => GetChannel(id) is { IsConfirmed: true } channel
        ? channel
        : throw SshConnectionException.Protocol($"a message on channel {id} before its confirmation");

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
                var opened = GetChannel(m.RecipientChannel);
                if (opened.IsConfirmed)
                {
                    throw SshConnectionException.Protocol($"channel {m.RecipientChannel} confirmed twice");
                }

                opened.Confirm(m.SenderChannel, m.InitialWindowSize, m.MaximumPacketSize);
                _events.Enqueue(new ServerEvent.ChannelConfirmed(new ChannelId(m.RecipientChannel)));
                FlushChannel(m.RecipientChannel);
                break;
            case ChannelOpenFailure m:
                if (GetChannel(m.RecipientChannel).IsConfirmed)
                {
                    throw SshConnectionException.Protocol($"channel {m.RecipientChannel} refused after its confirmation");
                }

                _channels.Remove(m.RecipientChannel);
                _events.Enqueue(new ServerEvent.ChannelRefused(new ChannelId(m.RecipientChannel)));
                break;
            case ChannelRequest m:
                HandleChannelRequest(m);
                break;
            case ChannelData m:
                TakeWindow(m.RecipientChannel, m.Data.Length);
                _events.Enqueue(new ServerEvent.ChannelData(new ChannelId(m.RecipientChannel), m.Data));
                break;
            case ChannelExtendedData m:
                TakeWindow(m.RecipientChannel, m.Data.Length);
                _events.Enqueue(
                    new ServerEvent.ChannelExtendedData(new ChannelId(m.RecipientChannel), m.DataTypeCode, m.Data));
                break;
            case ChannelWindowAdjust m:
                var adjusted = GetConfirmedChannel(m.RecipientChannel);
                adjusted.RemoteWindow = (uint)Math.Min(uint.MaxValue, (ulong)adjusted.RemoteWindow + m.BytesToAdd);
                FlushChannel(m.RecipientChannel);
                break;
            case ChannelEof m:
                GetConfirmedChannel(m.RecipientChannel);
                _events.Enqueue(new ServerEvent.ChannelEof(new ChannelId(m.RecipientChannel)));
                break;
            case ChannelClose m:
                CloseNow(GetConfirmedChannel(m.RecipientChannel));
                _channels.Remove(m.RecipientChannel);
                _events.Enqueue(new ServerEvent.ChannelClosed(new ChannelId(m.RecipientChannel)));
                break;
            case ChannelSuccess m:
                HandleRequestResult(m.RecipientChannel, true);
                break;
            case ChannelFailure m:
                HandleRequestResult(m.RecipientChannel, false);
                break;
            default:
                throw SshConnectionException.Protocol($"unexpected message {message.Number} from the client");
        }
    }

    private void HandleRequestResult(uint id, bool success)
    {
        var channel = GetConfirmedChannel(id);
        if (channel.OutstandingRequests == 0)
        {
            throw SshConnectionException.Protocol("channel request answer without a request");
        }

        channel.OutstandingRequests--;
        _events.Enqueue(new ServerEvent.ChannelRequestResult(new ChannelId(id), success));
    }

    private void HandleChannelOpen(ChannelOpen open)
    {
        if (_channels.Count + _pendingOpens.Count >= Config.MaxChannels)
        {
            Send(new ChannelOpenFailure(
                open.SenderChannel, ChannelOpenFailureReason.ResourceShortage, "too many channels"));
            return;
        }

        if (Config.Delegate)
        {
            // The number is reserved now, so that the application can name the channel in its answer.
            var reserved = NewChannelId();
            _pendingOpens.Add(reserved, open);
            _events.Enqueue(new ServerEvent.ChannelOpenRequest(new ChannelId(reserved), open.Type));
            return;
        }

        (ChannelOpenFailureReason Reason, string Description)? refusal = open.Type switch
        {
            ChannelType.Session => null,
            ChannelType.DirectTcpip or ChannelType.DirectStreamlocal when !Permits(PermitPortForwarding) =>
                (ChannelOpenFailureReason.AdministrativelyProhibited, "the certificate permits no forwarding"),
            ChannelType.DirectTcpip type => Config.DirectTcpipTargets.Contains((type.Host, type.Port))
                ? null
                : (ChannelOpenFailureReason.ConnectFailed, "target refused"),
            ChannelType.DirectStreamlocal type => Config.DirectStreamlocalTargets.Contains(type.SocketPath)
                ? null
                : (ChannelOpenFailureReason.ConnectFailed, "socket refused"),
            _ => (ChannelOpenFailureReason.AdministrativelyProhibited,
                "only session, direct-tcpip and direct-streamlocal channels"),
        };
        if (refusal is { } refused)
        {
            Send(new ChannelOpenFailure(open.SenderChannel, refused.Reason, refused.Description));
            return;
        }

        var id = NewChannelId();
        AcceptChannel(id, open);
        _events.Enqueue(new ServerEvent.ChannelOpened(new ChannelId(id), open.Type));
    }

    private void AcceptChannel(uint id, ChannelOpen open)
    {
        var channel = new Channel { IsSession = open.Type is ChannelType.Session };
        channel.Confirm(open.SenderChannel, open.InitialWindowSize, open.MaximumPacketSize);
        _channels.Add(id, channel);
        Send(new ChannelOpenConfirmation(open.SenderChannel, id, LocalWindow, LocalMaxPacket, []));
    }

    private void HandleChannelRequest(ChannelRequest message)
    {
        var channel = GetConfirmedChannel(message.RecipientChannel);
        var id = new ChannelId(message.RecipientChannel);
        var request = message.Request;
        if (Config.Delegate)
        {
            _events.Enqueue(new ServerEvent.ChannelRequest(id, request, message.WantReply));
            return;
        }

        var starts = request is ChannelRequestKind.Exec or ChannelRequestKind.Shell or ChannelRequestKind.Subsystem;
        var isAccepted = request switch
        {
            // Every request below is for a session, and only one program runs on it (RFC 4254 section 6.5).
            _ when !channel.IsSession || (starts && channel.IsStarted) => false,
            ChannelRequestKind.Other { Name: ChannelRequestKind.AuthAgentName } =>
                Config.AllowAgentForwarding && Permits("permit-agent-forwarding"),
            ChannelRequestKind.X11 => Config.AllowX11Forwarding && Permits("permit-X11-forwarding"),
            ChannelRequestKind.Pty => Permits("permit-pty"),
            ChannelRequestKind.WindowChange or ChannelRequestKind.Env
                or ChannelRequestKind.Signal => true,
            _ => starts,
        };
        if (isAccepted)
        {
            channel.IsStarted |= starts;
            channel.HasAgent |= request.Name == ChannelRequestKind.AuthAgentName;
            channel.HasX11 |= request is ChannelRequestKind.X11;
            _events.Enqueue(new ServerEvent.ChannelRequest(id, request, false));
        }

        // Nothing more goes out on a channel once our CLOSE did (RFC 4254 section 5.3).
        if (message.WantReply && !channel.IsCloseSent)
        {
            Send(isAccepted ? new ChannelSuccess(channel.RemoteId) : new ChannelFailure(channel.RemoteId));
        }
    }

    /// <summary>
    /// A client that sends more than it was granted would make the application buffer without bound.
    /// </summary>
    private void TakeWindow(uint id, int length)
    {
        var channel = GetConfirmedChannel(id);
        if (length > channel.LocalWindow || length > LocalMaxPacket)
        {
            throw SshConnectionException.Protocol("the client overran the channel window");
        }

        channel.LocalWindow -= (uint)length;
        if (Config.AutoWindowAdjust)
        {
            Credit(channel, (uint)length);
        }
    }

    /// <summary>Opens the client's window again for consumed bytes, in steps of half the window.</summary>
    private void Credit(Channel channel, uint count)
    {
        // Never more than what was received and not credited yet.
        channel.Consumed += Math.Min(count, LocalWindow - channel.LocalWindow - channel.Consumed);
        if (channel.Consumed >= LocalWindow / 2 && channel is { IsConfirmed: true, IsCloseSent: false })
        {
            var add = channel.Consumed;
            channel.Consumed = 0;
            channel.LocalWindow += add;
            Send(new ChannelWindowAdjust(channel.RemoteId, add));
        }
    }

    private void CloseNow(Channel channel)
    {
        if (!channel.IsCloseSent)
        {
            channel.IsCloseSent = true;
            channel.Pending.Clear();
            channel.PendingStderr.Clear();
            Send(new ChannelClose(channel.RemoteId));
        }
    }

    /// <summary>
    /// Sends what the client's window allows of the queued data, then the requested EOF and CLOSE. Nothing leaves during a
    /// key exchange, so that the backpressure stays.
    /// </summary>
    private void FlushChannel(uint id)
    {
        while (_kex is null
            && _channels.TryGetValue(id, out var channel)
            && channel is { IsConfirmed: true, IsCloseSent: false })
        {
            var isStderr = channel.Pending.Length == 0;
            var pending = isStderr ? channel.PendingStderr : channel.Pending;
            if (pending.Length == 0)
            {
                if (channel is { IsEofRequested: true, IsEofSent: false })
                {
                    channel.IsEofSent = true;
                    Send(new ChannelEof(channel.RemoteId));
                }

                if (channel.IsCloseRequested)
                {
                    CloseNow(channel);
                }

                return;
            }

            // Never more than the client's maximum (0 is read as 1, or the channel would stall) nor ours.
            var limit = Math.Min(channel.RemoteWindow, Math.Min(Math.Max(channel.RemoteMaxPacket, 1), LocalMaxPacket));
            var count = (int)Math.Min(limit, (uint)pending.Length);
            if (count == 0)
            {
                return;
            }

            channel.RemoteWindow -= (uint)count;
            uint? type = isStderr ? ChannelExtendedData.Stderr : null;
            _bytesSinceKex += _packets.SendData(channel.RemoteId, type, pending, count, _output);
            RekeyIfDue();
        }
    }

    private abstract class Kex
    {
        /// <summary>Our <c>KEXINIT</c> is sent, the client's is awaited.</summary>
        public sealed class AwaitKexInit(KexInit ours, byte[] payload) : Kex
        {
            public KexInit Ours => ours;

            public byte[] Payload => payload;
        }

        /// <summary>The client's public value is awaited, or its request for a group.</summary>
        public sealed class AwaitInit(byte[] ours, byte[] theirs, NegotiatedAlgorithms negotiated) : Kex
        {
            public byte[] Ours => ours;

            public byte[] Theirs => theirs;

            public NegotiatedAlgorithms Negotiated => negotiated;

            public KexServer Exchange { get; } = negotiated.Kex.CreateServer();
        }

        public sealed class AwaitNewKeys(NegotiatedAlgorithms negotiated, PacketCipher incoming) : Kex
        {
            public NegotiatedAlgorithms Negotiated => negotiated;

            public PacketCipher Incoming => incoming;
        }
    }

    private sealed class Gssapi(string userName)
    {
        public string UserName => userName;

        /// <summary>Whether a token came.</summary>
        public bool HasStarted { get; set; }

        public GssapiPhase Phase { get; set; }
    }

    private sealed class Channel
    {
        /// <summary>Whether the client accepted the channel: always, for those it opened.</summary>
        public bool IsConfirmed { get; private set; }

        public bool IsSession { get; init; }

        /// <summary>Whether a program was started.</summary>
        public bool IsStarted { get; set; }

        public bool HasAgent { get; set; }

        public bool HasX11 { get; set; }

        public uint RemoteId { get; private set; }

        public uint RemoteWindow { get; set; }

        public uint RemoteMaxPacket { get; private set; }

        /// <summary>What the client may still send.</summary>
        public uint LocalWindow { get; set; } = ServerConnector.LocalWindow;

        /// <summary>The bytes the application took, for which the window was not opened again yet.</summary>
        public uint Consumed { get; set; }

        public ByteQueue Pending { get; } = new();

        public ByteQueue PendingStderr { get; } = new();

        public bool IsEofRequested { get; set; }

        public bool IsEofSent { get; set; }

        public bool IsCloseRequested { get; set; }

        public bool IsCloseSent { get; set; }

        /// <summary>Our requests that the client has yet to answer.</summary>
        public uint OutstandingRequests { get; set; }

        public void Confirm(uint remoteId, uint window, uint maxPacket)
        {
            IsConfirmed = true;
            RemoteId = remoteId;
            RemoteWindow = window;
            RemoteMaxPacket = maxPacket;
        }
    }
}
