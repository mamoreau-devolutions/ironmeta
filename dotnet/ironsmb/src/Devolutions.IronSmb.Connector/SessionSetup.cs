using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>An authenticated session.</summary>
public sealed record SessionInfo
{
    public required ulong SessionId { get; init; }

    public SessionFlags Flags { get; init; }

    /// <summary>Signing and encryption keys; null for guest and anonymous sessions.</summary>
    public SessionKeys? Keys { get; init; }

    /// <summary>The server or the client requires signed messages.</summary>
    public bool SigningRequired { get; init; }

    /// <summary>Requests are signed: signing is required, or the client always signs.</summary>
    public bool SignRequests { get; init; }

    /// <summary>
    /// TREE_CONNECT requests are signed even when the others are not (SMB 3.1.1, [MS-SMB2] 3.2.4.2.4).
    /// </summary>
    public bool SignTreeConnects { get; init; }

    /// <summary>Every message of the session must be encrypted.</summary>
    public bool EncryptData { get; init; }

    /// <summary>The mechanism that authenticated the user, "NTLM" or "Kerberos".</summary>
    public string PackageName { get; init; } = "";

    public bool IsGuest => (Flags & SessionFlags.IsGuest) != 0;

    public bool IsAnonymous => (Flags & SessionFlags.IsNull) != 0;
}

/// <summary>What the driver of a <see cref="SessionSetup"/> does next.</summary>
public abstract record SessionStep
{
    private SessionStep()
    {
    }

    /// <summary>Send this request (with <see cref="SessionSetup.SessionId"/>).</summary>
    public sealed record Send(SessionSetupRequest Request) : SessionStep;

    /// <summary>The session is established.</summary>
    public sealed record Established(SessionInfo Info) : SessionStep;

    /// <summary>
    /// The reauthentication succeeded; the session keeps its keys ([MS-SMB2] 3.2.5.3.2).
    /// </summary>
    public sealed record Reauthenticated : SessionStep;

    /// <summary>
    /// The connection is a new channel of the session; this key signs its messages ([MS-SMB2] 3.2.5.3.3).
    /// </summary>
    public sealed record Bound(Signer Signer) : SessionStep;
}

/// <summary>
/// Client side of the SESSION_SETUP exchange ([MS-SMB2] 3.2.4.2.3, 3.2.5.3). It does no I/O, except that Kerberos
/// contacts the KDC within a step.
/// </summary>
public sealed class SessionSetup : IDisposable
{
    private readonly ConnectionInfo _info;
    private readonly ISecurityContext _context;

    /// <summary>
    /// For a session binding: the session's signing key, which signs the requests and the intermediate responses.
    /// </summary>
    private readonly Signer? _binding;

    private readonly ulong _previousSessionId;
    private readonly bool _reauthentication;
    private readonly bool _anonymous;
    private PreauthHash _preauth;
    private State _state;

    private SessionSetup(
        ConnectionInfo info,
        SmbCredential credential,
        ISecurityContextFactory factory,
        ulong sessionId = 0,
        ulong previousSessionId = 0,
        Signer? binding = null,
        bool reauthentication = false)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(factory);
        _info = info;
        _context = credential.CreateContext(info.ServerName, factory);
        _anonymous = credential.IsAnonymous;
        _preauth = info.Preauth;
        _binding = binding;
        _previousSessionId = previousSessionId;
        _reauthentication = reauthentication;
        SessionId = sessionId;
    }

    private enum State
    {
        Initial,
        RequestReady,
        AwaitingResponse,
        Done,
    }

    /// <summary>Session id to put in the header of the next request (zero for the first one).</summary>
    public ulong SessionId { get; private set; }

    /// <summary>Sets up a session.</summary>
    /// <param name="info">The connection.</param>
    /// <param name="credential">The user.</param>
    /// <param name="factory">Makes the security context of the authentication.</param>
    /// <param name="previousSessionId">
    /// A session the client lost with its connection ([MS-SMB2] 3.2.4.2.3): the server ends it at once, and its durable
    /// opens wait to be reclaimed. 0 for none.
    /// </param>
    public static SessionSetup Create(
        ConnectionInfo info, SmbCredential credential, ISecurityContextFactory factory, ulong previousSessionId = 0) =>
        new(info, credential, factory, previousSessionId: previousSessionId);

    /// <summary>
    /// Binds the established session <paramref name="sessionId"/> to a connection, a new channel ([MS-SMB2] 3.2.4.1.7,
    /// 3.2.5.3.3). <paramref name="info"/> describes the new connection, which negotiated the session's dialect with
    /// the same <c>ClientGuid</c>; <paramref name="sessionSigner"/> is the session's signing key: the driver signs the
    /// requests with it. The same user authenticates again; the exchange ends with <see cref="SessionStep.Bound"/>.
    /// </summary>
    public static SessionSetup Bind(
        ConnectionInfo info,
        SmbCredential credential,
        ISecurityContextFactory factory,
        ulong sessionId,
        Signer sessionSigner)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(sessionSigner);
        return info.SupportsMultichannel
            ? new SessionSetup(info, credential, factory, sessionId, binding: sessionSigner)
            : throw new SmbProtocolException("the connection does not support multichannel");
    }

    /// <summary>
    /// Reauthenticates the existing session <paramref name="sessionId"/> ([MS-SMB2] 3.2.4.2.3.1), when the server
    /// answered
    /// <c>STATUS_NETWORK_SESSION_EXPIRED</c> or the application asks for it. The session keeps its keys, so the driver
    /// signs (or encrypts) these requests with them and checks the responses as for any other request.
    /// </summary>
    public static SessionSetup Reauthenticate(
        ConnectionInfo info, SmbCredential credential, ISecurityContextFactory factory, ulong sessionId) =>
        new(info, credential, factory, sessionId, reauthentication: true);

    /// <summary>Produces the first request.</summary>
    public async ValueTask<SessionSetupRequest> StartAsync(CancellationToken cancellationToken = default)
    {
        if (_state != State.Initial)
        {
            throw new InvalidOperationException("the session setup already started");
        }

        var step = await _context.StepAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        return MakeRequest(step.Token);
    }

    /// <summary>Records a request exactly as it was written.</summary>
    public void RequestSent(ReadOnlySpan<byte> message)
    {
        if (_info.Dialect == Dialect.Smb311)
        {
            _preauth = _preauth.Append(message);
        }

        _state = State.AwaitingResponse;
    }

    /// <summary>Processes a response (<paramref name="message"/> starts at its SMB2 header).</summary>
    public async ValueTask<SessionStep> ResponseReceivedAsync(
        ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        if (_state != State.AwaitingResponse)
        {
            throw new InvalidOperationException("no SESSION_SETUP request outstanding");
        }

        var response = ResponseMessage.Decode(message);
        var header = response.Header;
        if (header.Command != Command.SessionSetup)
        {
            throw new SmbProtocolException("expected a SESSION_SETUP response");
        }

        if (SessionId == 0)
        {
            SessionId = header.SessionId;
        }
        else if (header.SessionId != SessionId)
        {
            throw new SmbProtocolException("SESSION_SETUP response for another session");
        }

        if (response.Body is not SessionSetupResponse body
            || header.Status is not (NtStatus.Success or NtStatus.MoreProcessingRequired))
        {
            throw new SmbStatusException(Command.SessionSetup, header.Status);
        }

        if (header.Status == NtStatus.MoreProcessingRequired)
        {
            // The session's key signs the intermediate responses of a binding.
            if (_binding is not null && header.IsSigned && !_binding.Verify(message.Span))
            {
                throw new SmbProtocolException("invalid signature on a session binding response");
            }

            if (_info.Dialect == Dialect.Smb311)
            {
                _preauth = _preauth.Append(message.Span);
            }

            var token = await StepAsync(body.SecurityBuffer, cancellationToken).ConfigureAwait(false);
            return token.IsEmpty
                ? throw new SmbProtocolException(
                    "the server expects more authentication data but there is none to send")
                : new SessionStep.Send(MakeRequest(token));
        }

        // The final token (SPNEGO accept-completed with mechListMIC, Kerberos AP-REP) completes the context.
        if (!_context.IsComplete && !body.SecurityBuffer.IsEmpty)
        {
            await StepAsync(body.SecurityBuffer, cancellationToken).ConfigureAwait(false);
        }

        _state = State.Done;
        if (_reauthentication)
        {
            return _context.IsComplete
                ? new SessionStep.Reauthenticated()
                : throw new SmbProtocolException("the reauthentication did not complete the security context");
        }

        return _binding is not null
            ? FinishBinding(header, message.Span)
            : new SessionStep.Established(Finish(header, body.SessionFlags, message.Span));
    }

    public void Dispose() => _context.Dispose();

    private async ValueTask<ReadOnlyMemory<byte>> StepAsync(
        ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (_context.IsComplete)
        {
            throw new SmbProtocolException("the server goes on with an authentication that is complete");
        }

        var step = await _context.StepAsync(token, cancellationToken).ConfigureAwait(false);
        return step.Token;
    }

    private SessionSetupRequest MakeRequest(ReadOnlyMemory<byte> token)
    {
        _state = State.RequestReady;
        return new SessionSetupRequest
        {
            SecurityMode = _info.RequireSigning
                ? SecurityMode.SigningEnabled | SecurityMode.SigningRequired
                : SecurityMode.SigningEnabled,
            Flags = _binding is not null ? SessionSetupFlags.Binding : SessionSetupFlags.None,
            SecurityBuffer = token,
            PreviousSessionId = _previousSessionId,
        };
    }

    private SessionInfo Finish(in Header header, SessionFlags flags, ReadOnlySpan<byte> message)
    {
        if (_anonymous && (flags & SessionFlags.IsGuest) == 0)
        {
            // The server may leave the flag out ([MS-SMB2] 3.3.5.5.3). Its key would be one that everybody knows.
            flags |= SessionFlags.IsNull;
        }

        var unauthenticated = (flags & (SessionFlags.IsGuest | SessionFlags.IsNull)) != 0;
        if (unauthenticated)
        {
            // [MS-SMB2] 3.2.5.3.1: a server that requires signing does not from these sessions. That is only believed
            // of the anonymous one, which the client asked for: whoever is on the way could make any other a guest's.
            if (_anonymous
                ? (_info.ClientSecurityMode & SecurityMode.SigningRequired) != 0
                : _info.RequireSigning)
            {
                throw new SmbProtocolException("guest or anonymous session, but signing is required");
            }

            // Nothing protects the guest flag: whoever sets it on the way would get the session in clear.
            return _info.Encryption == EncryptionMode.Required && !_info.AcceptTransportSecurity
                ? throw new SmbProtocolException("guest or anonymous session, but encryption is required")
                : new SessionInfo { SessionId = SessionId, Flags = flags };
        }

        var keys = DeriveKeys(_info.Cipher);
        try
        {
            if (header.IsSigned)
            {
                if (!keys.Signer.Verify(message))
                {
                    throw new SmbProtocolException(
                        "invalid signature on the final SESSION_SETUP response (wrong password or tampering)");
                }
            }
            else if (_info.Dialect == Dialect.Smb311 || _info.RequireSigning)
            {
                // The server signs it on every dialect ([MS-SMB2] 3.3.5.5.3); the client must see to it on 3.1.1
                // (3.2.5.3.1), and wherever signing is required (3.2.5.1.3).
                throw new SmbProtocolException("the final SESSION_SETUP response is not signed");
            }

            var encrypt = !_info.AcceptTransportSecurity
                && ((flags & SessionFlags.EncryptData) != 0 || _info.Encryption == EncryptionMode.Required);
            if (encrypt && _info.Encryption == EncryptionMode.Disabled)
            {
                throw new SmbProtocolException("the server requires encryption, which is disabled");
            }

            if (encrypt && keys.ClientToServer is null)
            {
                throw new SmbProtocolException("the session requires encryption but no cipher was negotiated");
            }

            return new SessionInfo
            {
                SessionId = SessionId,
                Flags = flags,
                Keys = keys,
                SigningRequired = _info.RequireSigning,
                SignRequests = _info.RequireSigning || _info.AlwaysSign,
                SignTreeConnects = _info.Dialect == Dialect.Smb311,
                EncryptData = encrypt,
                PackageName = _context.PackageName,
            };
        }
        catch
        {
            keys.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Derives the channel's signing key from the new authentication and checks the final response with it.
    /// </summary>
    private SessionStep.Bound FinishBinding(in Header header, ReadOnlySpan<byte> message)
    {
        // Only the signing key is new: the channel encrypts with the session's keys.
        var signer = DeriveKeys(cipher: null).Signer;
        if (!header.IsSigned || !signer.Verify(message))
        {
            signer.Dispose();
            throw new SmbProtocolException(
                "the final session binding response is not signed with the channel's key");
        }

        return new SessionStep.Bound(signer);
    }

    private SessionKeys DeriveKeys(Cipher? cipher)
    {
        if (!_context.IsComplete)
        {
            throw new SmbProtocolException("the server ended the session setup before the authentication was complete");
        }

        var key = _context.GetSessionKey();
        try
        {
            return key.Length == 0
                ? throw new SmbProtocolException("the security context has no session key")
                : SessionKeys.Derive(_info.Dialect, key, _preauth, cipher, _info.SigningAlgorithm);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
