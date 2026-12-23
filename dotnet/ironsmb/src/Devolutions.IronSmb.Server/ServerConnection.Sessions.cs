using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Server;

/// <summary>Negotiation, sessions and tree connects.</summary>
internal sealed partial class ServerConnection
{
    /// <summary>
    /// The sessions a connection may be setting up at the same time: they cost memory before anybody authenticated.
    /// </summary>
    private const int MaxAuthenticating = 64;

    /// <summary>
    /// The session bindings in progress, by <c>SessionId</c> ([MS-SMB2] 3.3.5.5:
    /// <c>Connection.PreauthSessionTable</c>).
    /// </summary>
    private readonly Dictionary<ulong, Binding> _bindings = [];

    private Negotiated Settled =>
        _negotiated ?? throw new SmbDisconnectException("request before NEGOTIATE");

    private bool Offers(Capabilities capability) => (Settled.Capabilities & capability) != 0;

    /// <summary>SMB 2.1 or later: the client says which in an SMB2 NEGOTIATE ([MS-SMB2] 3.3.5.3.1).</summary>
    private NegotiateResponse WildcardResponse()
    {
        var maxIO = _options.LargeMtu ? (uint)_options.MaxIOSize : 65536;
        return new NegotiateResponse
        {
            SecurityMode = SecurityMode.SigningEnabled | (_options.RequireSigning ? SecurityMode.SigningRequired : 0),
            Dialect = Dialect.Wildcard,
            ServerGuid = _options.ServerGuid,
            Capabilities = (_options.LargeMtu ? Capabilities.LargeMtu : 0)
                | (_options.Leasing ? Capabilities.Leasing : 0)
                | (_options.Shares.Any(share => share.IsDfs) ? Capabilities.Dfs : 0),
            MaxTransactSize = maxIO,
            MaxReadSize = maxIO,
            MaxWriteSize = maxIO,
            SystemTime = FileTime.Now,
        };
    }

    private Reply Negotiate(NegotiateRequest request)
    {
        if (_negotiated is not null)
        {
            throw new SmbDisconnectException("second NEGOTIATE");
        }

        var dialect = request.Dialects
            .Where(dialect => dialect.IsKnown() && _options.Dialects.Contains(dialect))
            .DefaultIfEmpty()
            .Max();
        if (dialect == 0)
        {
            return Reply.Error(NtStatus.NotSupported);
        }

        var smb3 = dialect.IsSmb3();
        var largeMtu = _options.LargeMtu && dialect >= Dialect.Smb21;
        bool ClientHas(Capabilities capability) => (request.Capabilities & capability) != 0;

        // [MS-SMB2] 3.3.5.4: persistent handles and directory leases when the client supports them too.
        var capabilities = (largeMtu ? Capabilities.LargeMtu : 0)
            | (_options.Leasing && dialect >= Dialect.Smb21 ? Capabilities.Leasing : 0)
            | (_options.Multichannel && smb3 ? Capabilities.MultiChannel : 0)
            | (_options.Shares.Any(share => share.IsDfs) ? Capabilities.Dfs : 0)
            | (_options.PersistentHandles && smb3 && ClientHas(Capabilities.PersistentHandles)
                ? Capabilities.PersistentHandles : 0)
            | (_options.Leasing && _options.DirectoryLeasing && smb3 && ClientHas(Capabilities.DirectoryLeasing)
                ? Capabilities.DirectoryLeasing : 0);
        var negotiated = new Negotiated
        {
            Request = request,
            Dialect = dialect,
            Signing = Crypto.SigningAlgorithms.ForDialect(dialect, null),
            SecurityMode = SecurityMode.SigningEnabled
                | (_options.RequireSigning ? SecurityMode.SigningRequired : 0),
            MaxIO = largeMtu ? (uint)_options.MaxIOSize : 65536,
        };
        var contexts = new List<NegotiateContext>();
        if (dialect == Dialect.Smb311)
        {
            negotiated = NegotiateContexts(negotiated, contexts);
        }
        else if (smb3 && ClientHas(Capabilities.Encryption) && _options.Ciphers.Contains(Cipher.Aes128Ccm))
        {
            negotiated = negotiated with { Cipher = Cipher.Aes128Ccm };
            capabilities |= Capabilities.Encryption;
        }

        _negotiated = negotiated with { Capabilities = capabilities };
        return new Reply(new NegotiateResponse
        {
            SecurityMode = negotiated.SecurityMode,
            Dialect = dialect,
            ServerGuid = _options.ServerGuid,
            Capabilities = capabilities,
            MaxTransactSize = negotiated.MaxIO,
            MaxReadSize = negotiated.MaxIO,
            MaxWriteSize = negotiated.MaxIO,
            SystemTime = FileTime.Now,
            Contexts = contexts,
        });
    }

    /// <summary>
    /// Settles what the contexts of a 3.1.1 request ask for ([MS-SMB2] 3.3.5.4), and makes those of the response.
    /// </summary>
    private Negotiated NegotiateContexts(Negotiated negotiated, List<NegotiateContext> contexts)
    {
        var hashes = false;
        contexts.Add(new PreauthIntegrityCapabilities { Salt = RandomNumberGenerator.GetBytes(32) });
        foreach (var context in negotiated.Request.Contexts)
        {
            switch (context)
            {
                case PreauthIntegrityCapabilities offer:
                    hashes = offer.HashAlgorithms.Contains(HashAlgorithmId.Sha512);
                    break;
                case EncryptionCapabilities offer:
                    Cipher? cipher = _options.Ciphers.Where(ours => offer.Ciphers.Contains(ours.Id()))
                        .Select(ours => (Cipher?)ours).FirstOrDefault();
                    negotiated = negotiated with { Cipher = cipher };
                    contexts.Add(new EncryptionCapabilities { Ciphers = [cipher?.Id() ?? CipherId.None] });
                    break;
                case SigningCapabilities offer:
                    var signing = _options.SigningAlgorithms.Where(ours => offer.Algorithms.Contains(ours.Id()))
                        .DefaultIfEmpty(SigningAlgorithm.AesCmac).First();
                    negotiated = negotiated with { Signing = signing };
                    contexts.Add(new SigningCapabilities { Algorithms = [signing.Id()] });
                    break;

                // The algorithms that both support, in the client's order.
                case CompressionCapabilities offer when _options.Compression is { } ours:
                    if (offer.Algorithms.Count == 0)
                    {
                        throw new StatusException(NtStatus.InvalidParameter);
                    }

                    var compression = CompressionContext.Negotiate(offer, ours);
                    negotiated = negotiated with { Compression = compression };
                    contexts.Add(new CompressionCapabilities
                    {
                        Algorithms = compression?.Algorithms ?? [CompressionAlgorithm.None],
                        Chained = compression?.Chained ?? false,
                    });
                    break;
                case OtherNegotiateContext { ContextType: OtherNegotiateContext.TransportCapabilitiesType } offer:
                    if (!offer.TryGetTransportFlags(out var flags))
                    {
                        throw new StatusException(NtStatus.InvalidParameter);
                    }

                    var accepted = _isSecureTransport && _options.DisableEncryptionOverSecureTransport
                        && (flags & OtherNegotiateContext.AcceptTransportLevelSecurity) != 0;
                    negotiated = negotiated with { AcceptTransportSecurity = accepted };
                    contexts.Add(OtherNegotiateContext.TransportCapabilities(
                        accepted ? OtherNegotiateContext.AcceptTransportLevelSecurity : 0));
                    break;
            }
        }

        return hashes ? negotiated : throw new StatusException(NtStatus.InvalidParameter);
    }

    private Reply SetUpSession(SessionSetupRequest request, Header header, ReadOnlyMemory<byte> raw)
    {
        if ((request.Flags & SessionSetupFlags.Binding) != 0)
        {
            return BindSession(request, header, raw);
        }

        Session session;
        if (header.SessionId == 0)
        {
            var authenticating = _state.Sessions.Values.Count(
                other => other.Keys is null && other.Channels.ContainsKey(this));
            if (authenticating >= MaxAuthenticating)
            {
                throw new StatusException(NtStatus.InsufficientResources);
            }

            session = new Session(_state.AllocateSessionId())
            {
                Preauth = _preauth,
                Dialect = Settled.Dialect,
                ClientGuid = Settled.ClientGuid,
                Channels = { [this] = null },
            };
            _state.Sessions.Add(session.Id, session);
        }
        else
        {
            session = FindSession(header.SessionId) ?? throw new StatusException(NtStatus.UserSessionDeleted);
        }

        // [MS-SMB2] 3.3.5.5.2: an established session, or an expired one, reauthenticates and keeps its keys.
        var acceptor = session.Acceptor ??= NewAcceptor();
        if (!acceptor.TryBegin())
        {
            // The step of another channel is running.
            throw new StatusException(NtStatus.RequestNotAccepted);
        }

        if (Settled.Dialect == Dialect.Smb311 && session.Keys is null)
        {
            session.Preauth = session.Preauth.Append(raw.Span);
        }

        return WaitFor(
            acceptor, request, step => Authenticated(session, request, step) with { SessionId = session.Id });
    }

    private Acceptor NewAcceptor() => new(_options.SecurityContextFactory, _options.Security)
    {
        AllowAnonymous = _options.AllowAnonymous,
        UnknownUsersAreGuests = _options.UnknownUsersAreGuests,
    };

    private static Reply WaitFor(
        Acceptor acceptor, SessionSetupRequest request, Func<SecurityStep?, Reply> complete) =>
        Reply.Error(NtStatus.Pending) with
        {
            Step = new AuthenticationStep(acceptor, request.SecurityBuffer, complete),
        };

    private static Reply SessionReply(NtStatus status, SecurityStep step, SessionFlags flags = 0) =>
        new(status, new SessionSetupResponse { SessionFlags = flags, SecurityBuffer = step.Token });

    /// <summary>The reply to a step of a new session, or of a reauthentication.</summary>
    private Reply Authenticated(Session session, SessionSetupRequest request, SecurityStep? result)
    {
        if (result is { IsComplete: false } more)
        {
            return SessionReply(NtStatus.MoreProcessingRequired, more);
        }

        if (result is not { } step || session.Acceptor?.Result() is not { } identity)
        {
            var status = result is not null && session.IsReauthenticating
                ? NtStatus.AccessDenied
                : NtStatus.LogonFailure;

            // The keys it may have still protect the response.
            _loggedOff.Add(session);
            throw new StatusException(status);
        }

        var (user, sessionKey, flags) = identity;
        Reply reply;
        try
        {
            if (session.Keys is not null)
            {
                // The same user must reauthenticate.
                if (session.IsUnproven != (flags != 0)
                    || !user.Equals(session.User, StringComparison.OrdinalIgnoreCase))
                {
                    _loggedOff.Add(session);
                    throw new StatusException(NtStatus.AccessDenied);
                }

                flags |= session.EncryptData ? SessionFlags.EncryptData : 0;
                reply = SessionReply(NtStatus.Success, step, flags) with { ForceSign = !session.IsUnproven };
            }
            else
            {
                var negotiated = Settled;
                session.EncryptData = _options.EncryptSessions && !negotiated.AcceptTransportSecurity;
                session.IsUnproven = flags != 0;
                if (session.EncryptData && (negotiated.Cipher is null || session.IsUnproven))
                {
                    _state.RemoveSession(session);
                    throw new StatusException(NtStatus.AccessDenied);
                }

                session.Keys = SessionKeys.Derive(
                    negotiated.Dialect, sessionKey, session.Preauth, negotiated.Cipher, negotiated.Signing);
                session.SigningRequired = !session.IsUnproven && (_options.RequireSigning
                    || (request.SecurityMode & SecurityMode.SigningRequired) != 0);
                session.User = user;
                flags |= session.EncryptData ? SessionFlags.EncryptData : 0;
                reply = SessionReply(NtStatus.Success, step, flags) with
                {
                    ForceSign = !session.IsUnproven && (negotiated.Dialect.IsSmb3() || session.SigningRequired),
                };
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }

        session.Acceptor?.Dispose();
        session.Acceptor = null;
        session.ExpiresAt = _options.SessionLifetime is { } lifetime ? Clock.Now + lifetime : null;
        _isLoggedIn = true;
        EndPreviousSession(request.PreviousSessionId, session);
        return reply;
    }

    /// <summary>
    /// A client that lost its connection established a new session and names the old one ([MS-SMB2] 3.3.5.5.3): the
    /// connections of that one close now, so that its durable opens wait for the client at once instead of when the
    /// server notices. Only for the same user.
    /// </summary>
    private void EndPreviousSession(ulong previous, Session session)
    {
        if (previous == 0 || previous == session.Id
            || _state.Sessions.GetValueOrDefault(previous) is not { Acceptor: null } old
            || !old.User.Equals(session.User, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        foreach (var connection in old.Channels.Keys)
        {
            if (connection != this)
            {
                connection.Close();
            }
        }
    }

    /// <summary>
    /// Binds an established session to this connection, a new channel ([MS-SMB2] 3.3.5.5). The session's key signs the
    /// requests and the intermediate responses; the channel's own key, from this authentication of the same user, signs
    /// the final response and what follows on this connection.
    /// </summary>
    private Reply BindSession(SessionSetupRequest request, Header header, ReadOnlyMemory<byte> raw)
    {
        var negotiated = Settled;
        if (!negotiated.Dialect.IsSmb3() || !_options.Multichannel)
        {
            return Reply.Error(NtStatus.RequestNotAccepted);
        }

        if (_state.Sessions.GetValueOrDefault(header.SessionId) is not { } session)
        {
            return Reply.Error(NtStatus.UserSessionDeleted);
        }

        if (session.IsUnproven)
        {
            return Reply.Error(NtStatus.NotSupported);
        }

        if (session.Dialect != negotiated.Dialect || !header.IsSigned)
        {
            return Reply.Error(NtStatus.InvalidParameter);
        }

        if (session.ClientGuid != negotiated.ClientGuid)
        {
            return Reply.Error(NtStatus.UserSessionDeleted);
        }

        if (!session.IsValid || session.Channels.ContainsKey(this))
        {
            return Reply.Error(NtStatus.RequestNotAccepted);
        }

        if (session.IsExpired)
        {
            return Reply.Error(NtStatus.NetworkSessionExpired);
        }

        if (session.Keys?.Signer.Verify(raw.Span) != true)
        {
            return Reply.Error(NtStatus.AccessDenied);
        }

        if (!_bindings.TryGetValue(session.Id, out var binding))
        {
            binding = new Binding(NewAcceptor()) { Preauth = _preauth };
            _bindings.Add(session.Id, binding);
        }

        binding.Preauth = binding.Preauth.Append(raw.Span);
        return binding.Acceptor.TryBegin()
            ? WaitFor(binding.Acceptor, request, step => Bound(session, binding, step) with { SessionId = session.Id })
            : Reply.Error(NtStatus.RequestNotAccepted);
    }

    private Reply Bound(Session session, Binding binding, SecurityStep? result)
    {
        if (result is { IsComplete: false } more && session.Keys is { } keys)
        {
            return SessionReply(NtStatus.MoreProcessingRequired, more) with { Signer = keys.Signer };
        }

        _bindings.Remove(session.Id);
        using var acceptor = binding.Acceptor;
        if (result is not { IsComplete: true } step || acceptor.Result() is not { } identity)
        {
            throw new StatusException(NtStatus.LogonFailure);
        }

        var (user, sessionKey, _) = identity;
        try
        {
            if (!user.Equals(session.User, StringComparison.OrdinalIgnoreCase))
            {
                throw new StatusException(NtStatus.NotSupported);
            }

            // The session may have ended during the step.
            if (!_state.Sessions.ContainsKey(session.Id))
            {
                throw new StatusException(NtStatus.UserSessionDeleted);
            }

            var channel = SessionKeys.Derive(
                Settled.Dialect, sessionKey, binding.Preauth, cipher: null, Settled.Signing);
            session.Channels.Add(this, channel);
            _isLoggedIn = true;
            return SessionReply(NtStatus.Success, step) with { Signer = channel.Signer };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    private Reply LogOff(Session session)
    {
        foreach (var open in session.Opens.Values.ToList())
        {
            _state.FinishOpen(open);
        }

        // Its keys still protect the response.
        _loggedOff.Add(session);
        return new Reply(new LogoffResponse());
    }

    private Reply ConnectTree(Session session, TreeConnectRequest request)
    {
        var negotiated = Settled;

        // \\server\share, and nothing after it: a proxy between must not read another share in it than we do.
        if (request.Path.Trim('\\').Split('\\') is not [_, var name])
        {
            throw new StatusException(NtStatus.BadNetworkName);
        }

        SmbShare? share = null;
        TreeConnectResponse response;
        var encrypt = false;
        if (name.Equals("IPC$", StringComparison.OrdinalIgnoreCase))
        {
            response = new TreeConnectResponse
            {
                ShareType = ShareType.Pipe,
                ShareFlags = ShareFlags.NoCaching,
                MaximalAccess = AccessMask.FileGenericRead | AccessMask.FileGenericWrite,
            };
        }
        else
        {
            share = _options.FindShare(name) ?? throw new StatusException(NtStatus.BadNetworkName);

            // QUIC's security takes the place of SMB encryption.
            encrypt = share.Encrypt && !negotiated.AcceptTransportSecurity;
            if (encrypt && (session.IsUnproven || !negotiated.Dialect.IsSmb3() || negotiated.Cipher is null))
            {
                throw new StatusException(NtStatus.AccessDenied);
            }

            response = new TreeConnectResponse
            {
                ShareType = ShareType.Disk,
                ShareFlags = (encrypt ? ShareFlags.EncryptData : 0)
                    | (share.CompressData && negotiated.Compression is not null ? ShareFlags.CompressData : 0)
                    | (share.IsDfs ? ShareFlags.Dfs | ShareFlags.DfsRoot : 0),
                Capabilities = (share.IsDfs ? ShareCapabilities.Dfs : 0)
                    | (share.ContinuouslyAvailable && negotiated.Dialect.IsSmb3()
                        ? ShareCapabilities.ContinuousAvailability : 0),
                MaximalAccess = MaximalAccess(share),
            };
        }

        var tree = new TreeConnect(session.NextTreeId++, share, encrypt);
        session.Trees.Add(tree.Id, tree);
        return new Reply(response) { TreeId = tree.Id };
    }

    private Reply DisconnectTree(in Request request)
    {
        var tree = request.Tree;
        request.Session.Trees.Remove(tree.Id);
        foreach (var open in request.Session.Opens.Values.Where(open => open.Tree == tree).ToList())
        {
            _state.FinishOpen(open);
        }

        return new Reply(new TreeDisconnectResponse());
    }

    private static AccessMask MaximalAccess(SmbShare share) =>
        share.ReadOnly ? AccessMask.FileGenericRead | AccessMask.FileExecute : AccessMask.FileAllAccess;

    /// <summary>A session binding in progress.</summary>
    private sealed class Binding(Acceptor acceptor)
    {
        public Acceptor Acceptor { get; } = acceptor;

        public PreauthHash Preauth { get; set; } = new();
    }
}
