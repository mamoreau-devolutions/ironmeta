using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;

namespace Devolutions.IronSmb;

/// <summary>What <see cref="SmbSession.RefreshChannelsAsync"/> changed.</summary>
/// <param name="Added">The new channels.</param>
/// <param name="Removed">
/// How many channels were dropped: closed, or on an address the server no longer reports.
/// </param>
public sealed record ChannelRefresh(IReadOnlyList<SmbClient> Added, int Removed);

/// <summary>
/// An authenticated session. Safe to use from several threads. Disposing it logs off, and leaves the connection open.
/// </summary>
public sealed class SmbSession : IRequestSession, IAsyncDisposable
{
    /// <summary>
    /// How often Windows clients ask a server for its interfaces again ([MS-SMB2] 3.2.2.3), for
    /// <see cref="WatchInterfacesAsync"/>.
    /// </summary>
    public static readonly TimeSpan InterfaceQueryPeriod = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long a dispose waits for the server's answer, which only matters when there is no request timeout.
    /// </summary>
    internal static readonly TimeSpan DisposeTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// How long to wait for a connection to an interface. The authentication that follows may take longer.
    /// </summary>
    private static readonly TimeSpan InterfaceConnectTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Connections an interface gets: several when it spreads them over its processors (RSS), one otherwise.
    /// </summary>
    private const int RssConnections = 4;

    private readonly SessionGate _gate = new();
    private readonly object _lock = new();

    /// <summary>
    /// The connections of the session ([MS-SMB2] 3.2.1.8): the first is the one that set it up. Replaced, not changed.
    /// </summary>
    private volatile Channel[] _channels;
    private SmbCredential _credential;
    private long _generation;
    private int _turn;
    private int _channelSequence;
    private int _loggedOff;

    internal SmbSession(SmbClient client, SessionInfo info, SmbCredential credential)
    {
        Client = client;
        Info = info;
        _credential = credential;
        var crypto = SessionCrypto.FromSession(info);
        client.Connection.RegisterSession(info.SessionId, crypto);
        _channels = [new Channel(client, crypto)];
    }

    public SmbClient Client { get; }

    public SessionInfo Info { get; }

    public ulong SessionId => Info.SessionId;

    uint IRequestSession.MaxIOSize =>
        Math.Min(Client.MaxTransactSize, Math.Min(Client.MaxReadSize, Client.MaxWriteSize));

    /// <summary>Whether every message of the session is encrypted.</summary>
    public bool IsEncrypted => Info.EncryptData;

    /// <summary>How many times the session was reauthenticated.</summary>
    public long Reauthentications => Interlocked.Read(ref _generation);

    /// <summary>
    /// <c>Session.ChannelSequence</c> ([MS-SMB2] 3.2.7.1): how many of the session's channels were lost (modulo 2^16).
    /// </summary>
    public ushort ChannelSequence => unchecked((ushort)Volatile.Read(ref _channelSequence));

    /// <summary>Number of open connections of the session (1 without multichannel).</summary>
    public int ChannelCount => _channels.Count(c => c.Client.IsConnected);

    /// <summary>
    /// The session's application key, for protocols layered on SMB (such as DCE/RPC over named pipes); null for guest
    /// and anonymous sessions. The caller clears it.
    /// </summary>
    public byte[]? GetApplicationKey() => Info.Keys?.GetApplicationKey();

    /// <summary>
    /// Reauthenticates the session ([MS-SMB2] 3.2.4.2.3.1). Requests that fail with
    /// <c>STATUS_NETWORK_SESSION_EXPIRED</c> do this by themselves, then are sent again. A reauthentication that fails
    /// ends the session ([MS-SMB2] 3.2.5.1.9).
    /// </summary>
    /// <param name="credential">
    /// Another credential of the same user (after a password change, say), which later reauthentications use; the
    /// session's when null. The server refuses another user.
    /// </param>
    /// <param name="cancellationToken">
    /// Stops waiting. The reauthentication goes on: the other requests of the session need it.
    /// </param>
    public Task ReauthenticateAsync(SmbCredential? credential = null, CancellationToken cancellationToken = default) =>
        ReauthenticateAfterAsync(null, credential).Observed().WaitAsync(cancellationToken);

    /// <summary>
    /// Sends any request of this session and returns its final response, even an error: what a proxy that terminated a
    /// client's session forwards. It has no timeout: that client knows how long to wait.
    /// </summary>
    /// <param name="body">The request.</param>
    /// <param name="treeId">0 for requests outside a tree.</param>
    /// <param name="encrypt">
    /// Encrypts the request also when the session is not (a tree whose TREE_CONNECT response asked for it).
    /// </param>
    /// <param name="flags">Header flags.</param>
    /// <param name="cancellationToken">Cancels the request on the server.</param>
    public async Task<RawResponse> RequestRawAsync(
        RequestBody body,
        uint treeId = 0,
        bool encrypt = false,
        HeaderFlags flags = HeaderFlags.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(body);
        var response = await SendAsync(body, treeId, encrypt, flags, false, true, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return new RawResponse(response.Header, response.Body, response.Encrypted);
    }

    /// <summary>
    /// A file of what someone else opened on this session with <see cref="RequestRawAsync"/>, as a proxy does for its
    /// client. Closing or disposing the file only ends its use here, and its tree is not disconnected either: whoever
    /// opened them does that.
    /// </summary>
    public SmbFile Borrow(LentOpen open)
    {
        ArgumentNullException.ThrowIfNull(open);
        return SmbTree.Borrow(this, open);
    }

    /// <summary>Connects to a share, by name (<c>data</c>) or path (<c>\\server\data</c>).</summary>
    public async Task<SmbTree> ConnectTreeAsync(string share, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(share);
        var path = share.StartsWith(@"\\", StringComparison.Ordinal)
            ? share
            : $@"\\{Client.ServerName}\{share.TrimStart('\\', '/')}";
        var response = await SendAsync(new TreeConnectRequest { Path = path }, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        var body = response.Expect<TreeConnectResponse>(Command.TreeConnect);
        var info = Client.ConnectionInfo;

        // A connection whose transport security replaces SMB encryption does not encrypt the share either.
        var encrypt = (body.ShareFlags & ShareFlags.EncryptData) != 0
            && info.Dialect.IsSmb3()
            && !info.AcceptTransportSecurity;
        if (encrypt && Info.Keys?.ClientToServer is null)
        {
            // Nobody else knows of it; the server closes it with the session when it wants that encrypted too.
            await new SmbTree(this, response.Header.TreeId, false, body, path).DisposeAsync().ConfigureAwait(false);
            throw new SmbProtocolException("the share requires encryption, which is not available");
        }

        var tree = new SmbTree(this, response.Header.TreeId, encrypt, body, path);
        if (info.NeedsValidation
            && Info.Keys is not null
            && tree.ShareType != ShareType.Print)
        {
            try
            {
                await ValidateNegotiateAsync(tree, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                // [MS-SMB2] 3.2.5.14.12: neither its sessions nor the connection are to be trusted.
                Client.Connection.Close($"the negotiation could not be validated: {e.Message}");
                throw;
            }
            catch
            {
                await tree.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        return tree;
    }

    /// <summary>
    /// Lists the shares of the server, hidden ones (<c>C$</c>, <c>IPC$</c>...) included, through srvsvc
    /// <c>NetrShareEnum</c> on the <c>\PIPE\srvsvc</c> named pipe ([MS-SRVS] 3.1.4.8). An ordinary user may do it.
    /// <see cref="ShareInfo1.IsDisk"/> and <see cref="ShareInfo1.IsSpecial"/> tell the shares apart.
    /// </summary>
    /// <exception cref="SmbStatusException">
    /// The server refused; <see cref="SmbStatusException.IsAccessDenied"/> when the user may not reach the pipe.
    /// </exception>
    /// <exception cref="SmbRpcException">
    /// The call failed; <see cref="SmbRpcException.IsAccessDenied"/> when the user may not list the shares.
    /// </exception>
    public async Task<IReadOnlyList<ShareInfo1>> ListSharesAsync(CancellationToken cancellationToken = default)
    {
        var ipc = await ConnectTreeAsync("IPC$", cancellationToken).ConfigureAwait(false);
        await using (ipc.ConfigureAwait(false))
        {
            var pipe = await ipc.OpenAsync("srvsvc", SmbOpenOptions.Pipe, cancellationToken).ConfigureAwait(false);
            await using (pipe.ConfigureAwait(false))
            {
                var rpc = await PipeRpc.BindAsync(pipe, SyntaxId.Srvsvc, cancellationToken).ConfigureAwait(false);
                var request = new NetShareEnumRequest { ServerName = $@"\\{Client.ServerName}" };
                var stub = await rpc.CallAsync(
                    "NetrShareEnum", NetShareEnumRequest.Opnum, request.Encode(), cancellationToken)
                    .ConfigureAwait(false);
                var response = NetShareEnumResponse.Decode(stub);
                return response.Status == 0
                    ? response.Shares
                    : throw new SmbRpcException("NetrShareEnum", response.Status);
            }
        }
    }

    /// <summary>
    /// Asks the server for a DFS referral ([MS-DFSC] 3.1.4.2) for <paramref name="path"/> (<c>\\server\share\path</c>,
    /// or with one leading backslash), over <c>IPC$</c>.
    /// </summary>
    public async Task<DfsReferralResponse> GetDfsReferralAsync(
        string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var name = $@"\{path.TrimStart('\\', '/').Replace('/', '\\')}";
        var output = await IpcControlAsync(
            ControlCode.DfsGetReferrals,
            new DfsReferralRequest { RequestFileName = name }.Encode(),
            65535,
            cancellationToken).ConfigureAwait(false);
        return DfsReferralResponse.Decode(output.Span);
    }

    /// <summary>
    /// The server's network interfaces ([MS-SMB2] 3.2.4.20.10), for <see cref="AddChannelAsync"/>. An interface the
    /// server reports without a port gets the port of this connection.
    /// </summary>
    public async Task<IReadOnlyList<NetworkInterfaceInfo>> GetNetworkInterfacesAsync(
        CancellationToken cancellationToken = default)
    {
        var output = await IpcControlAsync(
            ControlCode.QueryNetworkInterfaceInfo, ReadOnlyMemory<byte>.Empty, 65536, cancellationToken)
            .ConfigureAwait(false);
        var port = Client.Peer?.Port ?? Client.Port;
        return
        [
            .. NetworkInterfaceInfo.DecodeList(output.Span).Select(i => i.Address.Port != 0
                ? i
                : i with { Address = new IPEndPoint(i.Address.Address, port) }),
        ];
    }

    /// <summary>
    /// Binds <paramref name="client"/>, a new connection to the same server, to this session ([MS-SMB2] 3.2.4.1.7):
    /// requests then take turns on the session's connections, and the session goes on while one of them is open. The
    /// client must have negotiated the same SMB 3.x dialect with the same options (their <c>ClientGuid</c>), and the
    /// server must support multichannel. The session's credential authenticates the binding.
    /// </summary>
    public async Task BindAsync(SmbClient client, CancellationToken cancellationToken = default) =>
        await BindAsync(client, 0, false, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Connects to <paramref name="address"/> (one of <see cref="GetNetworkInterfacesAsync"/>, say) with the session's
    /// options and binds the new connection to the session (see <see cref="BindAsync(SmbClient, CancellationToken)"/>).
    /// </summary>
    public Task<SmbClient> AddChannelAsync(IPEndPoint address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        return AddChannelAsync(address, 0, null, cancellationToken);
    }

    /// <summary>
    /// Adds channels on the server's interfaces ([MS-SMB2] 3.2.4.1.7) until the session has
    /// <paramref name="maxChannels"/> connections: the fastest interfaces first, RSS-capable ones before the others,
    /// one connection per interface, then more on the RSS-capable ones (up to four each). The link speeds weigh the
    /// choice of channel for each request. An interface that cannot be reached within five seconds is skipped, and so
    /// are IPv6 link-local addresses, which need a scope the server cannot give. Returns the new channels.
    /// </summary>
    public async Task<IReadOnlyList<SmbClient>> ConnectInterfacesAsync(
        int maxChannels, CancellationToken cancellationToken = default)
    {
        var interfaces = await GetNetworkInterfacesAsync(cancellationToken).ConfigureAwait(false);
        return await ConnectInterfacesAsync(interfaces, maxChannels, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Follows the server's interfaces ([MS-SMB2] 3.2.6.3): asks for them again, drops the channels that are closed or
    /// whose address the server no longer reports (the first connection stays), updates the link speeds of the others,
    /// then adds channels as <see cref="ConnectInterfacesAsync(int, CancellationToken)"/> does, on new interfaces too.
    /// </summary>
    public async Task<ChannelRefresh> RefreshChannelsAsync(
        int maxChannels, CancellationToken cancellationToken = default)
    {
        var interfaces = await GetNetworkInterfacesAsync(cancellationToken).ConfigureAwait(false);
        List<Channel> removed;
        lock (_lock)
        {
            removed =
            [
                .. _channels.Skip(1).Where(c => !c.Client.IsConnected
                    || (c.Client.Peer is { } peer && !interfaces.Any(i => i.Address.Address.Equals(peer.Address)))),
            ];
            _channels = [.. _channels.Except(removed)];
        }

        foreach (var channel in removed)
        {
            // The session goes on: what waits there goes again on another channel, if it may.
            Volatile.Write(ref channel.IsDropped, true);
            channel.Client.Connection.UnregisterSession(SessionId, goesOn: true);
            if (channel.IsOwned)
            {
                // Its keys are left to the garbage collector: a request may be about to be signed.
                channel.Client.Dispose();
            }
        }

        var added = await ConnectInterfacesAsync(interfaces, maxChannels, cancellationToken).ConfigureAwait(false);
        return new ChannelRefresh(added, removed.Count);
    }

    /// <summary>
    /// Calls <see cref="RefreshChannelsAsync"/> every <paramref name="period"/> (Windows does every
    /// <see cref="InterfaceQueryPeriod"/>) until cancelled, or until the session has no connection left. A refresh that
    /// fails is tried again at the next period.
    /// </summary>
    public async Task WatchInterfacesAsync(int maxChannels, TimeSpan period, CancellationToken cancellationToken)
    {
        while (ChannelCount != 0)
        {
            await Task.Delay(period, cancellationToken).ConfigureAwait(false);
            try
            {
                await RefreshChannelsAsync(maxChannels, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (IsConnectionFailure(e))
            {
                // Again at the next period.
            }
        }
    }

    /// <summary>
    /// Sets up a session on <paramref name="client"/> (a new connection, see <see cref="SmbClient.ReconnectAsync"/>)
    /// with this session's credential, naming this session as the one it replaces (<c>PreviousSessionId</c>).
    /// </summary>
    public Task<SmbSession> ReestablishAsync(SmbClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        return client.AuthenticateAsync(CurrentCredential(), SessionId, cancellationToken);
    }

    /// <summary>Logs the session off. Its open files and shares are gone.</summary>
    /// <param name="cancellationToken">Stops waiting. The session is logged off all the same.</param>
    public Task LogoffAsync(CancellationToken cancellationToken = default) =>
        Interlocked.Exchange(ref _loggedOff, 1) == 0
            ? LogoffOnceAsync().Observed().WaitAsync(cancellationToken)
            : Task.CompletedTask;

    private async Task LogoffOnceAsync()
    {
        foreach (var channel in _channels)
        {
            channel.Client.Connection.BeginLogoff(SessionId);
        }

        try
        {
            var channel = NextChannel();
            var response = await channel.Client.Connection.SendAsync(
                MakeRequest(channel, new LogoffRequest(), 0, false, HeaderFlags.None, false, false, null, null),
                CancellationToken.None).ConfigureAwait(false);
            response.Check(Command.Logoff);
        }
        finally
        {
            // Left to the garbage collector when an answer may still need them.
            if (!Forget())
            {
                Info.Keys?.Dispose();
            }
        }
    }

    /// <summary>Logs the session off, unless its connection is lost.</summary>
    public async ValueTask DisposeAsync()
    {
        using var limit = new CancellationTokenSource(DisposeTimeout);
        try
        {
            await LogoffAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (IsConnectionFailure(e) || e is OperationCanceledException)
        {
            // The server ends the session with the connection.
        }
    }

    /// <summary>
    /// The failures that a connection, a server or a peer can cause, as opposed to a caller's mistake.
    /// </summary>
    internal static bool IsConnectionFailure(Exception e) => e is IOException
        or SocketException
        or WireFormatException
        or TimeoutException
        or ObjectDisposedException
        or System.Security.Authentication.AuthenticationException;

    /// <summary>
    /// Sends a request of this session. A channel that is lost, <c>STATUS_FILE_NOT_AVAILABLE</c> and
    /// <c>STATUS_NETWORK_SESSION_EXPIRED</c> ([MS-SMB2] 3.2.5.1.9) make it go again, when that is safe.
    /// </summary>
    internal async Task<Response> SendAsync(
        RequestBody body,
        uint treeId = 0,
        bool encrypt = false,
        HeaderFlags flags = HeaderFlags.None,
        bool compress = false,
        bool waits = false,
        TaskCompletionSource? accepted = null,
        CancellationToken cancellationToken = default)
    {
        var replays = new Replays(flags);
        while (true)
        {
            var gate = await _gate.EnterSharedAsync(cancellationToken).ConfigureAwait(false);
            var generation = Reauthentications;
            var channel = NextChannel();
            Interlocked.Increment(ref channel.InFlight);
            Response response;
            try
            {
                // The gate goes with the request, which releases it once written.
                response = await channel.Client.Connection.SendAsync(
                    MakeRequest(channel, body, treeId, encrypt, flags, compress, waits, accepted, gate),
                    cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (SmbConnectionClosedException) when (CanReplay(channel, body, waits) && replays.AfterLoss())
            {
                // [MS-SMB2] 3.2.7.1: the request goes again on another channel, marked as a replay.
                flags |= HeaderFlags.ReplayOperation;
                continue;
            }
            finally
            {
                Interlocked.Decrement(ref channel.InFlight);
            }

            switch (response.Header.Status)
            {
                // [MS-SMB2] 3.2.5.12, 3.2.5.14, 3.2.5.18: an older ChannelSequence than the open's, or a replay while
                // requests from before a channel was lost still run (3.3.5.2.10); the request goes again.
                case NtStatus.FileNotAvailable when Client.Dialect.IsSmb3()
                    && await replays.AfterRefusalAsync(body, cancellationToken).ConfigureAwait(false):
                    flags |= HeaderFlags.ReplayOperation;
                    continue;
                case NtStatus.NetworkSessionExpired when replays.AfterExpiry():
                    await ReauthenticateAfterAsync(generation, null).Observed().WaitAsync(cancellationToken)
                        .ConfigureAwait(false);
                    continue;
                // The one that went before its channel was lost closed it.
                case NtStatus.FileClosed when body is CloseRequest && (flags & HeaderFlags.ReplayOperation) != 0:
                case NtStatus.NetworkNameDeleted
                    when body is TreeDisconnectRequest && (flags & HeaderFlags.ReplayOperation) != 0:
                    return response with { Header = response.Header with { Status = NtStatus.Success } };
                default:
                    return response;
            }
        }
    }

    private Request MakeRequest(
        Channel channel,
        RequestBody body,
        uint treeId,
        bool encrypt,
        HeaderFlags flags,
        bool compress,
        bool waits,
        TaskCompletionSource? accepted,
        IDisposable? gate)
    {
        var info = Client.ConnectionInfo;
        return new Request(body)
        {
            SessionId = SessionId,
            TreeId = treeId,
            Session = channel.Crypto,
            Encrypt = encrypt || IsEncrypted,
            Flags = flags,
            Compress = compress,
            Waits = waits,
            Accepted = accepted,
            ChannelSequence = info.SupportsMultichannel || info.SupportsPersistentHandles
                ? () => ChannelSequence
                : null,
            Gate = gate,
        };
    }

    private SmbCredential CurrentCredential()
    {
        lock (_lock)
        {
            return _credential;
        }
    }

    /// <summary>
    /// Whether a request that failed with its connection goes again on another channel: another one is open (SMB 3.x
    /// multichannel), and sending it twice is safe (a CREATE only with a <c>CreateGuid</c>; no LOCK, no
    /// QUERY_DIRECTORY, whose entries come once, and nothing on a pipe, <paramref name="waits"/>, whose bytes do too).
    /// </summary>
    private bool CanReplay(Channel channel, RequestBody body, bool waits)
    {
        if ((channel.Client.IsConnected && !Volatile.Read(ref channel.IsDropped)) || !Client.Dialect.IsSmb3())
        {
            return false;
        }

        CountLoss(channel);
        var replayable = body switch
        {
            CreateRequest create => CreateContext.Find(
                create.Contexts, CreateContext.DurableHandleRequestV2) is not null,
            ReadRequest or WriteRequest or IoctlRequest => !waits,
            LockRequest or QueryDirectoryRequest or NegotiateRequest or SessionSetupRequest or LogoffRequest
                or CancelRequest => false,
            _ => true,
        };
        return replayable && ChannelCount > 0;
    }

    /// <summary>Counts a lost channel once in <see cref="ChannelSequence"/>.</summary>
    private void CountLoss(Channel channel)
    {
        if (Interlocked.Exchange(ref channel.Lost, 1) == 0)
        {
            Interlocked.Increment(ref _channelSequence);
        }
    }

    /// <summary>
    /// The channel for the next request: of the open channels, the one with the fewest requests in flight for its link
    /// speed; channels that tie take turns.
    /// </summary>
    private Channel NextChannel()
    {
        var channels = _channels;
        if (channels.Length == 1)
        {
            return channels[0];
        }

        var open = channels.Where(c => c.Client.IsConnected).ToArray();
        if (open.Length != channels.Length)
        {
            // Lost with no request on them, perhaps: nothing else tells of it.
            foreach (var lost in channels.Except(open))
            {
                CountLoss(lost);
            }
        }

        if (open.Length == 0)
        {
            return channels[0];
        }

        var turn = unchecked((uint)Interlocked.Increment(ref _turn));
        var best = open[turn % open.Length];
        var (bestInFlight, bestSpeed) = best.Load;
        for (uint offset = 1; offset < open.Length; offset++)
        {
            var candidate = open[(turn + offset) % open.Length];
            var (inFlight, speed) = candidate.Load;
            if (inFlight * bestSpeed < bestInFlight * speed)
            {
                (best, bestInFlight, bestSpeed) = (candidate, inFlight, speed);
            }
        }

        return best;
    }

    /// <summary>
    /// Reauthenticates, unless another request already did since <paramref name="generation"/> (null forces it). It has
    /// no cancellation: the server refuses the session's requests until it ends.
    /// </summary>
    private async Task ReauthenticateAfterAsync(long? generation, SmbCredential? credential)
    {
        // Before anything that waits, after which this may run on another thread.
        credential = credential?.WithCapturedUser();
        using var gate = await _gate.EnterExclusiveAsync(CancellationToken.None).ConfigureAwait(false);
        if (generation is { } known && known != Reauthentications)
        {
            return;
        }

        credential ??= CurrentCredential();

        while (true)
        {
            // The first channel may be lost.
            var channel = NextChannel();
            var client = channel.Client;
            using var setup = SessionSetup.Reauthenticate(
                client.ConnectionInfo, client.CredentialHere(credential), client.SecurityContextFactory, SessionId);
            try
            {
                var step = await client.RunSessionSetupAsync(
                    setup, channel.Crypto, IsEncrypted, CancellationToken.None).ConfigureAwait(false);
                if (step is not SessionStep.Reauthenticated)
                {
                    throw new SmbProtocolException("unexpected end of the reauthentication");
                }

                break;
            }
            catch (SmbConnectionClosedException) when (!client.IsConnected && ChannelCount > 0)
            {
                // Lost meanwhile: the session goes on over its other channels ([MS-SMB2] 3.2.7.1).
            }
            catch
            {
                // The server removed the session.
                Forget();
                throw;
            }
        }

        lock (_lock)
        {
            _credential = credential;
        }

        Interlocked.Increment(ref _generation);
    }

    private async Task<Channel> BindAsync(
        SmbClient client, ulong speed, bool owned, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        var info = client.ConnectionInfo;
        if (!Client.ConnectionInfo.SupportsMultichannel || !info.SupportsMultichannel)
        {
            throw new NotSupportedException("the server does not support multichannel");
        }

        if (info.Dialect != Client.Dialect || info.ClientGuid != Client.ConnectionInfo.ClientGuid)
        {
            throw new ArgumentException(
                "a channel must negotiate the session's dialect with the same options", nameof(client));
        }

        if (Info.Keys is not { } keys)
        {
            throw new InvalidOperationException("guest and anonymous sessions have no channels");
        }

        using var gate = await _gate.EnterSharedAsync(cancellationToken).ConfigureAwait(false);
        using var setup = SessionSetup.Bind(
            info, client.CredentialHere(CurrentCredential()), client.SecurityContextFactory, SessionId, keys.Signer);

        // The session's key signs the binding requests, which are never encrypted ([MS-SMB2] 3.2.4.1.1).
        var binding = new SessionCrypto
        {
            Signer = keys.Signer,
            SigningRequired = true,
            SignRequests = true,
            SignTreeConnects = true,
        };
        var step = await client.RunSessionSetupAsync(setup, binding, false, cancellationToken).ConfigureAwait(false);
        if (step is not SessionStep.Bound { Signer: var signer })
        {
            throw new SmbProtocolException("the session binding ended without a channel");
        }

        // The channel signs with its own key and encrypts with the session's.
        var crypto = _channels[0].Crypto with { Signer = signer, SignRequests = true, SignTreeConnects = true };
        client.Connection.Breaks = Client.Connection.Breaks;
        client.Connection.RegisterSession(SessionId, crypto);
        var channel = new Channel(client, crypto) { Speed = speed, IsOwned = owned };
        lock (_lock)
        {
            _channels = [.. _channels, channel];
        }

        return channel;
    }

    private async Task<SmbClient> AddChannelAsync(
        IPEndPoint address, ulong speed, TimeSpan? reachTimeout, CancellationToken cancellationToken)
    {
        var client = await Client.ConnectOtherAsync(address, reachTimeout, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            await BindAsync(client, speed, true, cancellationToken).ConfigureAwait(false);
            Client.Own(client);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private async Task<IReadOnlyList<SmbClient>> ConnectInterfacesAsync(
        IReadOnlyList<NetworkInterfaceInfo> interfaces, int maxChannels, CancellationToken cancellationToken)
    {
        static bool HasRss(NetworkInterfaceInfo i) => (i.Capability & InterfaceCapability.RssCapable) != 0;

        var candidates = interfaces
            .Where(i => !i.Address.Address.IsIPv6LinkLocal || i.Address.Address.ScopeId != 0)
            .DistinctBy(i => i.Address)
            .OrderByDescending(HasRss)
            .ThenByDescending(i => i.LinkSpeed)
            .ToArray();
        var connections = new Dictionary<IPAddress, int>();
        foreach (var channel in _channels)
        {
            if (channel.Client is not { IsConnected: true, Peer.Address: var peer })
            {
                continue;
            }

            connections[peer] = connections.GetValueOrDefault(peer) + 1;
            if (candidates.FirstOrDefault(i => i.Address.Address.Equals(peer)) is { } known)
            {
                channel.Speed = known.LinkSpeed;
            }
        }

        var unreachable = new HashSet<IPAddress>();
        var added = new List<SmbClient>();
        while (true)
        {
            var before = added.Count;
            foreach (var candidate in candidates)
            {
                if (ChannelCount >= maxChannels)
                {
                    return added;
                }

                var ip = candidate.Address.Address;
                var count = connections.GetValueOrDefault(ip);
                if (count >= (HasRss(candidate) ? RssConnections : 1) || unreachable.Contains(ip))
                {
                    continue;
                }

                try
                {
                    var channel = await AddChannelAsync(
                        candidate.Address, candidate.LinkSpeed, InterfaceConnectTimeout, cancellationToken)
                        .ConfigureAwait(false);
                    added.Add(channel);
                    connections[ip] = count + 1;
                }
                catch (Exception e) when (IsConnectionFailure(e))
                {
                    unreachable.Add(ip);
                }
            }

            if (added.Count == before)
            {
                return added;
            }
        }
    }

    /// <summary>
    /// Forgets the session on each of its connections, and closes the channels it opened. Returns whether answers,
    /// which need its keys, may still come.
    /// </summary>
    private bool Forget()
    {
        var awaited = false;
        foreach (var channel in _channels)
        {
            awaited |= Drop(channel);
        }

        return awaited;
    }

    private bool Drop(Channel channel)
    {
        var awaited = channel.Client.Connection.UnregisterSession(SessionId);
        if (channel.IsOwned)
        {
            channel.Client.Dispose();
            channel.Crypto.Signer?.Dispose();
            return false;
        }

        return awaited;
    }

    private async Task<ReadOnlyMemory<byte>> IpcControlAsync(
        ControlCode code, ReadOnlyMemory<byte> input, uint maxOutput, CancellationToken cancellationToken)
    {
        maxOutput = Math.Min(maxOutput, Client.MaxTransactSize);
        var ipc = await ConnectTreeAsync("IPC$", cancellationToken).ConfigureAwait(false);
        await using (ipc.ConfigureAwait(false))
        {
            var response = await ipc.SendAsync(
                new IoctlRequest
                {
                    ControlCode = code,
                    FileId = FileId.Related,
                    Input = input,
                    MaxOutputResponse = maxOutput,
                    Flags = IoctlFlags.IsFsctl,
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);
            return response.Within(maxOutput, response.Expect<IoctlResponse>(Command.Ioctl).Output);
        }
    }

    /// <summary>
    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5): checks that nobody tampered with the negotiation.
    /// </summary>
    private async Task ValidateNegotiateAsync(SmbTree tree, CancellationToken cancellationToken)
    {
        var info = Client.ConnectionInfo;
        var response = await tree.SendAsync(
            new IoctlRequest
            {
                ControlCode = ControlCode.ValidateNegotiateInfo,
                FileId = FileId.Related,
                Input = new ValidateNegotiateInfoRequest
                {
                    Capabilities = info.ClientCapabilities,
                    Guid = info.ClientGuid,
                    SecurityMode = info.ClientSecurityMode,
                    Dialects = info.OfferedDialects,
                }.Encode(),
                MaxOutputResponse = 24,
                Flags = IoctlFlags.IsFsctl,
            },
            cancellationToken: cancellationToken).ConfigureAwait(false);
        var isProtected = response.Encrypted || response.Header.IsSigned;
        if (response.Body is IoctlResponse body)
        {
            if (!isProtected)
            {
                throw new SmbProtocolException("unsigned VALIDATE_NEGOTIATE_INFO response");
            }

            var output = ValidateNegotiateInfoResponse.Decode(body.Output.Span);
            if (output.Dialect != info.Dialect
                || output.Guid != info.ServerGuid
                || output.SecurityMode != info.ServerSecurityMode
                || output.Capabilities != info.ServerCapabilities)
            {
                throw new SmbProtocolException(
                    "VALIDATE_NEGOTIATE_INFO mismatch: the negotiation may have been tampered with");
            }

            return;
        }

        // Servers that do not implement the FSCTL answer with a signed error.
        if (!isProtected || response.Header.Status is not (
            NtStatus.NotSupported or NtStatus.InvalidDeviceRequest or NtStatus.FileClosed))
        {
            throw new SmbStatusException(Command.Ioctl, response.Header.Status);
        }
    }

    /// <summary>
    /// A connection of a session, with the keys that protect the session's messages on it, and what the session knows
    /// of it to choose one for each request.
    /// </summary>
    private sealed class Channel(SmbClient client, SessionCrypto crypto)
    {
        /// <summary>Link speed assumed for a channel whose interface the server did not report.</summary>
        private const ulong DefaultSpeed = 1_000_000_000;

        /// <summary>Requests sent on the channel and not answered yet.</summary>
        public int InFlight;

        /// <summary>Not 0 when the loss of the channel was counted in the session's sequence.</summary>
        public int Lost;

        /// <summary>The session does without it, though its connection may be open.</summary>
        public bool IsDropped;

        public SmbClient Client { get; } = client;

        public SessionCrypto Crypto { get; } = crypto;

        /// <summary>Whether the session opened the connection itself, and so closes it.</summary>
        public bool IsOwned { get; init; }

        /// <summary>Link speed in bits per second, from the server's interface list; 0 when unknown.</summary>
        public ulong Speed { get; set; }

        /// <summary>
        /// Requests in flight (a new one included) and link speed, whose ratios are compared.
        /// </summary>
        public (UInt128 InFlight, UInt128 Speed) Load =>
            ((UInt128)(uint)Volatile.Read(ref InFlight) + 1, Speed == 0 ? DefaultSpeed : Speed);
    }

    /// <summary>The replays of one request.</summary>
    private struct Replays(HeaderFlags flags)
    {
        /// <summary>
        /// How often a request goes again after its channel was lost ([MS-SMB2] note 194: as Windows does).
        /// </summary>
        private const int MaxLosses = 3;

        /// <summary>
        /// How long a request that the server refuses with <c>STATUS_FILE_NOT_AVAILABLE</c> is sent again.
        /// </summary>
        private static readonly TimeSpan RefusalPatience = TimeSpan.FromSeconds(5);

        /// <summary>The caller marked the request as a replay: it sees to the rest itself.</summary>
        private readonly bool _byCaller = (flags & HeaderFlags.ReplayOperation) != 0;
        private int _losses;
        private int _refusals;
        private long _refusedSince;
        private bool _expired;

        /// <summary>Whether the request goes again after its channel was lost.</summary>
        public bool AfterLoss() => ++_losses <= MaxLosses && !_byCaller;

        /// <summary>Whether the request goes again after the session expired: once.</summary>
        public bool AfterExpiry()
        {
            var first = !_expired;
            _expired = true;
            return first;
        }

        /// <summary>
        /// Whether the request goes again after <c>STATUS_FILE_NOT_AVAILABLE</c>: at once the first time (the sequence
        /// was old), then after longer and longer waits, for the server may still run the requests of a lost channel.
        /// Only WRITE, SET_INFO and IOCTL are refused for that.
        /// </summary>
        public ValueTask<bool> AfterRefusalAsync(RequestBody body, CancellationToken cancellationToken)
        {
            if (_byCaller)
            {
                return ValueTask.FromResult(false);
            }

            _refusals++;
            if (_refusals == 1 && _losses == 0)
            {
                return ValueTask.FromResult(true);
            }

            if (_refusedSince == 0)
            {
                _refusedSince = Stopwatch.GetTimestamp();
            }

            return body is WriteRequest or SetInfoRequest or IoctlRequest
                && Stopwatch.GetElapsedTime(_refusedSince) < RefusalPatience
                    ? WaitAsync(TimeSpan.FromMilliseconds(5 << Math.Min(_refusals, 6)), cancellationToken)
                    : ValueTask.FromResult(false);
        }

        private static async ValueTask<bool> WaitAsync(TimeSpan delay, CancellationToken cancellationToken)
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            return true;
        }
    }
}
