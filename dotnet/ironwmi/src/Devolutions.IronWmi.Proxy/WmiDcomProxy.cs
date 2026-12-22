using System.Collections.Concurrent;
using System.Net.Sockets;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Proxy;

/// <summary>A server of WMI over DCOM, and the credentials to use there.</summary>
/// <param name="Host">The host to connect to.</param>
/// <param name="Connection">
/// The credentials, the target name and the connector. The interfaces of its bind are ignored.
/// </param>
public sealed record DcomUpstream(string Host, RpcConnectionOptions Connection);

/// <summary>The server for a client: the client never holds the credentials. Null refuses its calls.</summary>
public delegate ValueTask<DcomUpstream?> SelectDcomUpstream(ClientIdentity client, CancellationToken cancellationToken);

/// <summary>
/// A proxy for WMI over DCOM. It authenticates the clients, checks each call with a policy, and makes it with other
/// credentials. Each client connection has its own to the server, opened with its first call.
/// </summary>
/// <remarks>
/// <para>
/// Only WMI goes through: the activation of its classes, the operations of its interfaces, and what DCOM itself needs. The
/// clients must authenticate, and at least sign their calls (<see cref="AuthLevel.PacketIntegrity"/>).
/// </para>
/// <para>
/// A DCOM client opens several connections: to the object resolver, on port 135, then to the port that the server gives for
/// its objects. The answers of the server go to the client as they are: whatever takes the connections of the client to the
/// proxy also tells the proxy the port that each was for.
/// </para>
/// </remarks>
public sealed class WmiDcomProxy
{
    /// <summary>The port of the object resolver.</summary>
    public const int ResolverPort = 135;

    /// <summary>
    /// The operations by interface. The numbers matter even where every operation is allowed: a server that goes by the object
    /// of a call, and not by its interface, could be asked for the operation of another interface.
    /// </summary>
    private static readonly RpcPolicy Interfaces = new RpcPolicy()
        .AllowOperations(
            DcomId.RemoteScmActivator, ActivationOpnum.RemoteGetClassObject, ActivationOpnum.RemoteCreateInstance)
        .AllowOperations(DcomId.Activation, ActivationOpnum.RemoteActivation)
        .AllowActivation(WmiId.ClsidWbemLevel1Login)
        .AllowActivation(WmiId.ClsidWbemBackupRestore)
        .AllowOperations(DcomId.ObjectExporter, Range(0, 5))
        .AllowOperations(DcomId.RemUnknown, Range(3, 5))
        .AllowOperations(DcomId.RemUnknown2, Range(3, 6))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemLevel1Login), Range(3, Level1LoginOpnum.NtlmLogin))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemLoginClientId), LoginOpnum.SetClientInfo)
        .AllowOperations(DcomId.Interface(WmiId.IidWbemLoginHelper), LoginOpnum.SetEvent)
        .AllowOperations(DcomId.Interface(WmiId.IidWbemServices), Range(3, ServicesOpnum.ExecMethodAsync))
        .AllowOperations(
            DcomId.Interface(WmiId.IidWbemRefreshingServices), Range(3, RefreshingServicesOpnum.ReconnectRemoteRefresher))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemRemoteRefresher), Range(3, RemoteRefresherOpnum.StopRefreshing))
        .AllowOperations(DcomId.Interface(WmiId.IidEnumWbemClassObject), Range(3, EnumOpnum.Skip))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemFetchSmartEnum), SmartEnumOpnum.GetSmartEnum)
        .AllowOperations(DcomId.Interface(WmiId.IidWbemWcoSmartEnum), SmartEnumOpnum.Next)
        .AllowOperations(DcomId.Interface(WmiId.IidWbemCallResult), Range(3, CallResultOpnum.GetCallStatus))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemObjectSink), Range(3, ObjectSinkOpnum.SetStatus))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemBackupRestore), Range(3, BackupRestoreOpnum.Restore))
        .AllowOperations(DcomId.Interface(WmiId.IidWbemBackupRestoreEx), Range(3, BackupRestoreOpnum.Resume));

    private readonly SelectDcomUpstream _upstream;
    private readonly RpcServerOptions _options;
    private readonly IDcomPolicy _policy;

    /// <summary>The same server and credentials for every client.</summary>
    /// <param name="upstream">The server and the credentials.</param>
    /// <param name="options">How the clients authenticate to the proxy. A higher minimum level applies.</param>
    /// <param name="policy">What they may do; everything by default.</param>
    public WmiDcomProxy(DcomUpstream upstream, RpcServerOptions options, IDcomPolicy? policy = null)
        : this((_, _) => ValueTask.FromResult<DcomUpstream?>(upstream), options, policy)
    {
        ArgumentNullException.ThrowIfNull(upstream);
    }

    /// <summary>A server and credentials by client.</summary>
    /// <param name="upstream">Gives them, at the first call of a connection.</param>
    /// <param name="options">How the clients authenticate to the proxy. A higher minimum level applies.</param>
    /// <param name="policy">What they may do; everything by default.</param>
    public WmiDcomProxy(SelectDcomUpstream upstream, RpcServerOptions options, IDcomPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        ArgumentNullException.ThrowIfNull(options);
        _upstream = upstream;
        _options = options.MinimumAuthLevel >= AuthLevel.PacketIntegrity
            ? options
            : options with { MinimumAuthLevel = AuthLevel.PacketIntegrity };
        _policy = policy ?? new AllowAll();
    }

    /// <summary>
    /// Told of the calls refused, with the reason. The call is null when it is not one of WMI, or could not be read. Called
    /// concurrently.
    /// </summary>
    public Action<ClientIdentity?, WmiCall?, string>? OnDenied { get; init; }

    /// <summary>Serves one connection of a client, until it closes it.</summary>
    /// <param name="client">The connection, closed at the end.</param>
    /// <param name="serverPort">The port of the server that the client meant to connect to.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <returns>Throws when the connection ends otherwise: see <see cref="RpcProxy.TerminateAsync"/>.</returns>
    public Task ServeAsync(IRpcTransport client, int serverPort, CancellationToken cancellationToken = default) =>
        RpcProxy.TerminateAsync(
            client,
            (identity, interfaces, token) => ConnectAsync(identity, (IReadOnlyList<SyntaxId>)interfaces, serverPort, token),
            _options,
            new Filter(_policy) { OnDenied = OnDenied },
            cancellationToken);

    /// <summary>
    /// Serves the connections of a listener, already started, until cancelled. Their failures go to
    /// <see cref="RpcServerOptions.OnFailure"/>.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="serverPort">The port of the server that these connections are for.</param>
    /// <param name="cancellationToken">Ends the connections too.</param>
    public async Task ListenAsync(TcpListener listener, int serverPort, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var running = new ConcurrentDictionary<Task, bool>();
        try
        {
            while (true)
            {
                Socket client;
                try
                {
                    client = await listener.AcceptSocketAsync(stop.Token).ConfigureAwait(false);
                }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionAborted
                    or SocketError.ConnectionReset
                    or SocketError.Interrupted)
                {
                    // One that was reset before it was accepted.
                    continue;
                }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.TooManyOpenSockets
                    or SocketError.NoBufferSpaceAvailable)
                {
                    await Task.Delay(50, stop.Token).ConfigureAwait(false);
                    continue;
                }

                var task = ServeClientAsync(client);
                running.TryAdd(task, true);
                _ = task.ContinueWith(
                    ended => running.TryRemove(ended, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(running.Keys).ConfigureAwait(false);
        }

        async Task ServeClientAsync(Socket client)
        {
            await Task.Yield();
            using (client)
            {
                try
                {
                    client.NoDelay = true;
                    var transport = new StreamTransport(new NetworkStream(client, ownsSocket: true));
                    await ServeAsync(transport, serverPort, stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                }
                catch (Exception e)
                {
                    _options.OnFailure?.Invoke(e);
                }
            }
        }
    }

    private static IEnumerable<ushort> Range(int first, int last) =>
        Enumerable.Range(first, last - first + 1).Select(opnum => (ushort)opnum);

    private async Task<RpcClient> ConnectAsync(
        ClientIdentity? client, IReadOnlyList<SyntaxId> interfaces, int port, CancellationToken cancellationToken)
    {
        // The filter refused the clients that did not authenticate.
        if (await _upstream(client!, cancellationToken).ConfigureAwait(false) is not { } upstream)
        {
            throw new IOException("there is no server for this client");
        }

        return await RpcConnection.ConnectAsync(
            upstream.Host,
            port,
            interfaces[0],
            upstream.Connection with
            {
                Bind = upstream.Connection.Bind with { Interfaces = [.. interfaces.Skip(1)], Ndr64 = false },
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Restricts the calls to WMI, before the policy decides on them.</summary>
    private sealed class Filter(IDcomPolicy policy) : WmiFilter(policy)
    {
        private readonly RpcFilter _interfaces = Interfaces.CreateFilter();

        public override bool OnClient(ClientIdentity? client)
        {
            base.OnClient(client);
            if (client is null)
            {
                Deny(null, "the client did not authenticate");
            }

            return client is not null;
        }

        public override bool WantsStub(RequestInfo request) => _interfaces.WantsStub(request) || base.WantsStub(request);

        public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub) =>
            _interfaces.OnRequest(request, stub) == Verdict.Allow
                ? base.OnRequest(request, stub)
                : Deny(null, $"opnum {request.Opnum} of {request.Interface} is not WMI");
    }
}
