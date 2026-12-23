using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// A DCOM client of one server: activation, ORPC calls on the object exporters, reference counting and pinging. Its members
/// may be used concurrently.
/// </summary>
/// <remarks>
/// It keeps its connections, as a Windows client does: one to the object resolver for activations and OXID resolutions,
/// opened again after a failure, and one per object exporter while one of its objects lives. While there are objects, it pings
/// them on a connection of its own, so that the server does not collect them (MS-DCOM 3.2.6.2).
/// </remarks>
public sealed class DcomClient : IAsyncDisposable
{
    /// <summary>
    /// How often the objects are pinged by default: servers collect them after three missed periods of 120 s.
    /// </summary>
    public static readonly TimeSpan DefaultPingPeriod = TimeSpan.FromSeconds(120);

    private readonly RpcConnectionOptions _options;
    private readonly Pinger _pinger;

    /// <summary>Held during each call on the object resolver.</summary>
    private readonly SemaphoreSlim _resolving = new(1);
    private RpcClient? _resolver;

    /// <summary>Ends the call on the object resolver that is in progress, whose server may never answer.</summary>
    private readonly CancellationTokenSource _closing = new();

    /// <summary>The connections that live objects share, by OXID, guarded by itself.</summary>
    private readonly Dictionary<ulong, Exporter> _exporters = [];

    /// <summary>
    /// Every connection to an exporter, guarded by <see cref="_exporters"/>. An OXID may have several: one that failed and that
    /// objects still hold, or those of objects made at the same time.
    /// </summary>
    private readonly HashSet<Exporter> _open = [];
    private bool _isDisposed;

    /// <param name="host">The server: every connection goes to it, whatever names its bindings hold.</param>
    /// <param name="options">
    /// How to connect and authenticate. Authentication is that of <see cref="BindConfig.AuthLevel"/> on every connection;
    /// servers require <see cref="AuthLevel.PacketIntegrity"/> at least to activate objects. DCOM interfaces are only spoken in
    /// NDR20. With <see cref="RpcConnectionOptions.UseCurrentUser"/>, it is the user of the thread that makes this client, for
    /// all its connections.
    /// </param>
    /// <param name="resolverPort">The port of the object resolver.</param>
    /// <param name="pingPeriod">How often to ping the objects: <see cref="DefaultPingPeriod"/> by default.</param>
    public DcomClient(
        string host,
        RpcConnectionOptions options,
        int resolverPort = DcomId.ObjectResolverPort,
        TimeSpan? pingPeriod = null)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(options);
        Host = host;
        ResolverPort = resolverPort;
        _options = options.WithCapturedUser() with { Bind = options.Bind with { Ndr64 = false, Interfaces = [] } };
        _pinger = new Pinger(
            ct => ConnectAsync(ResolverPort, DcomId.ObjectExporter, null, ct), pingPeriod ?? DefaultPingPeriod);
    }

    public string Host { get; }

    public int ResolverPort { get; }

    /// <summary>The number of pings that succeeded so far.</summary>
    public long Pings => _pinger.Successes;

    /// <summary>Why the last ping failed; null if it succeeded.</summary>
    public Exception? LastPingError => _pinger.LastError;

    /// <summary>
    /// The number of object exporter connections open, each shared by live objects of one OXID. Objects made at the same time may
    /// have one each.
    /// </summary>
    public int ExporterConnections
    {
        get
        {
            lock (_exporters)
            {
                return _open.Count(exporter => !exporter.Client.IsClosed);
            }
        }
    }

    /// <summary>
    /// Activates <paramref name="clsid"/> (<c>RemoteCreateInstance</c>) and returns its <paramref name="iid"/> interface.
    /// </summary>
    public async Task<ComObject> ActivateAsync(Guid clsid, Guid iid, CancellationToken cancellationToken = default) =>
        await ActivatedAsync(
            await CreateInstanceAsync(new ActivationRequest(clsid, iid), cancellationToken).ConfigureAwait(false),
            iid,
            cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Activates <paramref name="clsid"/> with <c>IActivation::RemoteActivation</c>, which servers older than COM 5.6 need, and
    /// returns its <paramref name="iid"/> interface.
    /// </summary>
    public async Task<ComObject> ActivateLegacyAsync(
        Guid clsid, Guid iid, CancellationToken cancellationToken = default) =>
        await ActivatedAsync(
            await RemoteActivationAsync(new ActivationRequest(clsid, iid), cancellationToken).ConfigureAwait(false),
            iid,
            cancellationToken).ConfigureAwait(false);

    /// <summary><c>RemoteCreateInstance</c> on the object resolver: the activation result as it is.</summary>
    public async Task<ActivationResult> CreateInstanceAsync(
        ActivationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var stub = await CallResolverAsync(
            DcomId.RemoteScmActivator,
            ActivationOpnum.RemoteCreateInstance,
            request.Encode(new OrpcThis()),
            cancellationToken).ConfigureAwait(false);
        return ActivationResponse.Decode(stub).GetResult();
    }

    /// <summary><c>IActivation::RemoteActivation</c> on the object resolver: the activation result as it is.</summary>
    public async Task<ActivationResult> RemoteActivationAsync(
        ActivationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var stub = await CallResolverAsync(
            DcomId.Activation,
            ActivationOpnum.RemoteActivation,
            request.EncodeRemoteActivation(new OrpcThis()),
            cancellationToken).ConfigureAwait(false);
        var response = RemoteActivationResponse.Decode(request.Iids, stub);
        RpcException.ThrowIfFailed("RemoteActivation", response.Status);
        return response.Result ?? throw HResult.Error("RemoteActivation", response.HResult);
    }

    /// <summary>
    /// An object from a standard reference that another call returned, on any exporter of the server: unless one of its objects
    /// lives already, its OXID is resolved with <c>ResolveOxid2</c>.
    /// </summary>
    public async Task<ComObject> UnmarshalAsync(ObjRef reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        var std = StandardPart(reference);
        var exporter = await AcquireAsync(std.Oxid, reference.Iid, cancellationToken).ConfigureAwait(false);
        if (exporter is null)
        {
            var stub = await CallResolverAsync(
                DcomId.ObjectExporter,
                ObjectExporterOpnum.ResolveOxid2,
                new ResolveOxid2Request(std.Oxid).Encode(Ndr.NdrSyntax.Ndr20),
                cancellationToken).ConfigureAwait(false);
            var resolved = ResolveOxid2Response.Decode(Ndr.NdrSyntax.Ndr20, stub);
            RpcException.ThrowIfFailed("ResolveOxid2", resolved.Status);
            exporter = await ConnectExporterAsync(
                resolved.Bindings, std.Oxid, resolved.RemUnknownIpid, reference.Iid, cancellationToken)
                .ConfigureAwait(false);
        }

        return NewObject(exporter, reference.Iid, std);
    }

    /// <summary>Closes the connections and stops pinging. The objects not released are left to the server.</summary>
    public async ValueTask DisposeAsync()
    {
        Exporter[] exporters;
        lock (_exporters)
        {
            _isDisposed = true;
            exporters = [.. _open];
            _open.Clear();
            _exporters.Clear();
        }

        await _closing.CancelAsync().ConfigureAwait(false);
        await _pinger.DisposeAsync().ConfigureAwait(false);
        foreach (var exporter in exporters)
        {
            await exporter.Client.DisposeAsync().ConfigureAwait(false);
        }

        await _resolving.WaitAsync().ConfigureAwait(false);
        try
        {
            await DropResolverAsync().ConfigureAwait(false);
        }
        finally
        {
            _resolving.Release();
        }
    }

    /// <summary>The object of a new interface pointer, which takes over the caller's hold on the exporter.</summary>
    internal ComObject NewObject(Exporter exporter, Guid iid, StdObjRef reference)
    {
        if (reference.IsPinged)
        {
            _pinger.Add(reference.Oid);
        }

        return new ComObject(this, exporter, iid, reference);
    }

    internal void StopPinging(ComObject released)
    {
        if (released.Reference.IsPinged)
        {
            _pinger.Remove(released.Reference.Oid);
        }
    }

    /// <summary>
    /// Holds an exporter for one more object, made from <paramref name="holder"/>: fails if that was released, and the exporter
    /// with it.
    /// </summary>
    internal void Hold(Exporter exporter, ComObject holder)
    {
        lock (_exporters)
        {
            ObjectDisposedException.ThrowIf(exporter.Holders == 0, holder);
            exporter.Holders++;
        }
    }

    /// <summary>Lets go of an exporter; its connection closes with the last object.</summary>
    internal async ValueTask ReleaseAsync(Exporter exporter)
    {
        lock (_exporters)
        {
            if (--exporter.Holders > 0)
            {
                return;
            }

            _open.Remove(exporter);
            if (_exporters.TryGetValue(exporter.Oxid, out var current) && current == exporter)
            {
                _exporters.Remove(exporter.Oxid);
            }
        }

        await exporter.Client.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Adds a presentation context for <paramref name="iid"/> on an exporter's connection if it has none. That the server may
    /// refuse: <c>IUnknown</c> and the like need none, only their IPID matters.
    /// </summary>
    internal static async Task EnsureContextAsync(RpcClient client, Guid iid, CancellationToken cancellationToken)
    {
        if (!client.IsBound(DcomId.Interface(iid)))
        {
            try
            {
                await client.AlterContextAsync(DcomId.Interface(iid), ndr64: false, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException)
            {
                // Calls on the interface will tell.
            }
        }
    }

    internal static StdObjRef StandardPart(ObjRef reference) =>
        reference.Reference ?? throw new WireFormatException("only standard object references can be unmarshaled");

    private async Task<ComObject> ActivatedAsync(ActivationResult result, Guid iid, CancellationToken cancellationToken)
    {
        if (result.Interface(iid) is not { } reference)
        {
            var hresult = result.Interfaces.FirstOrDefault(i => i.Iid == iid)?.HResult ?? HResult.NoInterface;
            throw HResult.Error("the activation", hresult);
        }

        var std = StandardPart(reference);
        var exporter = await AcquireAsync(result.Oxid, iid, cancellationToken).ConfigureAwait(false)
            ?? await ConnectExporterAsync(
                result.OxidBindings, result.Oxid, result.RemUnknownIpid, iid, cancellationToken).ConfigureAwait(false);
        return NewObject(exporter, iid, std);
    }

    /// <summary>
    /// The connection to an exporter that a live object holds, held once more and with a presentation context for
    /// <paramref name="iid"/>; null if there is none that works.
    /// </summary>
    private async Task<Exporter?> AcquireAsync(ulong oxid, Guid iid, CancellationToken cancellationToken)
    {
        Exporter? exporter;
        lock (_exporters)
        {
            if (!_exporters.TryGetValue(oxid, out exporter))
            {
                return null;
            }

            exporter.Holders++;
        }

        try
        {
            await EnsureContextAsync(exporter.Client, iid, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await ReleaseAsync(exporter).ConfigureAwait(false);
            throw;
        }

        if (exporter.Client.IsClosed)
        {
            await ReleaseAsync(exporter).ConfigureAwait(false);
            return null;
        }

        return exporter;
    }

    /// <summary>Connects to an exporter, held once.</summary>
    private async Task<Exporter> ConnectExporterAsync(
        DualStringArray bindings, ulong oxid, Guid remUnknownIpid, Guid iid, CancellationToken cancellationToken)
    {
        // The bindings name the server by its own names: the connection goes to the one the caller gave instead.
        var port = bindings.TcpBinding?.TcpPort
            ?? throw new WireFormatException("the object exporter has no TCP binding");
        var client = await ConnectAsync(port, DcomId.RemUnknown2, DcomId.Interface(iid), cancellationToken)
            .ConfigureAwait(false);
        var exporter = new Exporter(client, oxid, remUnknownIpid) { Holders = 1 };
        lock (_exporters)
        {
            if (!_isDisposed)
            {
                _open.Add(exporter);
                _exporters[oxid] = exporter;
                return exporter;
            }
        }

        await client.DisposeAsync().ConfigureAwait(false);
        throw new ObjectDisposedException(nameof(DcomClient));
    }

    private Task<RpcClient> ConnectAsync(
        int port, SyntaxId syntax, SyntaxId? other, CancellationToken cancellationToken) =>
        RpcConnection.ConnectAsync(
            Host,
            port,
            syntax,
            other is null ? _options : _options with { Bind = _options.Bind with { Interfaces = [other.Value] } },
            cancellationToken);

    /// <summary>
    /// Calls the object resolver on the connection kept, opened if there is none. A failed call drops it, which the next one
    /// opens again.
    /// </summary>
    private async Task<byte[]> CallResolverAsync(
        SyntaxId syntax, ushort opnum, byte[] stub, CancellationToken cancellationToken)
    {
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        try
        {
            return await CallResolverCoreAsync(syntax, opnum, stub, ending.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (_closing.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new ObjectDisposedException(nameof(DcomClient));
        }
    }

    private async Task<byte[]> CallResolverCoreAsync(
        SyntaxId syntax, ushort opnum, byte[] stub, CancellationToken cancellationToken)
    {
        await _resolving.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_exporters)
            {
                ObjectDisposedException.ThrowIf(_isDisposed, this);
            }

            if (_resolver is { IsClosed: true })
            {
                // Closed while it was idle: opened again, instead of failing this call.
                await DropResolverAsync().ConfigureAwait(false);
            }

            try
            {
                _resolver ??= await ConnectAsync(ResolverPort, syntax, null, cancellationToken).ConfigureAwait(false);
                if (!_resolver.IsBound(syntax))
                {
                    await _resolver.AlterContextAsync(syntax, ndr64: false, cancellationToken).ConfigureAwait(false);
                }

                return await _resolver.CallAsync(syntax, opnum, stub, null, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await DropResolverAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _resolving.Release();
        }
    }

    private async ValueTask DropResolverAsync()
    {
        if (_resolver is { } resolver)
        {
            _resolver = null;
            await resolver.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>A connection to an object exporter.</summary>
    internal sealed class Exporter(RpcClient client, ulong oxid, Guid remUnknownIpid)
    {
        public RpcClient Client { get; } = client;

        public ulong Oxid { get; } = oxid;

        public Guid RemUnknownIpid { get; } = remUnknownIpid;

        /// <summary>The objects that hold it, guarded by the client's exporters.</summary>
        public int Holders { get; set; }
    }
}
