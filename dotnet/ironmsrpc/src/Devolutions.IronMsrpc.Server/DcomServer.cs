using System.Buffers.Binary;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Server;

/// <summary>An object that clients of a <see cref="DcomServer"/> call.</summary>
public interface IDcomObject
{
    /// <summary>
    /// Runs an operation of an interface. It fails with a fault by throwing <see cref="RpcException.Fault"/>; most failures are
    /// an HRESULT among the results instead.
    /// </summary>
    /// <param name="call">The call; <see cref="RpcCall.Interface"/> tells the interface.</param>
    /// <param name="parameters">The request, after the <c>ORPCTHIS</c>.</param>
    /// <param name="results">The response, after the <c>ORPCTHAT</c>.</param>
    /// <param name="cancellationToken">Canceled when the server stops.</param>
    ValueTask CallAsync(RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken);
}

/// <summary>A class that clients may activate.</summary>
/// <param name="Clsid">Its identifier.</param>
/// <param name="Iids">The interfaces of its objects, besides <c>IUnknown</c>.</param>
/// <param name="Create">Makes an object. It may use the server.</param>
public sealed record DcomClass(Guid Clsid, IReadOnlyList<Guid> Iids, Func<IDcomObject> Create);

/// <summary>What a <see cref="DcomServer"/> did.</summary>
/// <param name="Activations">The objects activated.</param>
/// <param name="Exports">The objects exported with <see cref="DcomServer.Export"/>.</param>
/// <param name="SimplePings">The pings of a whole set.</param>
/// <param name="ComplexPings">The pings that change a set.</param>
/// <param name="Destroyed">The objects whose last reference was released.</param>
/// <param name="Reclaimed">The objects reclaimed because no client pinged them.</param>
public readonly record struct DcomStatistics(
    int Activations, int Exports, int SimplePings, int ComplexPings, int Destroyed, int Reclaimed);

/// <summary>
/// The DCOM side of a test server (MS-DCOM): an object resolver and one object exporter, with activation
/// (<c>RemoteCreateInstance</c>), OXID resolution, pings, <c>IRemUnknown</c> and calls on objects.
/// </summary>
/// <remarks>
/// <para>
/// Objects live until their last reference is released, or their clients stop pinging (MS-DCOM 3.1.2.6): a ping set without a
/// ping for <see cref="PingTimeout"/> is dropped, and an object that no set holds and nobody called for as long is reclaimed. That
/// runs on every DCOM call, and on <see cref="CollectUnpinged"/>.
/// </para>
/// <para>
/// An object can return new ones, as <c>IWbemLevel1Login::NTLMLogin</c> does: it calls <see cref="Export"/>, and writes the
/// result as an <see cref="MInterfacePointer"/>.
/// </para>
/// </remarks>
public sealed class DcomServer
{
    /// <summary>Three ping periods of two minutes (MS-DCOM 3.1.2.2).</summary>
    public static readonly TimeSpan DefaultPingTimeout = TimeSpan.FromMinutes(6);

    /// <summary>The public references that each new interface pointer carries, as Windows gives them.</summary>
    private const uint PublicReferences = 5;
    private const uint NotImplemented = 0x8000_4001;
    private const uint InvalidOxid = 1910;
    private const uint InvalidOid = 1911;
    private const uint InvalidSet = 1912;
    private const ulong Oxid = 0x0E0E_0000_0000_0001;

    private static readonly Guid RemUnknownIpid = CreateIpid(0xFFFF, 0);

    private readonly object _lock = new();
    private readonly List<DcomClass> _classes = [];
    private readonly HashSet<Guid> _interfaces = [];
    private readonly Dictionary<ulong, ServedObject> _objects = [];
    private readonly Dictionary<Guid, InterfacePointer> _pointers = [];
    private readonly Dictionary<ulong, PingSet> _sets = [];
    private DualStringArray _bindings = new();
    private DcomStatistics _statistics;
    private ulong _lastId;

    /// <summary>
    /// How long a ping set lives without a ping, and an object outside every set without a call.
    /// </summary>
    public TimeSpan PingTimeout { get; init; } = DefaultPingTimeout;

    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    public DcomStatistics Statistics
    {
        get
        {
            lock (_lock)
            {
                return _statistics;
            }
        }
    }

    /// <summary>The number of objects alive.</summary>
    public int LiveObjects
    {
        get
        {
            lock (_lock)
            {
                return _objects.Count;
            }
        }
    }

    /// <summary>The OIDs in ping sets.</summary>
    public IReadOnlySet<ulong> PingedOids
    {
        get
        {
            lock (_lock)
            {
                return PingedLocked();
            }
        }
    }

    /// <summary>Registers a class, before <see cref="CreateServices"/>.</summary>
    public DcomServer Add(DcomClass definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        _classes.Add(definition);
        return AddInterfaces([.. definition.Iids]);
    }

    /// <summary>
    /// Registers interfaces that only exported objects implement, before <see cref="CreateServices"/>, so that clients can bind to
    /// them.
    /// </summary>
    public DcomServer AddInterfaces(params Guid[] iids)
    {
        _interfaces.UnionWith(iids);
        return this;
    }

    /// <summary>Sets the TCP endpoint of the exporter, which activation and OXID resolution give to clients.</summary>
    public void SetEndpoint(string host, int port)
    {
        lock (_lock)
        {
            _bindings = new DualStringArray { StringBindings = [new StringBinding(TowerId.Tcp, $"{host}[{port}]")] };
        }
    }

    /// <summary>The services to give to an <see cref="RpcServer"/>.</summary>
    public IReadOnlyList<IRpcService> CreateServices() =>
    [
        new Part(this, DcomId.RemoteScmActivator, (call, stub, _) => new(Activate(call.Opnum, stub))),
        new Part(this, DcomId.ObjectExporter, (call, stub, _) => new(ServeResolver(call, stub))),
        new Part(this, DcomId.RemUnknown, (call, stub, _) => new(ServeRemUnknown(call, stub))),
        new Part(this, DcomId.RemUnknown2, (call, stub, _) => new(ServeRemUnknown(call, stub))),
        .. _interfaces.Select(iid => new Part(this, DcomId.Interface(iid), CallObjectAsync)),
    ];

    /// <summary>
    /// Makes <paramref name="target"/> an object of this exporter, and returns the reference to one of its interfaces for a
    /// client, which then uses it like an object it activated.
    /// </summary>
    /// <param name="target">The object.</param>
    /// <param name="iids">Its interfaces, besides <c>IUnknown</c>.</param>
    /// <param name="iid">The interface to refer to.</param>
    public ObjRef Export(IDcomObject target, IReadOnlyList<Guid> iids, Guid iid)
    {
        ArgumentNullException.ThrowIfNull(target);
        var served = new ServedObject(target, iids) { LastUse = Clock.GetTimestamp() };
        if (!served.Implements(iid))
        {
            throw new ArgumentException($"the object does not implement {iid}", nameof(iid));
        }

        lock (_lock)
        {
            _statistics = _statistics with { Exports = _statistics.Exports + 1 };
            var oid = ++_lastId;
            _objects.Add(oid, served);
            return Refer(oid, iid);
        }
    }

    /// <summary>Reclaims now the objects whose clients stopped pinging.</summary>
    public void CollectUnpinged()
    {
        lock (_lock)
        {
            foreach (var (id, set) in _sets.ToArray())
            {
                if (HasExpired(set.LastPing))
                {
                    _sets.Remove(id);
                }
            }

            var held = PingedLocked();
            var reclaimed = _objects
                .Where(o => !held.Contains(o.Key) && HasExpired(o.Value.LastUse))
                .Select(o => o.Key)
                .ToHashSet();
            foreach (var oid in reclaimed)
            {
                _objects.Remove(oid);
            }

            foreach (var (ipid, pointer) in _pointers.ToArray())
            {
                if (reclaimed.Contains(pointer.Oid))
                {
                    _pointers.Remove(ipid);
                }
            }

            _statistics = _statistics with { Reclaimed = _statistics.Reclaimed + reclaimed.Count };
        }

        bool HasExpired(long since) => Clock.GetElapsedTime(since) >= PingTimeout;
    }

    /// <summary>An IPID that is easy to recognize in a capture.</summary>
    private static Guid CreateIpid(int kind, ulong number)
    {
        Span<byte> node = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(node, number);
        return new Guid(0x1D1D_0000, unchecked((short)kind), 0, node.ToArray());
    }

    private static RpcException OutOfRange(ushort opnum) =>
        RpcException.Fault($"opnum {opnum}", RpcStatus.NcaSOpRngError);

    private static RpcException NoObject() => RpcException.Fault("a call on an object", HResult.InvalidObject);

    private HashSet<ulong> PingedLocked() => [.. _sets.Values.SelectMany(set => set.Oids)];

    /// <summary>A new interface pointer.</summary>
    private StdObjRef AddPointer(ulong oid, Guid iid, uint references)
    {
        var ipid = CreateIpid(0, ++_lastId);
        _pointers.Add(ipid, new InterfacePointer(oid, iid) { References = references });
        return new StdObjRef { PublicReferences = references, Oxid = Oxid, Oid = oid, Ipid = ipid };
    }

    private ObjRef.Standard Refer(ulong oid, Guid iid) =>
        new(iid, AddPointer(oid, iid, PublicReferences), new DualStringArray());

    private byte[] Activate(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        if (opnum == ActivationOpnum.RemoteGetClassObject)
        {
            return new ActivationResponse(null, NotImplemented).Encode();
        }

        if (opnum != ActivationOpnum.RemoteCreateInstance)
        {
            throw OutOfRange(opnum);
        }

        var request = ActivationRequest.Decode(stub, opnum, out _);
        if (_classes.Find(c => c.Clsid == request.Clsid) is not { } definition)
        {
            return new ActivationResponse(null, HResult.ClassNotRegistered).Encode();
        }

        // Before the lock: the class may use this server, to export another object for instance.
        var served = new ServedObject(definition.Create(), definition.Iids) { LastUse = Clock.GetTimestamp() };
        ActivationResult result;
        bool isUsable;
        lock (_lock)
        {
            _statistics = _statistics with { Activations = _statistics.Activations + 1 };
            var oid = ++_lastId;
            result = new ActivationResult
            {
                Oxid = Oxid,
                OxidBindings = _bindings,
                RemUnknownIpid = RemUnknownIpid,
                AuthenticationHint = (uint)AuthLevel.None,
                ServerVersion = DcomId.ClientVersion,
                Interfaces =
                [
                    .. request.Iids.Select(iid => served.Implements(iid)
                        ? new ActivatedInterface(iid, HResult.Ok, Refer(oid, iid))
                        : new ActivatedInterface(iid, HResult.NoInterface, null)),
                ],
            };
            isUsable = result.Interfaces.Any(i => i.HResult == HResult.Ok);
            if (isUsable)
            {
                _objects.Add(oid, served);
            }
        }

        return new ActivationResponse(result.ToObjRef(), isUsable ? HResult.Ok : HResult.NoInterface).Encode();
    }

    private byte[] ServeResolver(RpcCall call, ReadOnlyMemory<byte> stub)
    {
        var syntax = call.Syntax;
        switch (call.Opnum)
        {
            case ObjectExporterOpnum.SimplePing:
                return U32.Encode(syntax, SimplePing(U64.Decode(syntax, stub)));
            case ObjectExporterOpnum.ComplexPing:
                return ComplexPing(ComplexPingRequest.Decode(syntax, stub)).Encode(syntax);
            case ObjectExporterOpnum.ServerAlive:
                return U32.Encode(syntax, 0u);
            case ObjectExporterOpnum.ResolveOxid2:
                var isKnown = ResolveOxid2Request.Decode(syntax, stub).Oxid == Oxid;
                lock (_lock)
                {
                    return new ResolveOxid2Response(
                        isKnown ? _bindings : new DualStringArray(),
                        RemUnknownIpid,
                        (uint)AuthLevel.None,
                        DcomId.ClientVersion,
                        isKnown ? 0 : InvalidOxid).Encode(syntax);
                }

            default:
                throw OutOfRange(call.Opnum);
        }
    }

    private uint SimplePing(ulong setId)
    {
        lock (_lock)
        {
            _statistics = _statistics with { SimplePings = _statistics.SimplePings + 1 };
            if (!_sets.TryGetValue(setId, out var set))
            {
                // Unknown, or dropped after missed pings.
                return InvalidSet;
            }

            set.LastPing = Clock.GetTimestamp();
            return 0;
        }
    }

    private ComplexPingResponse ComplexPing(ComplexPingRequest request)
    {
        lock (_lock)
        {
            _statistics = _statistics with { ComplexPings = _statistics.ComplexPings + 1 };
            var isNew = request.SetId == 0;
            var setId = isNew ? ++_lastId : request.SetId;
            if (!_sets.TryGetValue(setId, out var set))
            {
                if (!isNew)
                {
                    // A set dropped after missed pings is not revived: its objects may be gone.
                    return new ComplexPingResponse(setId, 0, InvalidSet);
                }

                _sets.Add(setId, set = new PingSet { LastPing = Clock.GetTimestamp() });
            }

            // An unknown OID fails the ping of a set that exists; a new set leaves it out.
            var known = request.Added.Where(_objects.ContainsKey).ToArray();
            set.Oids.UnionWith(known);
            if (!isNew && known.Length != request.Added.Count)
            {
                return new ComplexPingResponse(setId, 0, InvalidOid);
            }

            set.LastPing = Clock.GetTimestamp();
            set.Oids.ExceptWith(request.Removed);
            return new ComplexPingResponse(setId, 0, 0);
        }
    }

    private byte[] ServeRemUnknown(RpcCall call, ReadOnlyMemory<byte> stub)
    {
        if (call.Object != RemUnknownIpid)
        {
            throw NoObject();
        }

        switch (call.Opnum)
        {
            case RemUnknownOpnum.QueryInterface:
                return QueryInterface(RemQueryInterfaceRequest.Decode(stub, out _)).Encode();
            case RemUnknownOpnum.AddRef:
                return AddReferences(RemReferencesRequest.Decode(stub, out _)).Encode();
            case RemUnknownOpnum.Release:
                return Release(RemReferencesRequest.Decode(stub, out _)).Encode();
            default:
                throw OutOfRange(call.Opnum);
        }
    }

    private RemQueryInterfaceResponse QueryInterface(RemQueryInterfaceRequest request)
    {
        lock (_lock)
        {
            if (!_pointers.TryGetValue(request.Ipid, out var pointer)
                || !_objects.TryGetValue(pointer.Oid, out var served))
            {
                return new RemQueryInterfaceResponse([], HResult.InvalidObject);
            }

            served.LastUse = Clock.GetTimestamp();
            return new RemQueryInterfaceResponse(
                [
                    .. request.Iids.Select(iid => served.Implements(iid)
                        ? new RemQiResult { Reference = AddPointer(pointer.Oid, iid, request.References) }
                        : new RemQiResult { HResult = HResult.NoInterface }),
                ],
                HResult.Ok);
        }
    }

    private RemAddRefResponse AddReferences(RemReferencesRequest request)
    {
        lock (_lock)
        {
            return new RemAddRefResponse([.. request.References.Select(Add)], HResult.Ok);
        }

        uint Add(RemInterfaceRef added)
        {
            if (!_pointers.TryGetValue(added.Ipid, out var pointer))
            {
                return HResult.InvalidObject;
            }

            pointer.References = (uint)Math.Min((ulong)pointer.References + added.PublicReferences, uint.MaxValue);
            return HResult.Ok;
        }
    }

    private RemReleaseResponse Release(RemReferencesRequest request)
    {
        lock (_lock)
        {
            var result = HResult.Ok;
            foreach (var released in request.References)
            {
                if (!_pointers.TryGetValue(released.Ipid, out var pointer))
                {
                    result = HResult.InvalidObject;
                    continue;
                }

                pointer.References -= Math.Min(pointer.References, released.PublicReferences);
                if (pointer.References == 0)
                {
                    _pointers.Remove(released.Ipid);
                }
            }

            // The objects that no interface pointer refers to any more.
            var live = _pointers.Values.Select(p => p.Oid).ToHashSet();
            var destroyed = _objects.Keys.Where(oid => !live.Contains(oid)).ToArray();
            foreach (var oid in destroyed)
            {
                _objects.Remove(oid);
            }

            _statistics = _statistics with { Destroyed = _statistics.Destroyed + destroyed.Length };
            return new RemReleaseResponse(result);
        }
    }

    private async ValueTask<byte[]> CallObjectAsync(
        RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        IDcomObject target;
        lock (_lock)
        {
            if (call.Object is not { } ipid
                || !_pointers.TryGetValue(ipid, out var pointer)
                || pointer.Iid != call.Interface.Uuid
                || !_objects.TryGetValue(pointer.Oid, out var served))
            {
                throw NoObject();
            }

            served.LastUse = Clock.GetTimestamp();
            target = served.Target;
        }

        // The object runs without the lock: it may use this server.
        Orpc.DecodeRequest(stub, out var parameters);
        var results = new NdrEncoder(NdrSyntax.Ndr20);
        results.WriteValue(OrpcThat.Ndr, new OrpcThat());
        await target.CallAsync(call, parameters, results, cancellationToken).ConfigureAwait(false);
        return results.ToArray();
    }

    private sealed class InterfacePointer(ulong oid, Guid iid)
    {
        public ulong Oid => oid;

        public Guid Iid => iid;

        public uint References { get; set; }
    }

    private sealed class ServedObject(IDcomObject target, IReadOnlyList<Guid> iids)
    {
        public IDcomObject Target => target;

        /// <summary>When it was created or last called.</summary>
        public required long LastUse { get; set; }

        public bool Implements(Guid iid) => iid == DcomId.IidUnknown || iids.Contains(iid);
    }

    /// <summary>The objects that a client keeps alive.</summary>
    private sealed class PingSet
    {
        public HashSet<ulong> Oids { get; } = [];

        public required long LastPing { get; set; }
    }

    /// <summary>One interface of the server.</summary>
    private sealed class Part(
        DcomServer server,
        SyntaxId syntax,
        Func<RpcCall, ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>> serve) : IRpcService
    {
        public SyntaxId Interface => syntax;

        public ValueTask<byte[]> CallAsync(RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
        {
            server.CollectUnpinged();
            return serve(call, stub, cancellationToken);
        }
    }
}
