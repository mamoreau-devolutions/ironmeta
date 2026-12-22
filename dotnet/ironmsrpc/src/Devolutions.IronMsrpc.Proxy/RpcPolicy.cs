using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Proxy;

/// <summary>
/// The rules of a gateway: which interfaces a client may bind and which of their operations it may call, the authentication level
/// it must use, and the DCOM classes it may activate. What they do not allow is denied. The rules do not change, and serve any
/// number of connections: <see cref="CreateFilter"/> gives each its filter.
/// </summary>
/// <remarks>
/// <para>
/// A bind or alter_context is allowed when it offers an interface that is allowed, among others: the calls on the others are
/// denied.
/// </para>
/// <para>
/// With <see cref="AllowActivation"/>, a DCOM activation is allowed for the classes listed only. The class is in the stub: when
/// that is sealed, the activation is denied.
/// </para>
/// </remarks>
public sealed class RpcPolicy
{
    /// <summary>The operations allowed; null for all.</summary>
    private readonly Dictionary<SyntaxId, HashSet<ushort>?> _interfaces = [];
    private HashSet<Guid>? _classes;
    private AuthLevel? _minimumLevel;

    /// <summary>Allows every operation of an interface, of this version.</summary>
    public RpcPolicy AllowInterface(SyntaxId syntax)
    {
        _interfaces[syntax] = null;
        return this;
    }

    /// <summary>Allows operations of an interface, besides those already allowed.</summary>
    public RpcPolicy AllowOperations(SyntaxId syntax, params IEnumerable<ushort> opnums)
    {
        ArgumentNullException.ThrowIfNull(opnums);
        if (!_interfaces.TryGetValue(syntax, out var allowed))
        {
            _interfaces.Add(syntax, allowed = []);
        }

        allowed?.UnionWith(opnums);
        return this;
    }

    /// <summary>
    /// Allows what DCOM itself needs: activation, whose classes <see cref="AllowActivation"/> restricts, the object resolver and
    /// <c>IRemUnknown</c>. The interfaces of the objects need rules of their own.
    /// </summary>
    public RpcPolicy AllowDcomRuntime() =>
        AllowOperations(
            DcomId.RemoteScmActivator, ActivationOpnum.RemoteGetClassObject, ActivationOpnum.RemoteCreateInstance)
            .AllowOperations(DcomId.Activation, ActivationOpnum.RemoteActivation)
            .AllowInterface(DcomId.ObjectExporter)
            .AllowInterface(DcomId.RemUnknown)
            .AllowInterface(DcomId.RemUnknown2);

    /// <summary>
    /// Allows the activation of this class, and no longer of those that are not allowed this way.
    /// </summary>
    public RpcPolicy AllowActivation(Guid clsid)
    {
        (_classes ??= []).Add(clsid);
        return this;
    }

    /// <summary>Denies the associations that authenticate below this level, or not at all, and their calls.</summary>
    public RpcPolicy RequireAuthLevel(AuthLevel level)
    {
        _minimumLevel = level;
        return this;
    }

    /// <summary>The filter of one connection.</summary>
    /// <param name="onDenied">Hears of each denial, for a log.</param>
    public RpcFilter CreateFilter(Action<string>? onDenied = null) => new Filter(this, onDenied);

    private static bool IsActivation(RequestInfo request) =>
        (request.Interface == DcomId.RemoteScmActivator
            && request.Opnum is ActivationOpnum.RemoteGetClassObject or ActivationOpnum.RemoteCreateInstance)
        || (request.Interface == DcomId.Activation && request.Opnum == ActivationOpnum.RemoteActivation);

    private static Guid? ActivatedClass(RequestInfo request, ReadOnlyMemory<byte> stub)
    {
        try
        {
            return request.Interface == DcomId.Activation
                ? ActivationRequest.DecodeRemoteActivation(stub, out _, out _).Clsid
                : ActivationRequest.Decode(stub, request.Opnum, out _).Clsid;
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    private bool Allows(RequestInfo request, ReadOnlyMemory<byte>? stub)
    {
        // The level is checked for each call too: a terminating proxy asks nothing about the bind.
        if (request.Interface is not { } syntax
            || request.AuthLevel < (_minimumLevel ?? 0)
            || !_interfaces.TryGetValue(syntax, out var opnums)
            || opnums?.Contains(request.Opnum) == false)
        {
            return false;
        }

        return _classes is null
            || !IsActivation(request)
            || (stub is { } bytes && ActivatedClass(request, bytes) is { } clsid && _classes.Contains(clsid));
    }

    private sealed class Filter(RpcPolicy policy, Action<string>? onDenied) : RpcFilter
    {
        /// <summary>The level of the bind: an alter_context may carry no authentication.</summary>
        private AuthLevel? _level;

        public override bool OnBind(BindInfo bind)
        {
            var level = bind.Auth?.Level ?? (bind.IsAlterContext ? _level : null);
            if (!bind.IsAlterContext)
            {
                _level = level;
            }

            if ((policy._minimumLevel is not { } minimum || level >= minimum)
                && bind.Interfaces.Any(policy._interfaces.ContainsKey))
            {
                return true;
            }

            onDenied?.Invoke($"bind to {string.Join(", ", bind.Interfaces)} at level {level ?? AuthLevel.None}");
            return false;
        }

        public override bool WantsStub(RequestInfo request) => policy._classes is not null && IsActivation(request);

        public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub)
        {
            if (policy.Allows(request, stub))
            {
                return Verdict.Allow;
            }

            onDenied?.Invoke($"call of opnum {request.Opnum} of {request.Interface} at level {request.AuthLevel}");
            return Verdict.Deny;
        }
    }
}
