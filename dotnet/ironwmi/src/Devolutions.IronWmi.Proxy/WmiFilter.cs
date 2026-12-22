using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Proxy;

/// <summary>
/// Reads the calls of WMI on one connection of an MS-RPC proxy, and decides with a policy. A call that cannot be decoded is
/// refused.
/// </summary>
/// <remarks>
/// <para>
/// It reads those of <see cref="WmiCall.InspectedInterfaces"/>. The calls of other interfaces, such as activations,
/// <c>IRemUnknown</c> and enumerators, name no new target and go through: see <see cref="WmiDcomProxy"/> for a proxy that
/// restricts these too.
/// </para>
/// <para>
/// DCOM clients seal their calls: only a proxy that authenticates them sees what they hold, not a relay.
/// </para>
/// </remarks>
public class WmiFilter(IDcomPolicy policy) : RpcFilter
{
    private ClientIdentity? _client;

    /// <summary>Lets the sealed calls through unread, instead of refusing them.</summary>
    public bool AllowSealed { get; init; }

    /// <summary>Told of the calls refused, with the reason. The call is null when it could not be read.</summary>
    public Action<ClientIdentity?, WmiCall?, string>? OnDenied { get; init; }

    /// <inheritdoc />
    public override bool OnClient(ClientIdentity? client)
    {
        _client = client;
        return true;
    }

    /// <inheritdoc />
    public override bool WantsStub(RequestInfo request) => IsInspected(request);

    /// <inheritdoc />
    public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub)
    {
        if (!IsInspected(request))
        {
            return Verdict.Allow;
        }

        if (stub is not { } bytes)
        {
            return AllowSealed ? Verdict.Allow : Deny(null, "the call is sealed");
        }

        WmiCall call;
        WbemContext? context;
        try
        {
            var iid = request.Interface!.Value.Uuid;
            call = WmiCall.Decode(iid, request.Opnum, bytes);
            context = WmiCall.DecodeContext(iid, request.Opnum, bytes);
        }
        catch (WireFormatException)
        {
            return Deny(null, "the call cannot be read");
        }

        return policy.Decide(_client, call, context) switch
        {
            Decision.Allowed => Verdict.Allow,
            Decision.Denied denied => Deny(call, denied.Reason),
            _ => Deny(call, "the call cannot be rewritten"),
        };
    }

    private protected Verdict Deny(WmiCall? call, string reason)
    {
        OnDenied?.Invoke(_client, call, reason);
        return Verdict.Deny;
    }

    private static bool IsInspected(RequestInfo request) =>
        request.Interface is { } syntax && WmiCall.InspectedInterfaces.Contains(syntax.Uuid);
}
