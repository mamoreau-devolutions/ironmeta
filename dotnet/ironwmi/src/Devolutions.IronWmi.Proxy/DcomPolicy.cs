using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Proxy;

/// <summary>The rules of a proxy for the calls of WMI over DCOM. Called concurrently for different connections.</summary>
public interface IDcomPolicy
{
    /// <summary>Decides on a call before it is forwarded. It cannot be rewritten: that refuses it.</summary>
    /// <param name="client">The client, as the proxy authenticated it; null in a relay, which does not.</param>
    /// <param name="call">What the call asks for.</param>
    /// <param name="context">The context of the call, such as <c>__ProviderArchitecture</c>; null without one.</param>
    Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context);
}

public sealed partial class AllowAll : IDcomPolicy
{
    /// <inheritdoc />
    public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context) => Decision.Allow;
}

/// <summary>Policies in turn: the first refusal wins.</summary>
public sealed class DcomPolicyChain(params IDcomPolicy[] policies) : IDcomPolicy
{
    private readonly IDcomPolicy[] _policies = [.. policies];

    /// <inheritdoc />
    public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context) =>
        _policies.Select(p => p.Decide(client, call, context)).FirstOrDefault(d => d is not Decision.Allowed)
            ?? Decision.Allow;
}

public sealed partial class ReadOnlyPolicy : IDcomPolicy
{
    /// <inheritdoc />
    public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context)
    {
        ArgumentNullException.ThrowIfNull(call);
        return call.IsReadOnly ? Decision.Allow : Decision.Deny($"{client?.Name ?? "the client"} may only read");
    }
}

public sealed partial class DeniedClassesPolicy : IDcomPolicy
{
    /// <inheritdoc />
    public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context)
    {
        ArgumentNullException.ThrowIfNull(call);
        if (_classes.Length == 0)
        {
            return Decision.Allow;
        }

        // The name of a class may also come as its path.
        List<string> named = [.. call.Classes.Select(c => ObjectPath.PathClass(c) ?? c)];
        var isReadable = NamesAClass(call, named)
            && (call is not WmiCall.ExecQuery { Query: var query } || AddQueryClasses(named, query));
        if (named.Find(IsDenied) is { } denied)
        {
            return Decision.Deny($"access to {denied} is denied");
        }

        // Empty for every class, or an object without one.
        return isReadable && named.TrueForAll(c => c.Length == 0 || QueryReader.IsClassName(c))
            ? Decision.Allow
            : Decision.Deny("the class of this call cannot be read");
    }

    /// <summary>False for a call on objects of a class that cannot be read.</summary>
    private static bool NamesAClass(WmiCall call, IReadOnlyList<string> named) => call switch
    {
        // An empty path gets an empty class, to make a new one from.
        WmiCall.GetObject c => named.Count > 0 || string.IsNullOrWhiteSpace(c.Path),
        WmiCall.PutClass or WmiCall.PutInstance or WmiCall.DeleteInstance or WmiCall.ExecMethod or WmiCall.ExecQuery
            or WmiCall.AddObjectToRefresher or WmiCall.AddTemplateToRefresher => named.Count > 0,
        WmiCall.ReconnectRefresher c => c.Targets.All(t => ObjectPath.PathClass(t.Path) is not null),
        _ => true,
    };

    private bool IsDenied(string name) => _classes.Contains(name, StringComparer.OrdinalIgnoreCase);
}
