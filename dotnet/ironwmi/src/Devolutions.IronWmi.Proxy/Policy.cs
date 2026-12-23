using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Proxy;

/// <summary>What to do with a request.</summary>
public abstract record Decision
{
    private Decision()
    {
    }

    /// <summary>Forwards the request as it is.</summary>
    public static Decision Allow { get; } = new Allowed();

    /// <summary>
    /// Refuses the request, and nothing reaches the server: with a <c>w:AccessDenied</c> fault that gives this reason over
    /// WinRM, and an RPC fault, access denied, over DCOM.
    /// </summary>
    public static Decision Deny(string reason) => new Denied(reason);

    /// <summary>Forwards this envelope instead: see <see cref="Inspect.ReplaceText"/>. Over WinRM only.</summary>
    public static Decision Rewrite(string envelope) => new Rewritten(envelope);

    public sealed record Allowed : Decision;

    public sealed record Denied(string Reason) : Decision;

    public sealed record Rewritten(string Envelope) : Decision;
}

/// <summary>The rules of a proxy. Called concurrently for different connections.</summary>
public interface IWinRmPolicy
{
    /// <summary>Decides on a request before it is forwarded.</summary>
    /// <param name="client">The client, as the proxy authenticated it.</param>
    /// <param name="request">What the request asks for.</param>
    /// <param name="envelope">The request itself.</param>
    Decision Decide(ClientIdentity client, RequestInfo request, string envelope);

    /// <summary>The response to give to the client: the server's, unless the policy changes it.</summary>
    string FilterResponse(ClientIdentity client, RequestInfo request, string response) => response;
}

/// <summary>Forwards everything.</summary>
public sealed partial class AllowAll : IWinRmPolicy
{
    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope) => Decision.Allow;
}

/// <summary>
/// Policies in turn: the first refusal wins, and each judges the request as those before rewrote it. The responses go
/// through them in the same order.
/// </summary>
public sealed class PolicyChain(params IWinRmPolicy[] policies) : IWinRmPolicy
{
    private readonly IWinRmPolicy[] _policies = [.. policies];

    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
    {
        var result = Decision.Allow;
        foreach (var policy in _policies)
        {
            var decision = policy.Decide(client, request, envelope);
            if (decision is Decision.Denied)
            {
                return decision;
            }

            if (decision is Decision.Rewritten rewritten)
            {
                result = decision;
                envelope = rewritten.Envelope;
                try
                {
                    request = RequestInfo.Parse(envelope);
                }
                catch (WsManException)
                {
                    return Decision.Deny("the rewritten request is not a valid WS-Management request");
                }
            }
        }

        return result;
    }

    public string FilterResponse(ClientIdentity client, RequestInfo request, string response) =>
        _policies.Aggregate(response, (current, policy) => policy.FilterResponse(client, request, current));
}

/// <summary>Lets only reads through: gets, enumerations and queries. No write, method call or event subscription.</summary>
public sealed partial class ReadOnlyPolicy : IWinRmPolicy
{
    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(request);
        return request.Operation.IsReadOnly ? Decision.Allow : Decision.Deny($"{client.Name} may only read");
    }
}

/// <summary>
/// Refuses the requests that name one of its classes, without case: as the class of the resource, or in a query
/// (<c>FROM</c>, <c>ISA</c>, <c>ASSOCIATORS OF</c>).
/// </summary>
/// <remarks>
/// A request whose class cannot be read is refused too: a resource that is not a WMI class, or a query that does not parse.
/// Those that continue an operation already judged, and <c>Identify</c>, name none and go through. With no class denied,
/// everything goes through. A class is judged by its name only: a query on its superclass still gives its instances.
/// </remarks>
public sealed partial class DeniedClassesPolicy(params string[] classes) : IWinRmPolicy
{
    /// <summary>The action of the message that ends an operation of Windows' client.</summary>
    internal const string EndAction = "http://schemas.microsoft.com/wbem/wsman/1/wsman/End";

    private readonly string[] _classes = [.. classes];

    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (_classes.Length == 0)
        {
            return Decision.Allow;
        }

        var named = request.Classes();
        var isReadable = true;
        switch (request.Filter)
        {
            case RequestFilter.Wql { Query: var query }:
                isReadable = AddQueryClasses(named, query);
                break;
            case RequestFilter.Association { Object: var target }:
                // Its resource URI may also be the name of the class alone.
                named.Add(target.ClassName);
                break;
            case RequestFilter.Other:
                // The class of the resource does not tell what the filter names.
                isReadable = false;
                break;
            default:
                break;
        }

        if (named.Find(IsDenied) is { } denied)
        {
            return Decision.Deny($"access to {denied} is denied");
        }

        if (!isReadable || !named.TrueForAll(QueryReader.IsClassName))
        {
            return Decision.Deny("the class of this request cannot be read");
        }

        var namesNone = request.Action == EndAction || request.Operation.Kind is OperationKind.Pull
            or OperationKind.Release
            or OperationKind.Unsubscribe
            or OperationKind.Identify;
        return named.Count > 0 || namesNone
            ? Decision.Allow
            : Decision.Deny("the class of this request cannot be read");
    }

    /// <summary>Adds the classes that a query names; false when it cannot be read.</summary>
    private static bool AddQueryClasses(List<string> named, string query)
    {
        if (QueryReader.Classes(query) is not { } classes)
        {
            return false;
        }

        named.AddRange(classes);
        return true;
    }
}
