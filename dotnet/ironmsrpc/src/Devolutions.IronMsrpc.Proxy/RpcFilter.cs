using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Proxy;

/// <summary>
/// How much of the stub data of a request a relay sees, from the authentication level of the association (MS-RPCE 3.3.1.5.2).
/// </summary>
/// <remarks>
/// At every level the headers are in the clear: the interface of each presentation context, and the context, the opnum, the call
/// ID and the object UUID of each request. Header signing protects them from changes, and does not hide them.
/// </remarks>
public enum StubVisibility
{
    /// <summary>No packet protection: the stub can be read and rewritten.</summary>
    Clear,

    /// <summary>Packet integrity: the stub can be read, but not rewritten, as that breaks its signature.</summary>
    Signed,

    /// <summary>
    /// Packet privacy: the stub is encrypted. Only a proxy that terminates the association sees it
    /// (<see cref="RpcProxy.TerminateAsync"/>).
    /// </summary>
    Sealed,
}

/// <summary>A bind or alter_context of the client.</summary>
public sealed record BindInfo
{
    public required uint CallId { get; init; }

    /// <summary>Whether it is an alter_context.</summary>
    public required bool IsAlterContext { get; init; }

    /// <summary>The interfaces that it offers, each once.</summary>
    public required IReadOnlyList<SyntaxId> Interfaces { get; init; }

    /// <summary>The security package and the level that the client asks for; null without authentication.</summary>
    public (AuthType Type, AuthLevel Level)? Auth { get; init; }
}

/// <summary>The client that a terminating proxy authenticated.</summary>
/// <param name="Name">The name that the security package gave, such as <c>DOMAIN\user</c>.</param>
/// <param name="AuthType">How it authenticated.</param>
/// <param name="AuthLevel">The level of its association.</param>
public sealed record ClientIdentity(string Name, AuthType AuthType, AuthLevel AuthLevel);

/// <summary>A request of the client.</summary>
public sealed record RequestInfo
{
    public required uint CallId { get; init; }

    public required ushort ContextId { get; init; }

    /// <summary>The interface of the presentation context; null for a context that the relay did not see bound.</summary>
    public SyntaxId? Interface { get; init; }

    /// <summary>The transfer syntax of the stub, once the server accepted the context.</summary>
    public NdrSyntax? Syntax { get; init; }

    public required ushort Opnum { get; init; }

    public Guid? Object { get; init; }

    public required AuthLevel AuthLevel { get; init; }

    public required StubVisibility Visibility { get; init; }
}

/// <summary>What to do with a request.</summary>
public sealed class Verdict
{
    private Verdict()
    {
    }

    /// <summary>Forwards it unchanged.</summary>
    public static Verdict Allow { get; } = new();

    /// <summary>Does not forward it: the client gets a fault with <see cref="RpcStatus.ErrorAccessDenied"/>.</summary>
    public static Verdict Deny { get; } = DenyWith(RpcStatus.ErrorAccessDenied);

    internal uint? Status { get; private init; }

    internal byte[]? Stub { get; private init; }

    /// <summary>Does not forward it: the client gets a fault with this status.</summary>
    public static Verdict DenyWith(uint status) => new() { Status = status };

    /// <summary>
    /// Forwards it with another stub. The request is denied unless its stub was given to the filter, in the clear.
    /// </summary>
    public static Verdict Rewrite(byte[] stub)
    {
        ArgumentNullException.ThrowIfNull(stub);
        return new() { Stub = stub };
    }
}

/// <summary>
/// The decisions of a proxy about one connection. This one lets everything through: override what must be decided. The calls come
/// one at a time.
/// </summary>
public class RpcFilter
{
    /// <summary>
    /// Whether to allow a bind or alter_context. A bind that is denied gets a bind_nak, and an alter_context a fault. A
    /// terminating proxy does not ask: it accepts every interface, and asks for each call.
    /// </summary>
    public virtual bool OnBind(BindInfo bind) => true;

    /// <summary>
    /// The client that a terminating proxy authenticated, or null if it did not authenticate: asked once, at its first call. If
    /// false, every call is denied, and the proxy never connects to the server. A relay does not ask.
    /// </summary>
    public virtual bool OnClient(ClientIdentity? client) => true;

    /// <summary>
    /// Whether <see cref="OnRequest"/> needs the stub of this request: its fragments are then held until the last one. Not asked
    /// about a stub that is <see cref="StubVisibility.Sealed"/>.
    /// </summary>
    public virtual bool WantsStub(RequestInfo request) => false;

    /// <summary>Decides about a request.</summary>
    /// <param name="request">The request.</param>
    /// <param name="stub">
    /// Its whole stub when <see cref="WantsStub"/> asked for it, else null. A verification trailer at its end is not part of it,
    /// but the 0 to 3 bytes that aligned the trailer are.
    /// </param>
    public virtual Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub) => Verdict.Allow;

    /// <summary>The end of a call that was forwarded, or that a terminating proxy denied.</summary>
    /// <param name="request">The request.</param>
    /// <param name="status">The status of the fault; null for a response.</param>
    /// <param name="stub">The stub of the response, when the proxy has it whole and in the clear.</param>
    public virtual void OnResponse(RequestInfo request, uint? status, ReadOnlyMemory<byte>? stub)
    {
    }
}
