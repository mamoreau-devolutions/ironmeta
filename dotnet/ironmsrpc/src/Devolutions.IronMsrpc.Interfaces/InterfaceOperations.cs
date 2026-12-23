using System.Collections.Frozen;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces;

/// <summary>
/// The operations of an interface, by what they do: for the rules of a proxy. The classes that describe the interfaces
/// have them, such as <see cref="Registry.RemoteRegistry.Operations"/>.
/// </summary>
/// <remarks>
/// <para>
/// To let clients only read, allow <see cref="Reading"/>, for example with
/// <c>RpcPolicy.AllowOperations(operations.Interface, operations.Reading)</c>. A rule that denies <see cref="Acting"/>
/// instead lets through the operations that the protocol does not describe, and Windows has some.
/// </para>
/// <para>
/// This goes by the number of the operation, which a proxy sees whatever the protection, and not by its parameters: a
/// client that only reads may still open a handle that would allow more.
/// </para>
/// </remarks>
public sealed class InterfaceOperations
{
    internal InterfaceOperations(SyntaxId syntax, ushort[] reading, ushort[] acting)
    {
        Interface = syntax;
        Reading = reading.ToFrozenSet();
        Acting = acting.ToFrozenSet();
    }

    public SyntaxId Interface { get; }

    /// <summary>The opnums that read, open and close handles, and wait.</summary>
    public IReadOnlySet<ushort> Reading { get; }

    /// <summary>The opnums that change something, end something, write a file, or reach a user.</summary>
    public IReadOnlySet<ushort> Acting { get; }
}
