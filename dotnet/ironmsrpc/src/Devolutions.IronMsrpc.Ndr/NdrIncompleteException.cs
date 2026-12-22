using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>The stub data ends before the value does: a decoder fed in pieces waits for more.</summary>
public sealed class NdrIncompleteException : WireFormatException
{
    public NdrIncompleteException(long needed, int left)
        : base($"NDR data ends too early: {needed} bytes needed, {left} left")
    {
    }
}
