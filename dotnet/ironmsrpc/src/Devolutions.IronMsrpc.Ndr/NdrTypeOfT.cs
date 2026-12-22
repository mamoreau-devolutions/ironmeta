namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// How a type of an interface is marshaled. Instances are immutable, built once per IDL type from those of
/// <see cref="NdrType"/>.
/// <para>
/// A value is written in up to three parts, in this order: its hoisted conformance (the maximum count of the array it ends
/// with), its inline representation, and the deferred referents of its embedded pointers.
/// <see cref="NdrEncoder.WriteValue"/> writes all three. They are separate so that a structure can write the conformance of
/// its trailing array first, and the referents of all its members after all its members.
/// </para>
/// </summary>
public abstract class NdrType<T>
{
    /// <summary>Whether the type is, or ends with, a conformant array.</summary>
    public virtual bool IsConformant => false;

    /// <summary>Alignment of the inline representation, the largest alignment of its members.</summary>
    public abstract int Alignment(NdrSyntax syntax);

    /// <summary>Writes the maximum count of a trailing conformant array.</summary>
    public virtual void EncodeConformance(NdrEncoder encoder, T value)
    {
    }

    /// <summary>Writes the inline representation: primitives, the referent IDs of pointers, the elements of arrays.</summary>
    public abstract void EncodeInline(NdrEncoder encoder, T value);

    /// <summary>Writes the referents of embedded pointers, depth first, in the order of the pointers.</summary>
    public virtual void EncodeDeferred(NdrEncoder encoder, T value)
    {
    }

    /// <summary>Reads the hoisted maximum count, for <see cref="NdrDecoder.PopConformance"/>.</summary>
    public virtual void DecodeConformance(NdrDecoder decoder)
    {
    }

    /// <summary>
    /// Reads the inline representation. What the deferred phase needs goes to <see cref="NdrDecoder.Defer"/>, once per value
    /// whatever the input.
    /// </summary>
    public abstract T DecodeInline(NdrDecoder decoder);

    /// <summary>Reads the referents of the embedded pointers into <paramref name="value"/>.</summary>
    public virtual void DecodeDeferred(NdrDecoder decoder, ref T value)
    {
    }

    /// <summary>
    /// What <c>[range]</c> bounds: an integer, the maximum count of an array; null for a null pointer, which is in any range.
    /// </summary>
    internal virtual Int128? RangeValue(T value) =>
        throw new NotSupportedException($"{typeof(T)} has no value that [range] can bound");

    /// <summary>Whether <see cref="RangeValue"/> is only known after the deferred phase.</summary>
    internal virtual bool IsPointer => false;
}
