using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// The part common to pointers (C706 14.3.10 to 14.3.12, MS-RPCE 2.2.5.3.5): the referent of a pointer embedded in a
/// structure, a union or an array is written after the whole construct, in the order of the pointers, depth first. That of
/// a top-level pointer immediately follows its referent ID.
/// </summary>
internal abstract class PointerType<T> : NdrType<T>
{
    internal override bool IsPointer => true;

    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    /// <summary>Reads the referent ID and keeps it for the deferred phase; the value is not known before.</summary>
    public override T DecodeInline(NdrDecoder decoder)
    {
        decoder.Defer(decoder.ReadPointer());
        return default!;
    }

    /// <summary>Reads the referent of a full pointer, or finds the one its ID already named.</summary>
    protected static TReferent ReadFull<TReferent>(NdrDecoder decoder, NdrType<TReferent> type, ulong id)
    {
        if (decoder.TryGetFullPointer<TReferent>(id, out var known))
        {
            return known;
        }

        var start = decoder.Position;
        var referent = decoder.ReadValue(type);
        decoder.AddFullPointer(id, referent, decoder.Position - start);
        return referent;
    }
}

internal sealed class UniqueType<T>(NdrType<T> referent) : PointerType<T?>
    where T : class
{
    public override void EncodeInline(NdrEncoder encoder, T? value) => encoder.WritePointer(value is not null);

    public override void EncodeDeferred(NdrEncoder encoder, T? value)
    {
        if (value is not null)
        {
            encoder.WriteValue(referent, value);
        }
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T? value) =>
        value = decoder.TakeDeferred() != 0 ? decoder.ReadValue(referent) : null;

    internal override Int128? RangeValue(T? value) => value is null ? null : referent.RangeValue(value);
}

internal sealed class UniqueValueType<T>(NdrType<T> referent) : PointerType<T?>
    where T : struct
{
    public override void EncodeInline(NdrEncoder encoder, T? value) => encoder.WritePointer(value.HasValue);

    public override void EncodeDeferred(NdrEncoder encoder, T? value)
    {
        if (value.HasValue)
        {
            encoder.WriteValue(referent, value.Value);
        }
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T? value) =>
        value = decoder.TakeDeferred() != 0 ? decoder.ReadValue(referent) : null;

    internal override Int128? RangeValue(T? value) => value.HasValue ? referent.RangeValue(value.Value) : null;
}

internal sealed class RefType<T>(NdrType<T> referent) : PointerType<T>
{
    public override void EncodeInline(NdrEncoder encoder, T value)
    {
        if (value is null)
        {
            throw new ArgumentNullException(nameof(value), "null reference pointer");
        }

        encoder.WritePointer(true);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T value) => encoder.WriteValue(referent, value);

    public override T DecodeInline(NdrDecoder decoder) =>
        decoder.ReadPointer() != 0 ? default! : throw new WireFormatException("null NDR reference pointer");

    public override void DecodeDeferred(NdrDecoder decoder, ref T value) => value = decoder.ReadValue(referent);

    internal override Int128? RangeValue(T value) => referent.RangeValue(value);
}

internal sealed class FullType<T>(NdrType<T> referent) : PointerType<T?>
    where T : class
{
    public override void EncodeInline(NdrEncoder encoder, T? value) => encoder.WritePointer(value is not null);

    public override void EncodeDeferred(NdrEncoder encoder, T? value)
    {
        if (value is not null)
        {
            encoder.WriteValue(referent, value);
        }
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T? value)
    {
        var id = decoder.TakeDeferred();
        value = id != 0 ? ReadFull(decoder, referent, id) : null;
    }
}

internal sealed class FullValueType<T>(NdrType<T> referent) : PointerType<T?>
    where T : struct
{
    public override void EncodeInline(NdrEncoder encoder, T? value) => encoder.WritePointer(value.HasValue);

    public override void EncodeDeferred(NdrEncoder encoder, T? value)
    {
        if (value.HasValue)
        {
            encoder.WriteValue(referent, value.Value);
        }
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T? value)
    {
        var id = decoder.TakeDeferred();
        value = id != 0 ? ReadFull(decoder, referent, id) : null;
    }
}
