using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary>
/// <c>EvtRpcVariant</c> (MS-EVEN6 2.2.7): a property of a channel or of a publisher, or a value of a message.
/// </summary>
public abstract record EventVariant
{
    private static readonly NdrUnion<EventVariant> Arms = Union<EventVariant>(NdrDiscriminant.UInt32)
        .Arm<Null, int>(0, I32, _ => 0, _ => new())
        .Arm<Boolean, bool>(1, Bool, a => a.Value, v => new(v))
        .Arm<UInt32, uint>(2, U32, a => a.Value, v => new(v))
        .Arm<UInt64, ulong>(3, U64, a => a.Value, v => new(v))
        .Arm<String, string?>(4, Unique(WideString), a => a.Value, v => new(v))
        .Arm<Id, Guid?>(5, UniqueValue(Uuid), a => a.Value, v => new(v))
        .Arm<BooleanArray, bool[]>(6, Counted(Bool), a => a.Values, v => new(v))
        .Arm<UInt32Array, uint[]>(7, Counted(U32), a => a.Values, v => new(v))
        .Arm<UInt64Array, ulong[]>(8, Counted(U64), a => a.Values, v => new(v))
        .Arm<StringArray, string?[]>(9, Counted(Unique(WideString)), a => a.Values, v => new(v))
        .Arm<IdArray, Guid[]>(10, Counted(Uuid), a => a.Values, v => new(v));

    /// <summary><c>EvtRpcVariantList</c>.</summary>
    internal static readonly NdrType<EventVariant[]> List = Counted(Map(
        Struct<Structure>()
            .Field(U32, s => Arms.DiscriminantOf(s.Value), (_, _) => { })
            .Field(U32, _ => 0u, (_, _) => { })
            .Field(Arms, s => s.Value, (s, v) => s.Value = v),
        (EventVariant value) => new Structure { Value = value },
        structure => structure.Value));

    private EventVariant()
    {
    }

    /// <summary>What a property that is not set holds.</summary>
    public sealed record Null : EventVariant;

    public sealed record Boolean(bool Value) : EventVariant;

    public sealed record UInt32(uint Value) : EventVariant;

    public sealed record UInt64(ulong Value) : EventVariant;

    public sealed record String(string? Value) : EventVariant;

    public sealed record Id(Guid? Value) : EventVariant;

    public sealed record BooleanArray(bool[] Values) : EventVariant;

    public sealed record UInt32Array(uint[] Values) : EventVariant;

    public sealed record UInt64Array(ulong[] Values) : EventVariant;

    public sealed record StringArray(string?[] Values) : EventVariant;

    public sealed record IdArray(Guid[] Values) : EventVariant;

    /// <summary>A structure of a count and a pointer to as many elements.</summary>
    private static NdrType<T[]> Counted<T>(NdrType<T> element) => Map(
        Struct<CountedArray<T>>()
            .Field(U32, a => (uint)(a.Values?.Length ?? 0), (_, _) => { })
            .Field(Unique(Conformant(element)), a => a.Values, (a, v) => a.Values = v),
        (T[] values) => new CountedArray<T> { Values = values },
        array => array.Values ?? []);

    private sealed class CountedArray<T>
    {
        public T[]? Values { get; set; }
    }

    private sealed class Structure
    {
        public EventVariant Value { get; set; } = new Null();
    }
}
