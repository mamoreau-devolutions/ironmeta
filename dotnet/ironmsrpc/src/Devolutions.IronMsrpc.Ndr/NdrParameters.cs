namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// The parameters of a request or a response, one after the other (see <see cref="NdrType.Parameters()"/>). Unlike the members
/// of a structure, each is followed by what it points to.
/// </summary>
/// <typeparam name="T">The parameters: a tuple, or a class with a property for each.</typeparam>
public sealed class NdrParameters<T>
{
    private readonly Action<NdrEncoder, T> _encode;
    private readonly Func<NdrDecoder, T> _decode;

    internal NdrParameters(Action<NdrEncoder, T> encode, Func<NdrDecoder, T> decode)
    {
        _encode = encode;
        _decode = decode;
    }

    public void Encode(NdrEncoder encoder, T value) => _encode(encoder, value);

    public T Decode(NdrDecoder decoder) => _decode(decoder);

    /// <summary>Encodes a whole stub.</summary>
    public byte[] Encode(NdrSyntax syntax, T value)
    {
        var encoder = new NdrEncoder(syntax);
        _encode(encoder, value);
        return encoder.ToArray();
    }

    /// <summary>Decodes a whole stub; what follows the parameters is ignored.</summary>
    public T Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub) => _decode(new NdrDecoder(syntax, stub));

    /// <summary>
    /// Adds a parameter to those of a class, for lists too long for a tuple (see
    /// <see cref="NdrType.ParametersOf{T}"/>).
    /// </summary>
    public NdrParameters<T> With<TValue>(NdrType<TValue> type, Func<T, TValue> get, Action<T, TValue> set)
    {
        var (encode, decode) = (_encode, _decode);
        return new(
            (encoder, value) =>
            {
                encode(encoder, value);
                encoder.WriteValue(type, get(value));
            },
            decoder =>
            {
                var value = decode(decoder);
                set(value, decoder.ReadValue(type));
                return value;
            });
    }
}

public static partial class NdrType
{
    /// <summary>No parameter.</summary>
    public static NdrParameters<ValueTuple> Parameters() => new((_, _) => { }, _ => default);

    /// <summary>
    /// The parameters that are properties of <typeparamref name="T"/>: call <see cref="NdrParameters{T}.With"/> for each.
    /// </summary>
    public static NdrParameters<T> ParametersOf<T>()
        where T : class, new() => new((_, _) => { }, _ => new T());

    /// <summary>One parameter.</summary>
    public static NdrParameters<T> Parameters<T>(NdrType<T> type) =>
        new((e, v) => e.WriteValue(type, v), d => d.ReadValue(type));

    /// <summary>Two parameters.</summary>
    public static NdrParameters<(T1, T2)> Parameters<T1, T2>(NdrType<T1> type1, NdrType<T2> type2) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
        },
        d => (d.ReadValue(type1), d.ReadValue(type2)));

    /// <summary>Three parameters.</summary>
    public static NdrParameters<(T1, T2, T3)> Parameters<T1, T2, T3>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
        },
        d => (d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3)));

    /// <summary>Four parameters.</summary>
    public static NdrParameters<(T1, T2, T3, T4)> Parameters<T1, T2, T3, T4>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3, NdrType<T4> type4) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
            e.WriteValue(type4, v.Item4);
        },
        d => (d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3), d.ReadValue(type4)));

    /// <summary>Five parameters.</summary>
    public static NdrParameters<(T1, T2, T3, T4, T5)> Parameters<T1, T2, T3, T4, T5>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3, NdrType<T4> type4,
        NdrType<T5> type5) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
            e.WriteValue(type4, v.Item4);
            e.WriteValue(type5, v.Item5);
        },
        d => (d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3), d.ReadValue(type4), d.ReadValue(type5)));

    /// <summary>Six parameters.</summary>
    public static NdrParameters<(T1, T2, T3, T4, T5, T6)> Parameters<T1, T2, T3, T4, T5, T6>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3, NdrType<T4> type4,
        NdrType<T5> type5, NdrType<T6> type6) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
            e.WriteValue(type4, v.Item4);
            e.WriteValue(type5, v.Item5);
            e.WriteValue(type6, v.Item6);
        },
        d => (
            d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3), d.ReadValue(type4),
            d.ReadValue(type5), d.ReadValue(type6)));

    /// <summary>Seven parameters.</summary>
    public static NdrParameters<(T1, T2, T3, T4, T5, T6, T7)> Parameters<T1, T2, T3, T4, T5, T6, T7>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3, NdrType<T4> type4,
        NdrType<T5> type5, NdrType<T6> type6, NdrType<T7> type7) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
            e.WriteValue(type4, v.Item4);
            e.WriteValue(type5, v.Item5);
            e.WriteValue(type6, v.Item6);
            e.WriteValue(type7, v.Item7);
        },
        d => (
            d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3), d.ReadValue(type4),
            d.ReadValue(type5), d.ReadValue(type6), d.ReadValue(type7)));

    /// <summary>Eight parameters.</summary>
    public static NdrParameters<(T1, T2, T3, T4, T5, T6, T7, T8)> Parameters<T1, T2, T3, T4, T5, T6, T7, T8>(
        NdrType<T1> type1, NdrType<T2> type2, NdrType<T3> type3, NdrType<T4> type4,
        NdrType<T5> type5, NdrType<T6> type6, NdrType<T7> type7, NdrType<T8> type8) => new(
        (e, v) =>
        {
            e.WriteValue(type1, v.Item1);
            e.WriteValue(type2, v.Item2);
            e.WriteValue(type3, v.Item3);
            e.WriteValue(type4, v.Item4);
            e.WriteValue(type5, v.Item5);
            e.WriteValue(type6, v.Item6);
            e.WriteValue(type7, v.Item7);
            e.WriteValue(type8, v.Item8);
        },
        d => (
            d.ReadValue(type1), d.ReadValue(type2), d.ReadValue(type3), d.ReadValue(type4),
            d.ReadValue(type5), d.ReadValue(type6), d.ReadValue(type7), d.ReadValue(type8)));
}
