using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>The types that the structures of the protocol are made of.</summary>
internal static class DhcpNdr
{
    /// <summary><c>DHCP_IP_ADDRESS</c>: an address as a number, its first octet the high one.</summary>
    public static readonly NdrType<IPAddress> Address = Map(U32, ToNumber, FromNumber);

    /// <summary><c>DHCP_IPV6_ADDRESS</c>: the high half as a number, then the low half.</summary>
    public static readonly NdrType<IPAddress> Address6 = Map(
        Struct<Halves>()
            .Field(U64, h => h.High, (h, v) => h.High = v)
            .Field(U64, h => h.Low, (h, v) => h.Low = v),
        ToHalves,
        FromHalves);

    /// <summary><c>DATE_TIME</c>.</summary>
    public static readonly NdrType<DhcpTime> Time = Map(
        Struct<Words>()
            .Field(U32, w => w.Low, (w, v) => w.Low = v)
            .Field(U32, w => w.High, (w, v) => w.High = v),
        t => new Words { Low = (uint)t.Ticks, High = (uint)(t.Ticks >> 32) },
        w => new DhcpTime(((ulong)w.High << 32) | w.Low));

    /// <summary><c>DHCP_BINARY_DATA</c>.</summary>
    public static readonly NdrType<byte[]> Binary = new CountedType<byte>(U8, false);

    public static readonly NdrType<string?> Text = Unique(WideString);

    /// <summary>A structure of its own: a number of elements, then a pointer to them.</summary>
    public static NdrType<T[]> Counted<T>(NdrType<T> element) => new CountedType<T>(element, false);

    /// <summary>The same as two members of a larger structure, which NDR64 does not align as one.</summary>
    public static NdrType<T[]> CountedMembers<T>(NdrType<T> element) => new CountedType<T>(element, true);

    /// <summary>
    /// A structure of a type and the union that it selects, which has the type once more. The two must be the same.
    /// </summary>
    public static NdrType<T> Tagged<T>(NdrUnion<T> union)
        where T : class => Map(
        Struct<Tag<T>>()
            .Field(Enum16, t => t.Type, (t, v) => t.Type = v)
            .Field(union, t => t.Value, (t, v) => t.Value = v),
        v => new Tag<T> { Type = (ushort)union.DiscriminantOf(v), Value = v },
        t => t.Type == union.DiscriminantOf(t.Value)
            ? t.Value
            : throw new WireFormatException(
                $"{typeof(T).Name}: type {t.Type} with a value of type {union.DiscriminantOf(t.Value)}"));

    /// <summary>Looks at a value once it has all that its pointers refer to.</summary>
    public static NdrType<T> Checked<T>(NdrType<T> type, Action<T> check) => new CheckedType<T>(type, check);

    public static uint ToNumber(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Span<byte> bytes = stackalloc byte[4];
        return address.AddressFamily == AddressFamily.InterNetwork && address.TryWriteBytes(bytes, out _)
            ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : throw new ArgumentException($"{address} is not an IPv4 address", nameof(address));
    }

    public static IPAddress FromNumber(uint number)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, number);
        return new IPAddress(bytes);
    }

    private static Halves ToHalves(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Span<byte> bytes = stackalloc byte[16];
        return address.AddressFamily == AddressFamily.InterNetworkV6 && address.TryWriteBytes(bytes, out _)
            ? new Halves
            {
                High = BinaryPrimitives.ReadUInt64BigEndian(bytes),
                Low = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]),
            }
            : throw new ArgumentException($"{address} is not an IPv6 address", nameof(address));
    }

    private static IPAddress FromHalves(Halves halves)
    {
        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, halves.High);
        BinaryPrimitives.WriteUInt64BigEndian(bytes[8..], halves.Low);
        return new IPAddress(bytes);
    }

    private sealed class Tag<T>
        where T : class
    {
        public ushort Type { get; set; }

        public T Value { get; set; } = null!;
    }

    private sealed class Halves
    {
        public ulong High { get; set; }

        public ulong Low { get; set; }
    }

    private sealed class Words
    {
        public uint Low { get; set; }

        public uint High { get; set; }
    }

    private sealed class CountedType<T>(NdrType<T> element, bool isMember) : NdrType<T[]>
    {
        private readonly NdrType<T[]?> _elements = Unique(Conformant(element));

        public override int Alignment(NdrSyntax syntax) => _elements.Alignment(syntax);

        public override void EncodeInline(NdrEncoder encoder, T[] value)
        {
            ArgumentNullException.ThrowIfNull(value);
            if (!isMember)
            {
                encoder.Align(Alignment(encoder.Syntax));
            }

            encoder.WriteValue(U32, (uint)value.Length);
            _elements.EncodeInline(encoder, NullIfEmpty(value));
        }

        public override void EncodeDeferred(NdrEncoder encoder, T[] value) =>
            _elements.EncodeDeferred(encoder, NullIfEmpty(value));

        public override T[] DecodeInline(NdrDecoder decoder)
        {
            if (!isMember)
            {
                decoder.Align(Alignment(decoder.Syntax));
            }

            decoder.Defer(decoder.ReadUInt32());
            _elements.DecodeInline(decoder);
            return [];
        }

        public override void DecodeDeferred(NdrDecoder decoder, ref T[] value)
        {
            var count = decoder.TakeDeferred();
            T[]? elements = null;
            _elements.DecodeDeferred(decoder, ref elements);
            value = elements ?? [];
            if ((ulong)value.Length != count)
            {
                throw new WireFormatException($"a count of {count} for {value.Length} elements");
            }
        }

        private static T[]? NullIfEmpty(T[] value) => value.Length == 0 ? null : value;
    }

    private sealed class CheckedType<T>(NdrType<T> type, Action<T> check) : NdrType<T>
    {
        public override int Alignment(NdrSyntax syntax) => type.Alignment(syntax);

        public override void EncodeInline(NdrEncoder encoder, T value) => type.EncodeInline(encoder, value);

        public override void EncodeDeferred(NdrEncoder encoder, T value) => type.EncodeDeferred(encoder, value);

        public override T DecodeInline(NdrDecoder decoder) => type.DecodeInline(decoder);

        public override void DecodeDeferred(NdrDecoder decoder, ref T value)
        {
            type.DecodeDeferred(decoder, ref value);
            check(value);
        }
    }
}
