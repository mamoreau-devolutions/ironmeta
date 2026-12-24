using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The types that the structures of the protocol are made of.</summary>
internal static class FirewallNdr
{
    /// <summary>The most elements in a list of a rule, by the ranges of the interface definition.</summary>
    public const int MaxElements = 10_000;

    /// <summary>The most rules in a list. The specification has no limit.</summary>
    public const int MaxRules = 1 << 16;

    /// <summary>An IPv4 address as a number, its first octet the high one.</summary>
    public static readonly NdrType<IPAddress> Address4 = DhcpNdr.Address;

    /// <summary>An IPv6 address as its bytes.</summary>
    public static readonly NdrType<IPAddress> Address6 = Map(
        FixedBytes(16),
        a => a.AddressFamily == AddressFamily.InterNetworkV6
            ? a.GetAddressBytes()
            : throw new ArgumentException($"{a} is not an IPv6 address", nameof(a)),
        b => new IPAddress(b));

    public static readonly NdrType<string?> Text = Unique(WideString);

    /// <summary>
    /// Names. A null one does not decode: without it, the rule would look wider or narrower than it is.
    /// </summary>
    public static readonly NdrType<string?[]> Names = DhcpNdr.Checked(
        List(Text),
        names =>
        {
            if (names.Contains(null))
            {
                throw new WireFormatException("a rule with a null name in a list");
            }
        });

    /// <summary>
    /// A number of elements, then a pointer to them. A count that is not the number of the elements does not decode: a
    /// condition would be lost.
    /// </summary>
    public static NdrType<T[]> List<T>(NdrType<T> element) => new ListType<T>(DhcpNdr.Counted(element));

    /// <summary>A structure of two members without pointers.</summary>
    public static NdrType<T> Pair<T, T1, T2>(
        NdrType<T1> first, NdrType<T2> second, Func<T, (T1 First, T2 Second)> split, Func<T1, T2, T> join) =>
        new PairType<T, T1, T2>(first, second, split, join);

    /// <summary>The bits of <paramref name="value"/> that have no name.</summary>
    public static uint Unknown<T>(T value)
        where T : struct, Enum => Convert.ToUInt32(value, null) & ~Known<T>.Bits;

    /// <summary>Keywords and ranges, as a text.</summary>
    public static string Join<T>(FirewallPortKeywords keywords, IReadOnlyCollection<T> ranges) =>
        (keywords, ranges.Count) switch
        {
            (0, 0) => "any",
            (0, _) => string.Join(", ", ranges),
            (_, 0) => $"{keywords}",
            _ => $"{keywords}, {string.Join(", ", ranges)}",
        };

    private static class Known<T>
        where T : struct, Enum
    {
        public static readonly uint Bits =
            Enum.GetValues<T>().Aggregate(0u, (bits, value) => bits | Convert.ToUInt32(value, null));
    }

    private sealed class ListType<T>(NdrType<T[]> list) : NdrType<T[]>
    {
        public override int Alignment(NdrSyntax syntax) => list.Alignment(syntax);

        public override void EncodeInline(NdrEncoder encoder, T[] value)
        {
            ArgumentNullException.ThrowIfNull(value);
            if (value.Length > MaxElements)
            {
                throw new ArgumentException($"{value.Length} elements, above {MaxElements}", nameof(value));
            }

            list.EncodeInline(encoder, value);
        }

        public override void EncodeDeferred(NdrEncoder encoder, T[] value) => list.EncodeDeferred(encoder, value);

        public override T[] DecodeInline(NdrDecoder decoder) => list.DecodeInline(decoder);

        public override void DecodeDeferred(NdrDecoder decoder, ref T[] value)
        {
            list.DecodeDeferred(decoder, ref value);
            if (value.Length > MaxElements)
            {
                throw new WireFormatException($"{value.Length} elements, above {MaxElements}");
            }
        }
    }

    private sealed class PairType<T, T1, T2>(
        NdrType<T1> first, NdrType<T2> second, Func<T, (T1 First, T2 Second)> split, Func<T1, T2, T> join) : NdrType<T>
    {
        public override int Alignment(NdrSyntax syntax) => Math.Max(first.Alignment(syntax), second.Alignment(syntax));

        public override void EncodeInline(NdrEncoder encoder, T value)
        {
            var alignment = Alignment(encoder.Syntax);
            var members = split(value);
            encoder.Align(alignment);
            first.EncodeInline(encoder, members.First);
            second.EncodeInline(encoder, members.Second);
            encoder.AlignNdr64(alignment);
        }

        public override T DecodeInline(NdrDecoder decoder)
        {
            var alignment = Alignment(decoder.Syntax);
            decoder.Align(alignment);
            var value = join(first.DecodeInline(decoder), second.DecodeInline(decoder));
            decoder.AlignNdr64(alignment);
            return value;
        }
    }
}

/// <summary>Two parameters: a number of elements, then a pointer to them.</summary>
internal sealed class CountedArrayType<T>(NdrType<T> element) : NdrType<T[]>
{
    private readonly NdrType<T[]?> _elements = Unique(Conformant(element));

    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    public override void EncodeInline(NdrEncoder encoder, T[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        encoder.WriteUInt32((uint)value.Length);
        encoder.WriteValue(_elements, value.Length == 0 ? null : value);
    }

    public override T[] DecodeInline(NdrDecoder decoder)
    {
        var count = decoder.ReadUInt32();
        var elements = decoder.ReadValue(_elements) ?? [];
        return count == elements.Length && count <= FirewallNdr.MaxElements
            ? elements
            : throw new WireFormatException($"a count of {count} for {elements.Length} elements");
    }
}
