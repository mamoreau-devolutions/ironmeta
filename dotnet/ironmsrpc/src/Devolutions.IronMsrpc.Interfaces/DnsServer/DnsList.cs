using System.Collections;
using System.Runtime.CompilerServices;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>
/// A list that does not change, and is equal to another with the same items: the data of two records can be compared.
/// Write it as a collection expression, such as <c>[1, 2]</c>; an array converts to it.
/// </summary>
[CollectionBuilder(typeof(DnsList), nameof(DnsList.Create))]
public sealed class DnsList<T> : IReadOnlyList<T>, IEquatable<DnsList<T>>
{
    private readonly T[] _items;

    internal DnsList(T[] items) => _items = items;

    public int Count => _items.Length;

    public ReadOnlySpan<T> Span => _items;

    public T this[int index] => _items[index];

    /// <summary>A copy of the array.</summary>
    public static implicit operator DnsList<T>(T[] items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return DnsList.Create<T>(items);
    }

    public static bool operator ==(DnsList<T>? left, DnsList<T>? right) =>
        left is null ? right is null : left.Equals(right);

    public static bool operator !=(DnsList<T>? left, DnsList<T>? right) => !(left == right);

    public T[] ToArray() => [.. _items];

    public bool Equals(DnsList<T>? other) => other is not null && Span.SequenceEqual(other.Span, null);

    public override bool Equals(object? obj) => Equals(obj as DnsList<T>);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var item in _items)
        {
            hash.Add(item);
        }

        return hash.ToHashCode();
    }

    /// <summary>The items; bytes in hexadecimal.</summary>
    public override string ToString() =>
        _items is byte[] bytes ? Convert.ToHexString(bytes) : $"[{string.Join(", ", _items)}]";

    public IEnumerator<T> GetEnumerator() => ((IEnumerable<T>)_items).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>Makes a <see cref="DnsList{T}"/>.</summary>
public static class DnsList
{
    /// <summary>A list of a copy of these items.</summary>
    public static DnsList<T> Create<T>(ReadOnlySpan<T> items) => new(items.ToArray());
}
