using System.Collections;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// A <c>name-list</c> (RFC 4251 section 5): comma-separated, non-empty US-ASCII names, such as algorithm names.
/// Creating one does not check the names; writing and parsing it do.
/// </summary>
[CollectionBuilder(typeof(NameList), nameof(Create))]
public sealed class NameList : IReadOnlyList<string>, IEquatable<NameList>
{
    public static readonly NameList Empty = new([]);

    private readonly string[] _names;

    private NameList(string[] names) => _names = names;

    public int Count => _names.Length;

    public string this[int index] => _names[index];

    public static NameList Create(ReadOnlySpan<string> names) => new(names.ToArray());

    public static NameList Create(IEnumerable<string> names) => new([.. names]);

    /// <summary>Parses the content of a <c>name-list</c>, the bytes after its length.</summary>
    public static NameList Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return Empty;
        }

        if (bytes.IndexOfAnyExceptInRange((byte)0, (byte)0x7f) >= 0)
        {
            throw new WireFormatException("name-list is not US-ASCII");
        }

        var names = Encoding.ASCII.GetString(bytes).Split(',');
        if (names.Contains(string.Empty))
        {
            throw new WireFormatException("empty name in a name-list");
        }

        return new NameList(names);
    }

    /// <summary>
    /// The algorithm negotiation of RFC 4253 section 7.1: the first name of this list (the client's) that
    /// <paramref name="server"/> also has.
    /// </summary>
    public string? FirstMatch(NameList server) => Array.Find(_names, server.Contains);

    public bool Contains(string name) => Array.IndexOf(_names, name) >= 0;

    public IEnumerator<string> GetEnumerator() => ((IEnumerable<string>)_names).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public bool Equals(NameList? other) => other is not null && _names.AsSpan().SequenceEqual(other._names);

    public override bool Equals(object? obj) => Equals(obj as NameList);

    public override int GetHashCode() => ToString().GetHashCode(StringComparison.Ordinal);

    public override string ToString() => string.Join(',', _names);

    internal void Validate()
    {
        foreach (var name in _names)
        {
            if (name.Length == 0 || !Ascii.IsValid(name) || name.Contains(','))
            {
                throw new ArgumentException($"`{name}` is not a non-empty US-ASCII name without a comma");
            }
        }
    }
}
