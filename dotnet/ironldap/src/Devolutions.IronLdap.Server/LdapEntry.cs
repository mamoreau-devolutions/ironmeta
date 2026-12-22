using System.Collections.Immutable;
using System.Text;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <summary>An entry of the directory: its DN as it was added, and its attributes. It never changes.</summary>
public sealed record LdapEntry(string Dn, IReadOnlyList<PartialAttribute> Attributes)
{
    /// <summary>An attribute, by name without regard to case.</summary>
    public PartialAttribute? Attribute(string name)
    {
        foreach (var attribute in Attributes)
        {
            if (attribute.Is(name))
            {
                return attribute;
            }
        }

        return null;
    }

    /// <summary>The values of an attribute; none when the entry does not have it.</summary>
    public IReadOnlyList<byte[]> Values(string name) => Attribute(name)?.Values ?? [];

    internal bool HasClass(string name) => Values("objectClass").Any(
        value => ValueComparer.Instance.Equals(value, Encoding.UTF8.GetBytes(name)));

    /// <summary>
    /// The URLs of a referral object (RFC 3296): an entry of class <c>referral</c> with <c>ref</c> values. Null for
    /// others.
    /// </summary>
    internal IReadOnlyList<string>? ReferralUrls() => Values("ref") is { Count: > 0 } urls && HasClass("referral")
        ? [.. urls.Select(Encoding.UTF8.GetString)]
        : null;
}

/// <summary>Values without regard to ASCII case, as most Active Directory syntaxes compare them.</summary>
internal sealed class ValueComparer : IEqualityComparer<byte[]>, IComparer<byte[]>
{
    public static ValueComparer Instance { get; } = new();

    public static byte ToLower(byte value) => value is >= (byte)'A' and <= (byte)'Z' ? (byte)(value | 0x20) : value;

    public static byte[] ToLower(byte[] value) => Array.ConvertAll(value, ToLower);

    public bool Equals(byte[]? x, byte[]? y) => x is null || y is null ? x == y : Equals(x.AsSpan(), y);

    public static bool Equals(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        if (x.Length != y.Length)
        {
            return false;
        }

        for (var i = 0; i < x.Length; i++)
        {
            if (ToLower(x[i]) != ToLower(y[i]))
            {
                return false;
            }
        }

        return true;
    }

    public int GetHashCode(byte[] obj)
    {
        var hash = default(HashCode);
        hash.AddBytes(ToLower(obj));
        return hash.ToHashCode();
    }

    public int Compare(byte[]? x, byte[]? y) => ToLower(x ?? []).AsSpan().SequenceCompareTo(ToLower(y ?? []));
}

/// <summary>Changes a copy of an entry.</summary>
internal sealed class EntryEditor
{
    private readonly List<Attribute> _attributes;

    public EntryEditor(LdapEntry? entry = null) =>
        _attributes = [.. entry?.Attributes.Select(a => new Attribute(a.AttributeType, [.. a.Values])) ?? []];

    public LdapEntry ToEntry(string dn) => new(
        dn,
        _attributes.Select(a => new PartialAttribute(a.Name, a.Values.ToImmutableArray())).ToImmutableArray());

    public List<byte[]>? Values(string name) => Find(name)?.Values;

    /// <summary>False when the attribute already has the value.</summary>
    public bool AddValue(string name, byte[] value)
    {
        var attribute = Find(name);
        if (attribute is null)
        {
            _attributes.Add(attribute = new Attribute(name, []));
        }

        if (!attribute.Set.Add(value))
        {
            return false;
        }

        attribute.Values.Add(value);
        return true;
    }

    /// <summary>
    /// Removes a value, and the attribute when it has no other; false when the attribute does not have it.
    /// </summary>
    public bool RemoveValue(string name, byte[] value)
    {
        if (Find(name) is not { } attribute || !attribute.Set.Remove(value))
        {
            return false;
        }

        attribute.Values.RemoveAll(other => ValueComparer.Instance.Equals(other, value));
        if (attribute.Values.Count == 0)
        {
            _attributes.Remove(attribute);
        }

        return true;
    }

    public bool RemoveAttribute(string name) => _attributes.RemoveAll(attribute => attribute.Is(name)) > 0;

    /// <summary>Changes the values of an attribute; false when there is no such attribute.</summary>
    public bool Transform(string name, Converter<byte[], byte[]> change)
    {
        if (Find(name) is not { } attribute)
        {
            return false;
        }

        var index = _attributes.IndexOf(attribute);
        _attributes[index] = new Attribute(attribute.Name, attribute.Values.ConvertAll(change));
        return true;
    }

    private Attribute? Find(string name) => _attributes.Find(attribute => attribute.Is(name));

    private sealed class Attribute(string name, List<byte[]> values)
    {
        private HashSet<byte[]>? _set;

        public string Name => name;

        public List<byte[]> Values => values;

        public HashSet<byte[]> Set => _set ??= new HashSet<byte[]>(values, ValueComparer.Instance);

        public bool Is(string other) => name.Equals(other, StringComparison.OrdinalIgnoreCase);
    }
}
