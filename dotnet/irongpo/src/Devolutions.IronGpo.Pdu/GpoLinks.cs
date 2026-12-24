using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>A link from a site, a domain or an organizational unit to a policy.</summary>
/// <param name="Gpo">The distinguished name of the policy.</param>
/// <param name="Options">Bit 0 disables the link, bit 1 enforces it. The others are kept.</param>
public sealed record GpoLink(string Gpo, uint Options = 0)
{
    private const uint Disabled = 1;
    private const uint Enforced = 2;

    public bool IsDisabled
    {
        get => (Options & Disabled) != 0;
        init => Options = value ? Options | Disabled : Options & ~Disabled;
    }

    /// <summary>
    /// Whether containers below cannot block the policy, and it wins over theirs. Means nothing for a disabled link.
    /// </summary>
    public bool IsEnforced
    {
        get => (Options & Enforced) != 0;
        init => Options = value ? Options | Enforced : Options & ~Enforced;
    }

    /// <summary>
    /// The identifier of the policy. Policies of two domains can have the same one: that of the default domain policy is the
    /// same everywhere.
    /// </summary>
    public Guid? GpoId =>
        DistinguishedName.FirstValue(Gpo, "CN") is { } name && FileText.TryParse(name, out var id) ? id : null;

    internal bool IsTo(string gpo) => DistinguishedName.Normalize(Gpo) == DistinguishedName.Normalize(gpo);
}

/// <summary>
/// <c>gPLink</c>: the links of a site, a domain or an organizational unit. The attribute has the weakest link first. Windows
/// shows them the other way round: the link with the order 1 is the last one of the attribute, and wins over the others.
/// </summary>
public sealed class GpoLinks
{
    private const string Prefix = "LDAP://";

    /// <summary>In the order of the attribute: the last one is the strongest.</summary>
    public List<GpoLink> Links { get; init; } = [];

    /// <summary>The links with their order, 1 first.</summary>
    public IEnumerable<(int Order, GpoLink Link)> ByOrder()
    {
        for (var index = Links.Count - 1; index >= 0; index--)
        {
            yield return (Links.Count - index, Links[index]);
        }
    }

    /// <summary>
    /// Adds a link so that it has this order: 1 is the strongest. One that is too large makes it the weakest, as Windows does
    /// with a new link.
    /// </summary>
    public void Insert(int order, GpoLink link)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(order, 1);
        Links.Insert(Math.Max(0, Links.Count - (order - 1)), link);
    }

    /// <summary>The first link to this policy, by order.</summary>
    public GpoLink? Find(string gpo) => Links.FindLast(link => link.IsTo(gpo));

    /// <summary>Takes out all links to this policy, and gives how many there were.</summary>
    public int Remove(string gpo) => Links.RemoveAll(link => link.IsTo(gpo));

    /// <summary>
    /// Reads the attribute, which Windows leaves with a space when the last link is gone.
    /// </summary>
    /// <exception cref="WireFormatException">It is not such a list.</exception>
    public static GpoLinks Parse(string text)
    {
        var links = new GpoLinks();
        foreach (var item in BracketedList.Parse(text, "gPLink"))
        {
            var end = item.LastIndexOf(';');
            var gpo = end >= Prefix.Length && item.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)
                ? item[Prefix.Length..end]
                : "";
            if (gpo.AsSpan().IndexOfAny('[', ';') >= 0
                || DistinguishedName.FirstValue(gpo, "CN") is null
                || !uint.TryParse(item[(end + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var options))
            {
                throw new WireFormatException($"'{item}' is not a link of gPLink.");
            }

            links.Links.Add(new GpoLink(gpo, options));
        }

        return links;
    }

    /// <summary>The value for the directory. It is empty without links: delete the attribute then.</summary>
    /// <exception cref="ArgumentException">A link would not be read back as it is.</exception>
    public string ToAttribute()
    {
        foreach (var link in Links)
        {
            if (DistinguishedName.FirstValue(link.Gpo, "CN") is null
                || link.Gpo.AsSpan().IndexOfAny("[];\0") >= 0)
            {
                throw new ArgumentException($"There can be no link to '{link.Gpo}'.");
            }
        }

        return ToString();
    }

    public override string ToString() => string.Concat(
        Links.Select(link => string.Create(CultureInfo.InvariantCulture, $"[{Prefix}{link.Gpo};{link.Options}]")));

    /// <summary>
    /// Whether <c>gPOptions</c> of a domain or an organizational unit blocks the policies from above that are not enforced.
    /// </summary>
    public static bool BlocksInheritance(uint options) => (options & 1) != 0;
}

/// <summary>The form of <c>gPLink</c> and of the lists of extensions: <c>[a][b]</c>.</summary>
internal static class BracketedList
{
    internal static List<string> Parse(string text, string what)
    {
        var items = new List<string>();
        for (var start = 0; ; start++)
        {
            while (start < text.Length && char.IsWhiteSpace(text[start]))
            {
                start++;
            }

            if (start == text.Length)
            {
                return items;
            }

            var end = text[start] == '[' ? text.IndexOf(']', start) : -1;
            if (end < 0)
            {
                throw new WireFormatException($"{what} is not a list in brackets.");
            }

            items.Add(text[(start + 1)..end]);
            start = end;
        }
    }
}
