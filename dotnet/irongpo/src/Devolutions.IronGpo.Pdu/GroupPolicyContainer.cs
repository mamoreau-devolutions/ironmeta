using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>
/// The identifiers of the extensions whose files are here. The first one is of the part of a computer that applies the
/// settings; the others are of the tools that change them, for a computer and for a user.
/// </summary>
public static class ExtensionIds
{
    /// <summary><c>registry.pol</c>: administrative templates.</summary>
    public static readonly Guid Registry = new("35378EAC-683F-11D2-A89A-00C04FBBCFA2");

    public static readonly Guid RegistryMachineTool = new("D02B1F72-3407-48AE-BA88-E8213C6761F1");
    public static readonly Guid RegistryUserTool = new("D02B1F73-3407-48AE-BA88-E8213C6761F1");

    /// <summary><c>GptTmpl.inf</c>, only for a computer.</summary>
    public static readonly Guid Security = new("827D319E-6EAC-11D2-A4EA-00C04F79F83A");

    public static readonly Guid SecurityTool = new("803E14A0-B4FB-11D0-A0D0-00A0C90F574B");

    /// <summary><c>scripts.ini</c> and <c>psscripts.ini</c>.</summary>
    public static readonly Guid Scripts = new("42B5FAAE-6536-11D2-AE5A-0000F87571E3");

    public static readonly Guid ScriptsMachineTool = new("40B6664F-4972-11D1-A7CA-0000F87571E3");
    public static readonly Guid ScriptsUserTool = new("40B66650-4972-11D1-A7CA-0000F87571E3");
}

/// <summary>An extension that has settings in a policy, and the tools that wrote them.</summary>
public sealed record GpoExtension(Guid Id, IReadOnlyList<Guid> Tools);

/// <summary>
/// <c>gPCMachineExtensionNames</c> or <c>gPCUserExtensionNames</c>: the extensions that a computer calls for a policy.
/// Settings of an extension that is not here have no effect.
/// </summary>
public sealed class GpoExtensions
{
    private const int GuidLength = 38;

    /// <summary>In the order of the attribute, which must be ascending.</summary>
    public List<GpoExtension> List { get; init; } = [];

    /// <summary>The extensions that a computer sees: it stops at the first one that is out of order.</summary>
    public IEnumerable<GpoExtension> Seen
    {
        get
        {
            var last = Guid.Empty;
            foreach (var extension in List)
            {
                if (extension.Id.CompareTo(last) < 0)
                {
                    yield break;
                }

                last = extension.Id;
                yield return extension;
            }
        }
    }

    public bool Contains(Guid id) => Seen.Any(extension => extension.Id == id);

    /// <summary>Adds an extension and a tool, each in its place, unless they are there. Puts the list in order.</summary>
    public void Add(Guid id, Guid tool)
    {
        // A stable sort: two entries for one extension keep their order.
        var sorted = List.OrderBy(extension => extension.Id).ToList();
        var at = sorted.FindIndex(extension => extension.Id.CompareTo(id) >= 0);
        if (at >= 0 && sorted[at].Id == id)
        {
            if (!sorted[at].Tools.Contains(tool))
            {
                sorted[at] = sorted[at] with { Tools = [.. sorted[at].Tools.Append(tool).Order()] };
            }
        }
        else
        {
            sorted.Insert(at < 0 ? sorted.Count : at, new GpoExtension(id, [tool]));
        }

        List.Clear();
        List.AddRange(sorted);
    }

    /// <summary>Takes an extension out, for a policy that has no settings of it any more.</summary>
    public bool Remove(Guid id) => List.RemoveAll(extension => extension.Id == id) > 0;

    /// <exception cref="WireFormatException">It is not such a list.</exception>
    public static GpoExtensions Parse(string text)
    {
        var extensions = new GpoExtensions();
        foreach (var item in BracketedList.Parse(text, "The list of extensions"))
        {
            var ids = item.Chunk(GuidLength).Select(id => ParseId(new string(id))).ToList();
            if (ids.Count == 0)
            {
                throw new WireFormatException("The list of extensions has an empty one.");
            }

            extensions.List.Add(new GpoExtension(ids[0], ids[1..]));
        }

        return extensions;
    }

    /// <summary>The value for the directory. It is empty without extensions: delete the attribute then.</summary>
    public override string ToString() => string.Concat(List.Select(extension =>
        $"[{FileText.Format(extension.Id)}{string.Concat(extension.Tools.Select(FileText.Format))}]"));

    internal static Guid ParseId(string text) =>
        FileText.TryParse(text, out var id) ? id : throw new WireFormatException($"'{text}' is not a GUID in braces.");
}

/// <summary><c>flags</c> of a policy. Bits that are not known are kept.</summary>
[Flags]
public enum GpoFlags : uint
{
    None = 0,
    UserDisabled = 1,
    MachineDisabled = 2,
}

/// <summary><c>gPCWQLFilter</c>: the WMI filter that a computer must pass to get the policy.</summary>
/// <param name="Domain">The DNS name of the domain that has the filter.</param>
public sealed record WmiFilterLink(string Domain, Guid Id, uint Flags)
{
    /// <exception cref="WireFormatException">It is not such a link.</exception>
    public static WmiFilterLink Parse(string text)
    {
        text = text.Trim();
        if (text is ['[', .. var link, ']'] && link.Split(';') is [var domain, var id, var flags]
            && uint.TryParse(flags, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
        {
            return new WmiFilterLink(domain, GpoExtensions.ParseId(id), number);
        }

        throw new WireFormatException($"'{text}' is not a link to a WMI filter.");
    }

    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"[{Domain};{FileText.Format(Id)};{Flags}]");
}

/// <summary>
/// A <c>groupPolicyContainer</c>: what the directory has of a policy. Its settings are in the folder <see cref="Path"/>.
/// </summary>
public sealed class GroupPolicyContainer
{
    /// <summary>The attributes to ask for.</summary>
    public static readonly IReadOnlyList<string> Attributes =
    [
        "displayName", "flags", "gPCFileSysPath", "gPCFunctionalityVersion", "gPCMachineExtensionNames",
        "gPCUserExtensionNames", "gPCWQLFilter", "nTSecurityDescriptor", "objectClass", "versionNumber",
    ];

    public GroupPolicyContainer(string distinguishedName)
    {
        DistinguishedName = distinguishedName;
    }

    public string DistinguishedName { get; set; }

    public string? DisplayName { get; set; }

    /// <summary><c>gPCFileSysPath</c></summary>
    public GpoPath? Path { get; set; }

    /// <summary><c>versionNumber</c>: 0 when it is missing.</summary>
    public GpoVersion Version { get; set; }

    /// <summary><c>gPCFunctionalityVersion</c>, which must be 2.</summary>
    public uint? FunctionalityVersion { get; set; }

    public GpoFlags Flags { get; set; }

    public GpoExtensions MachineExtensions { get; set; } = new();

    public GpoExtensions UserExtensions { get; set; } = new();

    public WmiFilterLink? WmiFilter { get; set; }

    /// <summary><c>nTSecurityDescriptor</c>, which says who may read and apply the policy.</summary>
    public byte[]? SecurityDescriptor { get; set; }

    /// <summary>The attributes that are not known here.</summary>
    public List<(string Name, byte[] Value)> Other { get; } = [];

    /// <summary>The identifier of the policy, from its name.</summary>
    public Guid? Id => new GpoLink(DistinguishedName).GpoId;

    /// <summary>Reads the attributes of a policy, one item for each value.</summary>
    /// <exception cref="WireFormatException">A value is not what its attribute must have.</exception>
    public static GroupPolicyContainer FromAttributes(
        string distinguishedName,
        IEnumerable<(string Name, byte[] Value)> attributes)
    {
        var container = new GroupPolicyContainer(distinguishedName);
        foreach (var (name, value) in attributes)
        {
            switch (name.ToUpperInvariant())
            {
                case "DISPLAYNAME":
                    container.DisplayName = FileText.DecodeUtf8(value);
                    break;
                case "FLAGS":
                    container.Flags = (GpoFlags)Number(value);
                    break;
                case "GPCFILESYSPATH":
                    container.Path = GpoPath.Parse(FileText.DecodeUtf8(value));
                    break;
                case "GPCFUNCTIONALITYVERSION":
                    container.FunctionalityVersion = Number(value);
                    break;
                case "GPCMACHINEEXTENSIONNAMES":
                    container.MachineExtensions = GpoExtensions.Parse(FileText.DecodeUtf8(value));
                    break;
                case "GPCUSEREXTENSIONNAMES":
                    container.UserExtensions = GpoExtensions.Parse(FileText.DecodeUtf8(value));
                    break;
                case "GPCWQLFILTER":
                    // Windows leaves a space when a filter is taken away.
                    var filter = FileText.DecodeUtf8(value);
                    container.WmiFilter = string.IsNullOrWhiteSpace(filter) ? null : WmiFilterLink.Parse(filter);
                    break;
                case "NTSECURITYDESCRIPTOR":
                    container.SecurityDescriptor = value;
                    break;
                case "VERSIONNUMBER":
                    container.Version = GpoVersion.FromUInt32(Number(value));
                    break;
                default:
                    container.Other.Add((name, value));
                    break;
            }
        }

        return container;
    }

    public bool IsDisabled(PolicySides side) => (Flags & Bit(side)) != 0;

    public void SetDisabled(PolicySides side, bool isDisabled) =>
        Flags = isDisabled ? Flags | Bit(side) : Flags & ~Bit(side);

    public GpoExtensions Extensions(PolicySides side) => Bit(side) == GpoFlags.MachineDisabled ? MachineExtensions : UserExtensions;

    private static GpoFlags Bit(PolicySides side) => side switch
    {
        PolicySides.Machine => GpoFlags.MachineDisabled,
        PolicySides.User => GpoFlags.UserDisabled,
        _ => throw new ArgumentException("One side is needed.", nameof(side)),
    };

    private static uint Number(byte[] value) => GpoVersion.ParseNumber(FileText.DecodeUtf8(value));
}
