using System.Globalization;
using System.Text;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The policies that every domain has.</summary>
public static class DefaultPolicies
{
    public static readonly Guid Domain = new("31B2F340-016D-11D2-945F-00C04FB984F9");
    public static readonly Guid DomainControllers = new("6AC1786C-016F-11D2-945F-00C04FB984F9");

    public static bool Contains(Guid id) => id == Domain || id == DomainControllers;
}

/// <summary>
/// The plans that need no files. <c>attributes</c> are those of the object as it is now. Changes of the object of a policy alone
/// do not change its version, as with the tools of Windows.
/// </summary>
public sealed partial record PolicyPlan
{
    /// <summary>The largest <c>displayName</c>.</summary>
    private const int MaxName = 256;

    /// <summary>Makes a policy. It has no links, and no <c>gpt.ini</c> until the last step.</summary>
    /// <param name="distinguishedName">Of the object.</param>
    /// <param name="domain">The DNS name of the domain.</param>
    /// <param name="id">Of the policy.</param>
    /// <param name="name">The <c>displayName</c>.</param>
    /// <param name="version">Of the settings.</param>
    /// <param name="attributes">
    /// More attributes, such as the lists of extensions. Not those that every policy has.
    /// </param>
    /// <param name="files">Without <c>gpt.ini</c>.</param>
    /// <exception cref="ArgumentException">The name cannot be that of a policy.</exception>
    public static PolicyPlan Create(
        string distinguishedName,
        string domain,
        Guid id,
        string name,
        GpoVersion version = default,
        IReadOnlyList<(string Name, byte[] Value)>? attributes = null,
        PolicyFiles? files = null)
    {
        CheckName(name);
        attributes ??= [];
        var path = GpoPath.Create(domain, id);
        var all = new List<(string Name, byte[] Value)>
        {
            ("objectClass", "groupPolicyContainer"u8.ToArray()),
            ("displayName", Encoding.UTF8.GetBytes(name)),
            ("gPCFileSysPath", Encoding.UTF8.GetBytes(path.ToString())),
            ("gPCFunctionalityVersion", "2"u8.ToArray()),
            ("showInAdvancedViewOnly", "TRUE"u8.ToArray()),
            ("versionNumber", Encoding.UTF8.GetBytes(version.ToAttribute())),
        };
        all.AddRange(attributes);
        if (!attributes.Any(item => FileText.Same(item.Name, "flags")))
        {
            all.Add(("flags", "0"u8.ToArray()));
        }

        var steps = new FolderSteps(path.Folder, ["Machine", "User"]);
        steps.Steps.Add(new PolicyStep.AddObject(distinguishedName, all));
        foreach (var side in (string[])["Machine", "User"])
        {
            steps.Steps.Add(new PolicyStep.AddObject(
                $"CN={side},{distinguishedName}", [("objectClass", "container"u8.ToArray())]));
        }

        steps.AddPolicy(distinguishedName);
        foreach (var folder in files?.Folders ?? [])
        {
            steps.AddFolder(folder);
        }

        foreach (var file in files?.Files ?? [])
        {
            steps.AddFile(file.Path, file.Data);
        }

        steps.AddFile(GpoFiles.GptIni, new GptIni(version).ToBytes());
        return new PolicyPlan(steps.Steps, []);
    }

    /// <summary>Another <c>displayName</c>.</summary>
    /// <exception cref="ArgumentException">It cannot be that of a policy.</exception>
    public static PolicyPlan Rename(
        string distinguishedName, IReadOnlyList<(string Name, byte[] Value)> attributes, string name)
    {
        CheckName(name);
        return Modify(distinguishedName, AttributeChange.Create(attributes, "displayName", name));
    }

    /// <summary>Disables or enables one half.</summary>
    public static PolicyPlan SetDisabled(
        string distinguishedName,
        IReadOnlyList<(string Name, byte[] Value)> attributes,
        PolicySides side,
        bool isDisabled)
    {
        var container = GroupPolicyContainer.FromAttributes(distinguishedName, attributes);
        if (container.IsDisabled(side) == isDisabled)
        {
            return Empty;
        }

        container.SetDisabled(side, isDisabled);
        return Modify(distinguishedName, AttributeChange.Create(attributes, "flags", Signed((uint)container.Flags)));
    }

    /// <summary>
    /// Gives an account a level, and says whether the policy applies to it. <see cref="PermissionLevel.None"/> takes everything
    /// from it. This replaces all entries of the account, also those that deny, but not the inherited ones.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The policy cannot apply to an account that may not read it, or the directory does not show the permissions.
    /// </exception>
    public static PolicyPlan SetPermission(
        string distinguishedName,
        string folder,
        IReadOnlyList<(string Name, byte[] Value)> attributes,
        Sid account,
        PermissionLevel level,
        bool applies)
    {
        var from = GroupPolicyContainer.FromAttributes(distinguishedName, attributes).SecurityDescriptor
            ?? throw new ArgumentException(
                "The directory does not show the permissions to this account.", nameof(attributes));
        var to = PolicyDescriptor.SetPermission(from, account, level, applies);
        if (PolicyPermissions.Parse(from).IsSameAs(PolicyPermissions.Parse(to)))
        {
            return Empty;
        }

        var accounts = PolicyPermissions.Parse(to).Accounts;
        var warnings = new List<PolicyWarning>();
        if (!accounts.Any(item => item.Level > PermissionLevel.None && item.Sid.HasAllComputers))
        {
            warnings.Add(new PolicyWarning.NotReadableByComputers());
        }

        if (!accounts.Any(item => item.Applies))
        {
            warnings.Add(new PolicyWarning.AppliesToNobody());
        }

        return new PolicyPlan(
            [
                new PolicyStep.SetSecurity(distinguishedName, from, to, account.ToString()),
                new PolicyStep.SecureFolder(folder, distinguishedName),
            ],
            warnings);
    }

    /// <summary>Other links of a site, a domain or an organizational unit.</summary>
    public static PolicyPlan SetLinks(
        string container, IReadOnlyList<(string Name, byte[] Value)> attributes, GpoLinks links)
    {
        var change = AttributeChange.Create(attributes, "gPLink", links.ToAttribute());

        // Nothing and a space are the same.
        var isSame = change is { To: null, From: var from } && from.AsSpan().Trim((byte)' ').IsEmpty;
        return Modify(container, isSame ? null : change);
    }

    /// <summary>
    /// Whether a domain or an organizational unit blocks the policies from above. The other options are kept.
    /// </summary>
    public static PolicyPlan SetBlocksInheritance(
        string container, IReadOnlyList<(string Name, byte[] Value)> attributes, uint options, bool blocks)
    {
        var to = blocks ? options | 1 : options & ~1u;
        return Modify(container, to == options ? null : AttributeChange.Create(attributes, "gPOptions", Signed(to)));
    }

    /// <summary>Takes away the links, then the object, then the files.</summary>
    public static PolicyPlan Delete(string distinguishedName, string folder, IEnumerable<PolicyPlan> unlinked) => new(
        [
            .. unlinked.SelectMany(plan => plan.Steps),
            new PolicyStep.DeleteObject(distinguishedName),
            new PolicyStep.DeleteFolder(folder),
        ],
        []);

    /// <summary>
    /// Makes the files again that every policy has, for one without a <c>gpt.ini</c> that can be read: its creation was
    /// interrupted, or somebody deleted them.
    /// </summary>
    /// <param name="distinguishedName">Of the object.</param>
    /// <param name="folder">Of the files, below the share.</param>
    /// <param name="attributes">Of the object.</param>
    /// <param name="hasFiles">Whether there are other files, which stay.</param>
    public static PolicyPlan RestoreFolder(
        string distinguishedName, string folder, IReadOnlyList<(string Name, byte[] Value)> attributes, bool hasFiles)
    {
        var version = GroupPolicyContainer.FromAttributes(distinguishedName, attributes).Version;
        var warnings = new List<PolicyWarning> { new PolicyWarning.MayBeOnItsWay() };
        var steps = new FolderSteps(folder, []);
        if (version != default)
        {
            // Not the old version, for which computers may not look at the files again.
            var sides = (version.Machine != 0 ? PolicySides.Machine : PolicySides.None)
                | (version.User != 0 ? PolicySides.User : PolicySides.None);
            version = new GpoVersions(version, default).Raise(sides).Directory.To;
            steps.Steps.AddRange(Modify(
                distinguishedName,
                AttributeChange.Create(attributes, "versionNumber", version.ToAttribute())).Steps);
            warnings.Add(hasFiles ? new PolicyWarning.FilesMayBeOld() : new PolicyWarning.SettingsLost());
        }

        steps.AddPolicy(distinguishedName);
        steps.AddFile(GpoFiles.GptIni, new GptIni(version).ToBytes());
        return new PolicyPlan(steps.Steps, warnings);
    }

    internal static string Signed(uint number) => ((int)number).ToString(CultureInfo.InvariantCulture);

    private static PolicyPlan Modify(string distinguishedName, AttributeChange? change) =>
        change is null ? Empty : new([new PolicyStep.ModifyObject(distinguishedName, [change])], []);

    private static void CheckName(string name)
    {
        // The directory counts characters, as Rust does, and not halves of them.
        if (string.IsNullOrWhiteSpace(name) || name.EnumerateRunes().Count() > MaxName || name.Any(char.IsControl))
        {
            throw new ArgumentException($"'{name}' cannot be the name of a policy.", nameof(name));
        }
    }
}

/// <summary>Collects steps in the folder of a policy, with the folders that its files need.</summary>
/// <param name="root">The folder of the policy, below the share.</param>
/// <param name="folders">Those that are there, below that folder.</param>
internal sealed class FolderSteps(string root, IEnumerable<string> folders)
{
    private readonly HashSet<string> _known = new(folders, StringComparer.OrdinalIgnoreCase);

    public List<PolicyStep> Steps { get; } = [];

    /// <summary>
    /// The folder, and those of its sides. The access list comes first: what is made later inherits it.
    /// </summary>
    public void AddPolicy(string distinguishedName) => Steps.AddRange(
    [
        new PolicyStep.CreateFolder(root),
        new PolicyStep.SecureFolder(root, distinguishedName),
        new PolicyStep.CreateFolder($@"{root}\Machine"),
        new PolicyStep.CreateFolder($@"{root}\User"),
    ]);

    public void AddFile(string path, byte[] data)
    {
        AddParent(path);
        Steps.Add(new PolicyStep.WriteFile($@"{root}\{path}", data));
    }

    public void AddFolder(string path)
    {
        AddParent(path);
        if (_known.Add(path))
        {
            Steps.Add(new PolicyStep.CreateFolder($@"{root}\{path}"));
        }
    }

    private void AddParent(string path)
    {
        if (path.LastIndexOf('\\') is >= 0 and var end)
        {
            AddFolder(path[..end]);
        }
    }
}
