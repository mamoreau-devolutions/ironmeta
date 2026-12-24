using System.Text;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>
/// What of a backup is restored, and what stands for its accounts and its paths in the domain that gets it.
/// <para>
/// The map is used for the permissions, the security template, the lists of scripts, and the texts of the administrative
/// templates. Other files are kept as they are, and the plan names them (<see cref="PolicyWarning.FileNotSearched"/>). From
/// another domain, the plan also names every account and every path of a network that the map does not have.
/// </para>
/// </summary>
public sealed record PolicyRestoreOptions
{
    /// <summary>
    /// SIDs to SIDs (<c>S-1-5-21-...</c>), and names as they are in the security template (<c>EXAMPLE\alice</c>) to names or
    /// SIDs. Several may become one, except groups of the security template that have a line each: one of these lines would be
    /// lost.
    /// </summary>
    public IReadOnlyList<(string From, string To)> Accounts { get; init; } = [];

    /// <summary>The beginning of a path (<c>\\old\share</c>) to another one. The longest counts.</summary>
    public IReadOnlyList<(string From, string To)> Paths { get; init; } = [];

    /// <summary>
    /// The SID of the domain that gets the policy. With it, the groups that every domain has, such as "Domain Admins", are mapped
    /// too, from another domain.
    /// </summary>
    public Sid? DomainSid { get; init; }

    /// <summary>Leaves out who may read, change and get the policy.</summary>
    public bool WithoutPermissions { get; init; }
}

/// <summary>What a backup is in another place: its accounts and paths there.</summary>
public static class PolicyRestore
{
    /// <summary>
    /// A new policy from a backup. The links of the backup are not made: <see cref="PolicyBackup.Links"/> has them.
    /// </summary>
    /// <param name="distinguishedName">Of the new object.</param>
    /// <param name="domain">The DNS name of the domain that gets it.</param>
    /// <param name="id">Of the new policy.</param>
    /// <param name="name">Null for that of the backup.</param>
    /// <exception cref="ArgumentException">The map or the name cannot be used.</exception>
    /// <exception cref="WireFormatException">Something in the backup cannot be read.</exception>
    public static PolicyPlan Create(
        PolicyBackup backup,
        string distinguishedName,
        string domain,
        Guid id,
        string? name,
        PolicyRestoreOptions options)
    {
        var mapped = Map(backup, domain, id, options, null);
        var container = backup.ToContainer();
        var attributes = new List<(string Name, byte[] Value)>
        {
            ("flags", Encoding.UTF8.GetBytes(PolicyPlan.Signed((uint)container.Flags))),
        };
        foreach (var (attribute, value) in ((string, string)[])
            [
                ("gPCMachineExtensionNames", container.MachineExtensions.ToString()),
                ("gPCUserExtensionNames", container.UserExtensions.ToString()),
                ("gPCWQLFilter", mapped.WmiFilter),
            ])
        {
            if (value.Length != 0)
            {
                attributes.Add((attribute, Encoding.UTF8.GetBytes(value)));
            }
        }

        if (mapped.SecurityDescriptor is { } descriptor)
        {
            attributes.Add(("nTSecurityDescriptor", descriptor));
        }

        var plan = PolicyPlan.Create(
            distinguishedName,
            domain,
            id,
            name ?? container.DisplayName ?? "",
            new GpoVersion(Version(PolicySides.Machine), Version(PolicySides.User)),
            attributes,
            mapped.Files);
        return plan with { Warnings = mapped.Warnings };

        ushort Version(PolicySides side) =>
            (ushort)(container.Extensions(side).List.Count != 0 || mapped.Files.Files.Any(file => file.Path.StartsWith(
                PolicyFiles.Path(side, ""), StringComparison.OrdinalIgnoreCase)) ? 1 : 0);
    }

    /// <summary>
    /// Everything of a backup as it is for a policy. <paramref name="now"/> is the descriptor of the policy, when it is there.
    /// </summary>
    internal static MappedBackup Map(
        PolicyBackup backup, string domain, Guid id, PolicyRestoreOptions options, byte[]? now)
    {
        var mapper = new RestoreMapper(backup, domain, id, options);
        var container = backup.ToContainer();
        var files = backup.Files.Files
            .Where(file => !FileText.Same(file.Path, GpoFiles.GptIni))
            .Select(mapper.File)
            .ToList();
        var descriptor = options.WithoutPermissions || container.SecurityDescriptor is not { } old
            ? null
            : PolicyDescriptor.WithAccounts(old, now, sid => Sid.Parse(mapper.MapSid("permissions", sid.ToString())));
        var warnings = mapper.FilesNotSearched.Select(PolicyWarning (path) => new PolicyWarning.FileNotSearched(path)).ToList();
        if (descriptor is null)
        {
            warnings.Add(new PolicyWarning.PermissionsLeftOut());
        }

        var filter = container.WmiFilter?.ToString() ?? "";
        if (mapper.IsStrange && filter.Length != 0)
        {
            filter = "";
            warnings.Add(new PolicyWarning.WmiFilterLeftOut());
        }

        warnings.AddRange(Sorted(mapper.UnknownAccounts).Select(item => new PolicyWarning.AccountNotMapped(item.Place, item.Name)));
        warnings.AddRange(Sorted(mapper.UnknownPaths).Select(item => new PolicyWarning.PathNotMapped(item.Place, item.Name)));
        return new MappedBackup(new PolicyFiles(files, backup.Files.Folders), filter, descriptor, warnings);

        static IEnumerable<(string Place, string Name)> Sorted(IEnumerable<(string Place, string Name)> items) =>
            items.OrderBy(item => item.Place, StringComparer.Ordinal).ThenBy(item => item.Name, StringComparer.Ordinal);
    }
}

/// <param name="Files">Without <c>gpt.ini</c>.</param>
/// <param name="WmiFilter">Empty for none.</param>
/// <param name="SecurityDescriptor">Null when the permissions are not restored.</param>
internal sealed record MappedBackup(
    PolicyFiles Files, string WmiFilter, byte[]? SecurityDescriptor, IReadOnlyList<PolicyWarning> Warnings);

internal sealed class RestoreMapper
{
    private static readonly string[] s_local = ["BUILTIN", "NT AUTHORITY", "NT SERVICE", "IIS APPPOOL"];

    private readonly IReadOnlyList<(string From, string To)> _accounts;
    private readonly List<(string From, string To)> _paths;
    private readonly bool _hasMap;

    /// <summary>The old and the new domain, for the groups that both have.</summary>
    private readonly (string Old, string New)? _domains;

    // The new name of each group of the template, as a key, and its old one.
    private readonly Dictionary<string, string> _groups = new(StringComparer.OrdinalIgnoreCase);

    public RestoreMapper(PolicyBackup backup, string domain, Guid id, PolicyRestoreOptions options)
    {
        foreach (var (from, to) in options.Accounts)
        {
            // A name cannot stand where a SID was.
            if (!IsName(from) || !IsName(to) || (IsSid(from) && !IsSid(to)))
            {
                throw new ArgumentException($"The map cannot have the account '{from}' as '{to}'.", nameof(options));
            }
        }

        foreach (var same in options.Accounts.GroupBy(item => item.From, StringComparer.OrdinalIgnoreCase))
        {
            if (same.Select(item => item.To).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
            {
                throw new ArgumentException($"The map cannot have the account '{same.Key}' as two others.", nameof(options));
            }
        }

        foreach (var (from, to) in options.Paths)
        {
            if (from.Length == 0
                || to.Length == 0
                || to.AsSpan().IndexOfAny('"', '\0') >= 0
                || from.EndsWith('\\') != to.EndsWith('\\'))
            {
                throw new ArgumentException($"The map cannot have the path '{from}' as '{to}'.", nameof(options));
            }
        }

        var container = backup.ToContainer();
        var old = backup.Domain;
        IsStrange = !FileText.Same(old, domain);
        _hasMap = options.Accounts.Count != 0 || options.Paths.Count != 0;
        _accounts = options.Accounts;
        var paths = options.Paths.ToList();

        // The policy itself, as scripts are often called by their whole path. A path of the caller wins over the same one here.
        if (container.Id is { } oldId)
        {
            paths.Add((Folder(old, oldId), Folder(domain, id)));
        }

        if (IsStrange)
        {
            paths.Add(($@"\\{old}\sysvol\{old}", $@"\\{domain}\sysvol\{domain}"));
            paths.Add(($@"\\{old}\netlogon", $@"\\{domain}\netlogon"));
        }

        // Those of the same length stay in this order.
        _paths = [.. paths.OrderByDescending(item => item.From.Length)];
        if (IsStrange && options.DomainSid is { } sid && OldDomain(container.SecurityDescriptor) is { } oldDomain)
        {
            _domains = (oldDomain, sid.ToString());
        }

        static string Folder(string domain, Guid id) => $@"\\{domain}\sysvol\{domain}\Policies\{FileText.Format(id)}";

        static bool IsName(string name) =>
            name.Length != 0 && name.Trim() == name && name.AsSpan().IndexOfAny("\",=*") < 0;
    }

    /// <summary>From another domain, what is not in the map is worth a warning.</summary>
    public bool IsStrange { get; }

    public HashSet<(string Place, string Name)> UnknownAccounts { get; } = [];

    public HashSet<(string Place, string Name)> UnknownPaths { get; } = [];

    public List<string> FilesNotSearched { get; } = [];

    public PolicyFile File(PolicyFile file)
    {
        var place = file.Path;
        if (Is(PolicySides.Machine, GpoFiles.SecurityTemplate))
        {
            return MapLines((section, line) => TemplateLine(place, section, line));
        }

        if (IsAny(GpoFiles.Scripts) || IsAny(GpoFiles.PowerShellScripts))
        {
            return MapLines((_, line) => Text(place, line));
        }

        if (IsAny(GpoFiles.RegistryPolicy))
        {
            var policy = RegistryPolicy.Parse(file.Data);
            return policy.Map(entry => Registry(place, entry)) ? file with { Data = policy.ToBytes() } : file;
        }

        if (IsStrange || _hasMap)
        {
            FilesNotSearched.Add(place);
        }

        return file;

        bool Is(PolicySides side, string path) => FileText.Same(place, PolicyFiles.Path(side, path));

        bool IsAny(string path) => Is(PolicySides.Machine, path) || Is(PolicySides.User, path);

        PolicyFile MapLines(Func<string, string, string> map)
        {
            var ini = IniFile.Parse(file.Data);
            ini.MapLines(map);
            return file with { Data = ini.ToBytes() };
        }
    }

    public string MapSid(string place, string sid)
    {
        if (MappedAccount(sid) is { } to)
        {
            return to;
        }

        if (DomainOfSid(sid) is not var (domain, last))
        {
            return sid;
        }

        if (_domains is var (old, now) && domain == old && IsInEveryDomain(last))
        {
            return $"{now}-{last}";
        }

        if (IsStrange)
        {
            UnknownAccounts.Add((place, sid));
        }

        return sid;
    }

    private static bool IsSid(string text)
    {
        try
        {
            Sid.Parse(text);
            return true;
        }
        catch (WireFormatException)
        {
            return false;
        }
    }

    /// <summary>The domain of the SID of an account, and the last part of it.</summary>
    private static (string Domain, string Last)? DomainOfSid(string sid) =>
        sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && sid.Count(c => c == '-') == 7
            ? (sid[..sid.LastIndexOf('-')], sid[(sid.LastIndexOf('-') + 1)..])
            : null;

    /// <summary>
    /// The groups and the accounts that every domain has. Those of the forest are not here: only its first domain has them.
    /// </summary>
    private static bool IsInEveryDomain(string last) => last is
        "500" or "501" or "502" or "503" or "512" or "513" or "514" or "515" or "516" or "517"
        or "520" or "521" or "522" or "525" or "526" or "553" or "571" or "572";

    /// <summary>"Domain Admins" of the domain of a policy own it, or have it.</summary>
    private static string? OldDomain(byte[]? descriptor)
    {
        if (descriptor is null)
        {
            return null;
        }

        var permissions = PolicyPermissions.Parse(descriptor);
        return permissions.Entries.Select(entry => entry.Sid)
            .Prepend(permissions.Owner)
            .Select(sid => sid is null ? null : DomainOfSid(sid.ToString()))
            .FirstOrDefault(found => found is { Last: "512" })?.Domain;
    }

    /// <summary>Whether a path can start after this character.</summary>
    private static bool IsBeforePath(char c) =>
        char.IsWhiteSpace(c) || c is '"' or '\'' or ',' or ';' or '=' or '(' or '<' or '>' or '|';

    /// <summary>Whether a path, or a name in it, can end before this character.</summary>
    private static bool IsAfterName(char c) => IsBeforePath(c) || c is '\\' or '/' or ')';

    private static int EndOfName(string text, int start)
    {
        while (start < text.Length && !IsAfterName(text[start]))
        {
            start++;
        }

        return start;
    }

    private string? MappedAccount(string account) =>
        _accounts.FirstOrDefault(item => FileText.Same(item.From, account)).To;

    /// <summary>The SIDs in a text, such as SDDL.</summary>
    private string Sids(string place, string text)
    {
        const string Start = "S-1-";

        var result = new StringBuilder();
        var from = 0;
        while (text.IndexOf(Start, from, StringComparison.Ordinal) is >= 0 and var at)
        {
            var end = at + Start.Length;
            while (end < text.Length && (char.IsAsciiDigit(text[end]) || text[end] == '-'))
            {
                end++;
            }

            var sid = text[at..end];
            var isWithinName = at > from && char.IsLetterOrDigit(text[at - 1]);
            result.Append(text, from, at - from).Append(isWithinName || !IsSid(sid) ? sid : MapSid(place, sid));
            from = end;
        }

        return result.Append(text, from, text.Length - from).ToString();
    }

    /// <summary>One account of a security template: a name, or a SID after a star.</summary>
    private string Account(string place, string text)
    {
        var account = text.Trim();
        var sid = account.StartsWith('*') ? account[1..] : account;
        string mapped;
        if (IsSid(sid))
        {
            mapped = "*" + MapSid(place, sid);
        }
        else if (MappedAccount(account) is { } to)
        {
            mapped = IsSid(to) ? "*" + to : to;
        }
        else
        {
            mapped = account;
            if (IsStrange
                && account.IndexOf('\\') is >= 0 and var end
                && !s_local.Contains(account[..end], StringComparer.OrdinalIgnoreCase))
            {
                UnknownAccounts.Add((place, account));
            }
        }

        // With the spaces around it.
        var start = text.Length - text.TrimStart().Length;
        return account.Length == 0 ? text : text[..start] + mapped + text[(start + account.Length)..];
    }

    /// <summary>A line of a security template.</summary>
    private string TemplateLine(string place, string section, string line)
    {
        var isGroups = FileText.Same(section, SecuritySections.GroupMembership);
        if (!isGroups && !FileText.Same(section, SecuritySections.PrivilegeRights))
        {
            return Text(place, line);
        }

        var separator = line.IndexOf('=');
        if (separator < 0)
        {
            return line;
        }

        // What the line is about is a group, before "__Members" or "__Memberof".
        var (key, value) = (line[..separator], line[(separator + 1)..]);
        if (isGroups && key.LastIndexOf("__Member", StringComparison.OrdinalIgnoreCase) is >= 0 and var at)
        {
            var old = key.Trim();
            key = Account(place, key[..at]) + key[at..];
            if (!_groups.TryAdd(key.Trim(), old) && !FileText.Same(_groups[key.Trim()], old))
            {
                // Only one of the two lines would work.
                throw new ArgumentException($"The map has two groups as one, for which {place} then has '{key.Trim()}' twice.");
            }
        }

        if (string.IsNullOrWhiteSpace(value))
        {
            return $"{key}={value}";
        }

        var accounts = new List<string>();
        foreach (var old in value.Split(','))
        {
            var account = Account(place, old);
            if (account == old || !accounts.Any(other => FileText.Same(other.Trim(), account.Trim())))
            {
                accounts.Add(account);
            }
        }

        return $"{key}={string.Join(',', accounts)}";
    }

    private string Paths(string place, string text)
    {
        var result = new StringBuilder();
        for (var at = 0; at < text.Length;)
        {
            if (result.Length == 0 || IsBeforePath(result[^1]))
            {
                var (from, to) = _paths.FirstOrDefault(item => IsAt(at, item.From));
                if (from is not null)
                {
                    // The same place in other letters is no change.
                    result.Append(FileText.Same(from, to) ? text.Substring(at, from.Length) : to);
                    at += from.Length;
                    continue;
                }

                if (IsStrange
                    && string.CompareOrdinal(text, at, @"\\", 0, 2) == 0
                    && at + 2 < text.Length
                    && char.IsLetterOrDigit(text[at + 2]))
                {
                    var end = EndOfName(text, at + 2);
                    var share = end < text.Length ? text[(end + 1)..EndOfName(text, end + 1)] : "";
                    UnknownPaths.Add((place, $@"\\{text[(at + 2)..end]}\{share}"));
                }
            }

            result.Append(text[at++]);
        }

        return result.ToString();

        bool IsAt(int at, string from) =>
            string.Compare(text, at, from, 0, from.Length, StringComparison.OrdinalIgnoreCase) == 0
            && at + from.Length is var end
            && (from.EndsWith('\\') || end >= text.Length || IsAfterName(text[end]));
    }

    private string Text(string place, string text) => Paths(place, Sids(place, text));

    /// <summary>One without a change stays the same object, with its bytes.</summary>
    private RegistryEntry Registry(string place, RegistryEntry entry)
    {
        if (entry.Instruction is not RegistryInstruction.Set { Value: var value })
        {
            return entry;
        }

        RegistryValue mapped;
        switch (value)
        {
            case RegistryValue.Text(var text):
                mapped = new RegistryValue.Text(Text(place, text));
                break;
            case RegistryValue.ExpandText(var text):
                mapped = new RegistryValue.ExpandText(Text(place, text));
                break;
            case RegistryValue.MultiText(var texts):
                string[] all = [.. texts.Select(text => Text(place, text))];
                mapped = all.SequenceEqual(texts) ? value : new RegistryValue.MultiText(all);
                break;
            default:
                return entry;
        }

        // Some lists have the paths as names of values.
        var name = Paths(place, entry.Name);
        return mapped != value ? RegistryEntry.Set(entry.Key, name, mapped)
            : name != entry.Name ? new RegistryEntry(entry.Key, name, entry.Kind, entry.Data.ToArray())
            : entry;
    }
}
