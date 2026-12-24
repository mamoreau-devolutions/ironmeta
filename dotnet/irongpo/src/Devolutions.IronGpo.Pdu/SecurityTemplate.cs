using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The sections of a security template.</summary>
public static class SecuritySections
{
    /// <summary>Passwords, lockout and accounts: <c>MinimumPasswordLength = 7</c>.</summary>
    public const string SystemAccess = "System Access";

    public const string KerberosPolicy = "Kerberos Policy";
    public const string SystemLog = "System Log";
    public const string SecurityLog = "Security Log";
    public const string ApplicationLog = "Application Log";

    /// <summary><c>AuditLogonEvents = 3</c>: bit 0 for success, bit 1 for failure.</summary>
    public const string EventAudit = "Event Audit";

    public const string RegistryValues = "Registry Values";
    public const string PrivilegeRights = "Privilege Rights";
    public const string Services = "Service General Setting";
    public const string RegistryKeys = "Registry Keys";
    public const string Files = "File Security";
    public const string GroupMembership = "Group Membership";
}

/// <summary>The security of a service, a registry key or a file.</summary>
/// <param name="Mode">
/// For a service, how it starts: 2 automatic, 3 manual, 4 disabled. For keys and files, what happens below: 0 passes inherited
/// permissions on, 1 replaces those that are there, 2 leaves the object alone.
/// </param>
/// <param name="Sddl">The security descriptor, which is empty when the policy does not set it.</param>
public sealed record ObjectSecurity(string Name, uint Mode, string Sddl);

/// <summary><c>GptTmpl.inf</c>: the security settings of a computer (MS-GPSB).</summary>
public sealed class SecurityTemplate
{
    private const string Members = "__Members";
    private const string MemberOf = "__Memberof";

    /// <summary>One without settings.</summary>
    public SecurityTemplate()
        : this(new IniFile(TextEncoding.Utf16))
    {
        Ini.Set("Unicode", "Unicode", "yes");
        Ini.Set("Version", "signature", "\"$CHICAGO$\"");
        Ini.Set("Version", "Revision", "1");
    }

    private SecurityTemplate(IniFile ini)
    {
        Ini = ini;
    }

    /// <summary>All that is in the file, with the sections that are not known here.</summary>
    public IniFile Ini { get; }

    /// <summary>The groups that the template is about.</summary>
    public IReadOnlyList<string> Groups =>
    [
        .. Ini.Items(SecuritySections.GroupMembership)
            .Select(item => StripSuffix(item.Key, Members) ?? StripSuffix(item.Key, MemberOf))
            .OfType<string>()
            .Distinct()
            .Order(StringComparer.Ordinal),
    ];

    /// <exception cref="WireFormatException">The file is too large, or its text is not valid.</exception>
    public static SecurityTemplate Parse(ReadOnlySpan<byte> bytes) => new(IniFile.Parse(bytes));

    public byte[] ToBytes() => Ini.ToBytes();

    /// <summary>A setting of a section whose lines are <c>key = value</c>.</summary>
    public string? Get(string section, string key) => Ini.Get(section, key);

    /// <summary>Changes a setting, or takes it out with null.</summary>
    /// <exception cref="ArgumentException">It would not be read back as it is.</exception>
    public void Set(string section, string key, string? value)
    {
        if (value is null)
        {
            Ini.RemoveKey(section, key);
        }
        else
        {
            Ini.Set(section, key, value);
        }
    }

    /// <summary>
    /// The accounts that have a right, such as <c>SeRemoteInteractiveLogonRight</c>: SIDs that start with <c>*</c>, or names.
    /// An empty list is not null: it takes the right from everybody.
    /// </summary>
    public IReadOnlyList<string>? AccountsWithRight(string right) => List(SecuritySections.PrivilegeRights, right);

    /// <summary>Gives a right to these accounts and no others, or leaves it to each computer with null.</summary>
    /// <exception cref="ArgumentException">An account would not be read back as it is.</exception>
    public void SetAccountsWithRight(string right, IReadOnlyList<string>? accounts) =>
        Set(SecuritySections.PrivilegeRights, right, Join(accounts));

    /// <summary>
    /// The accounts that a group must have, all of them. The group is a SID that starts with <c>*</c>, or a name.
    /// </summary>
    public IReadOnlyList<string>? MembersOf(string group) => List(SecuritySections.GroupMembership, group + Members);

    /// <exception cref="ArgumentException">An account would not be read back as it is.</exception>
    public void SetMembersOf(string group, IReadOnlyList<string>? accounts) =>
        Set(SecuritySections.GroupMembership, group + Members, Join(accounts));

    /// <summary>The groups that a group must be in.</summary>
    public IReadOnlyList<string>? GroupsOf(string group) => List(SecuritySections.GroupMembership, group + MemberOf);

    /// <exception cref="ArgumentException">A group would not be read back as it is.</exception>
    public void SetGroupsOf(string group, IReadOnlyList<string>? groups) =>
        Set(SecuritySections.GroupMembership, group + MemberOf, Join(groups));

    /// <summary>
    /// The type and the text of a value in the registry, whose name starts with <c>MACHINE\</c>.
    /// </summary>
    /// <exception cref="WireFormatException">It has no type.</exception>
    public (uint Kind, string Value)? RegistryValue(string name)
    {
        var value = Get(SecuritySections.RegistryValues, name) ?? Get(SecuritySections.RegistryValues, $"\"{name}\"");
        if (value is null)
        {
            return null;
        }

        var end = value.IndexOf(',');
        return end >= 0 && uint.TryParse(value[..end].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var kind)
            ? (kind, value[(end + 1)..].TrimStart())
            : throw new WireFormatException($"The registry value '{name}' of a security template has no type.");
    }

    /// <summary>
    /// The security of the objects in <see cref="SecuritySections.Services"/>, <see cref="SecuritySections.RegistryKeys"/> or
    /// <see cref="SecuritySections.Files"/>.
    /// </summary>
    /// <exception cref="WireFormatException">A line has another form.</exception>
    public IReadOnlyList<ObjectSecurity> Objects(string section) => [.. Ini.Items(section).Select(item =>
        item.Key is null && Split(item.Value) is [{ Length: > 0 } name, var mode, var sddl]
        && uint.TryParse(mode, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? new ObjectSecurity(name, number, sddl)
            : throw new WireFormatException($"A line of '{section}' in a security template is not the security of an object."))];

    /// <summary>Adds an object, or takes the place of the one with the same name.</summary>
    /// <exception cref="ArgumentException">It would not be read back as it is.</exception>
    public void SetObject(string section, ObjectSecurity item)
    {
        if (item.Name.Length == 0 || item.Name.Contains('"') || item.Sddl.Contains('"'))
        {
            throw new ArgumentException($"'{item.Name}' or its security cannot be in a security template.");
        }

        Ini.Change(() =>
        {
            RemoveObject(section, item.Name);
            Ini.AddLine(section, string.Create(CultureInfo.InvariantCulture, $"\"{item.Name}\",{item.Mode},\"{item.Sddl}\""));
        });
    }

    public bool RemoveObject(string section, string name) =>
        Ini.Remove(section, item => item.Key is null && FileText.Same(Split(item.Value)[0], name)) > 0;

    /// <summary>
    /// Splits at the commas that are not in quotes, and takes off the quotes around a part.
    /// </summary>
    private static List<string> Split(string line)
    {
        var parts = new List<string>();
        var isQuoted = false;
        var start = 0;
        for (var index = 0; index <= line.Length; index++)
        {
            if (index == line.Length || (line[index] == ',' && !isQuoted))
            {
                var part = line[start..index].Trim();
                parts.Add(part is ['"', .. var inner, '"'] ? inner : part);
                start = index + 1;
            }
            else if (line[index] == '"')
            {
                isQuoted = !isQuoted;
            }
        }

        return parts;
    }

    private static string? Join(IReadOnlyList<string>? names)
    {
        if (names is null)
        {
            return null;
        }

        return names.Any(name => name.Length == 0 || name.AsSpan().IndexOfAny(',', '"') >= 0 || name.Trim() != name)
            ? throw new ArgumentException("The name of an account cannot be in a security template.")
            : string.Join(',', names);
    }

    private static string? StripSuffix(string? key, string suffix) =>
        key is not null && key.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ? key[..^suffix.Length] : null;

    private List<string>? List(string section, string key) =>
        Get(section, key) is { } value ? Split(value).FindAll(name => name.Length > 0) : null;
}
