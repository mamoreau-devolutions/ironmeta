using System.Text;

namespace Devolutions.IronGpo.Pdu;

/// <summary>
/// What a change will do, step by step, before anything is done. <see cref="ToString"/> shows it, one line for each step.
/// <para>
/// The steps are in an order that can be interrupted: until the last one, the versions of the policy are apart, or its
/// <c>gpt.ini</c> is missing, or it has no links.
/// </para>
/// </summary>
/// <param name="Warnings">What to know before doing it.</param>
public sealed partial record PolicyPlan(IReadOnlyList<PolicyStep> Steps, IReadOnlyList<PolicyWarning> Warnings)
{
    /// <summary>One that does nothing.</summary>
    public static PolicyPlan Empty { get; } = new([], []);

    public override string ToString() =>
        string.Concat(Steps.Select(step => $"{step}\n").Concat(Warnings.Select(warning => $"warning: {warning}\n")));
}

/// <summary>One attribute with one value.</summary>
/// <param name="From">What it must be now. Null when it is not there.</param>
/// <param name="To">Null to delete it.</param>
public sealed record AttributeChange(string Name, byte[]? From, byte[]? To)
{
    /// <summary>Null when nothing changes. An empty value is that of an attribute to delete.</summary>
    public static AttributeChange? Create(IEnumerable<(string Name, byte[] Value)> attributes, string name, string to)
    {
        var from = attributes.FirstOrDefault(item => FileText.Same(item.Name, name)).Value;
        var value = to.Length == 0 ? null : Encoding.UTF8.GetBytes(to);
        var isSame = from is null || value is null ? ReferenceEquals(from, value) : from.AsSpan().SequenceEqual(value);
        return isSame ? null : new AttributeChange(name, from, value);
    }

    public override string ToString() => $"{Name} from {Show(From)} to {Show(To)}";

    internal static string Show(byte[]? value)
    {
        if (value is null)
        {
            return "nothing";
        }

        try
        {
            var text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(value);
            if (!text.Any(char.IsControl))
            {
                return $"\"{text}\"";
            }
        }
        catch (DecoderFallbackException)
        {
        }

        return $"{value.Length} bytes";
    }
}

/// <summary>One step of a plan. The paths are below the share with SYSVOL.</summary>
public abstract record PolicyStep
{
    private PolicyStep()
    {
    }

    /// <summary>Adds an object to the directory. One that is there already is an error.</summary>
    public sealed record AddObject(string DistinguishedName, IReadOnlyList<(string Name, byte[] Value)> Attributes)
        : PolicyStep
    {
        public override string ToString()
        {
            var attributes = Attributes.Select(item => $"{item.Name} {AttributeChange.Show(item.Value)}");
            return $"directory: add {DistinguishedName}: {string.Join(", ", attributes)}";
        }
    }

    /// <summary>
    /// Changes attributes in one modification, which the directory refuses when one of them is not what it was.
    /// </summary>
    public sealed record ModifyObject(string DistinguishedName, IReadOnlyList<AttributeChange> Changes) : PolicyStep
    {
        public override string ToString() => $"directory: change {DistinguishedName}: {string.Join(", ", Changes)}";
    }

    /// <summary>Changes the access list. The directory cannot compare it: it is read again just before.</summary>
    /// <param name="Account">For which account.</param>
    public sealed record SetSecurity(string DistinguishedName, byte[] From, byte[] To, string Account) : PolicyStep
    {
        public override string ToString() => $"directory: permissions of {Account} on {DistinguishedName}";
    }

    /// <summary>Deletes an object and those below it.</summary>
    public sealed record DeleteObject(string DistinguishedName) : PolicyStep
    {
        public override string ToString() => $"directory: delete {DistinguishedName}, with what is below";
    }

    /// <summary>Makes a folder, unless it is there.</summary>
    public sealed record CreateFolder(string Path) : PolicyStep
    {
        public override string ToString() => $"SYSVOL: create the folder {Path}";
    }

    /// <summary>
    /// Gives a folder, and everything in it, the access list that goes with that of the policy in the directory.
    /// </summary>
    public sealed record SecureFolder(string Path, string DistinguishedName) : PolicyStep
    {
        public override string ToString() => $"SYSVOL: permissions of {Path} as in the directory";
    }

    /// <summary>Writes a file, new or over the old one.</summary>
    public sealed record WriteFile(string Path, byte[] Data) : PolicyStep
    {
        public override string ToString() => $"SYSVOL: write {Path}, {Data.Length} bytes";
    }

    public sealed record DeleteFile(string Path) : PolicyStep
    {
        public override string ToString() => $"SYSVOL: delete {Path}";
    }

    /// <summary>Deletes a folder with everything in it.</summary>
    public sealed record DeleteFolder(string Path) : PolicyStep
    {
        public override string ToString() => $"SYSVOL: delete {Path}, with what is in it";
    }
}

/// <summary>What to know before a change.</summary>
public abstract record PolicyWarning
{
    private PolicyWarning()
    {
    }

    /// <summary>
    /// These sides were apart before the change, and stay so: another change was interrupted, or is on its way between domain
    /// controllers.
    /// </summary>
    public sealed record Apart(PolicySides Sides) : PolicyWarning
    {
        public override string ToString() => $"the versions were apart before, and stay so: {Sides}";
    }

    /// <summary>
    /// The files may be those of before a change that was interrupted. Look at the settings after the repair.
    /// </summary>
    public sealed record FilesMayBeOld : PolicyWarning
    {
        public override string ToString() => "the files may be those of before the interrupted change";
    }

    /// <summary>
    /// The settings of the policy are gone. After the repair, computers take them off: restore a backup instead.
    /// </summary>
    public sealed record SettingsLost : PolicyWarning
    {
        public override string ToString() => "the settings are gone, and computers will take them off";
    }

    /// <summary>
    /// Another domain controller may have what is missing here, or somebody is making the policy now.
    /// </summary>
    public sealed record MayBeOnItsWay : PolicyWarning
    {
        public override string ToString() => "another domain controller may have what is missing here";
    }

    /// <summary>Computers may no longer read the policy, which they must also for the settings of users.</summary>
    public sealed record NotReadableByComputers : PolicyWarning
    {
        public override string ToString() => "computers may no longer read the policy, also for users";
    }

    /// <summary>No account gets the policy any more.</summary>
    public sealed record AppliesToNobody : PolicyWarning
    {
        public override string ToString() => "the policy applies to nobody";
    }

    /// <summary>
    /// An account of another domain that the map does not have. It stays as it is, and most often means nobody here.
    /// </summary>
    /// <param name="Place">The path of the file, or "permissions".</param>
    public sealed record AccountNotMapped(string Place, string Account) : PolicyWarning
    {
        public override string ToString() => $"{Place}: account {Account} is not in the map";
    }

    /// <summary>A path to a server that the map does not have. It stays as it is.</summary>
    public sealed record PathNotMapped(string Place, string Path) : PolicyWarning
    {
        public override string ToString() => $"{Place}: path {Path} is not in the map";
    }

    /// <summary>The accounts and paths in this file are not looked for.</summary>
    public sealed record FileNotSearched(string Path) : PolicyWarning
    {
        public override string ToString() => $"{Path}: accounts and paths are not looked for";
    }

    /// <summary>
    /// The policy gets the permissions of any new policy, or keeps those that it has: the backup has none, or they are not
    /// wanted. It may apply to more accounts than before.
    /// </summary>
    public sealed record PermissionsLeftOut : PolicyWarning
    {
        public override string ToString() => "the permissions of the backup are not restored";
    }

    /// <summary>
    /// The policy does not get its WMI filter, which is in another domain, and applies without it.
    /// </summary>
    public sealed record WmiFilterLeftOut : PolicyWarning
    {
        public override string ToString() => "the WMI filter is in another domain, and is left out";
    }
}
