using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>One entry of the access list of a policy.</summary>
/// <param name="Mask">The rights, as in an <c>ACCESS_MASK</c>.</param>
public sealed record PermissionEntry(Sid Sid, bool IsAllow, uint Mask)
{
    /// <summary>The extended right, property or class that the entry is for, when it is not for all.</summary>
    public Guid? ObjectType { get; init; }

    /// <summary>Whether it comes from the container above.</summary>
    public bool IsInherited { get; init; }

    /// <summary>Whether it is only for objects below, and not for the policy.</summary>
    public bool IsInheritOnly { get; init; }

    /// <summary>Whether it has a condition, which only a domain controller can evaluate.</summary>
    public bool HasCondition { get; init; }
}

/// <summary>What an account may do with a policy, as the tools of Windows name it.</summary>
public enum PermissionLevel
{
    /// <summary>Less than to read it.</summary>
    None,
    Read,

    /// <summary>To change the settings.</summary>
    Edit,

    /// <summary>To change the settings and the security, and to delete it.</summary>
    Full,
}

/// <summary>All entries for one account together.</summary>
/// <param name="Applies">Whether the policy applies to it: to read it and "Apply Group Policy".</param>
/// <param name="IsCustom">
/// Whether there is more to it: an entry that denies, one with a condition, or one for something else.
/// </param>
public sealed record AccountPermission(Sid Sid, PermissionLevel Level, bool Applies, bool IsCustom);

/// <summary>
/// Who has a policy, and who may do what with it: its security descriptor in the directory.
/// </summary>
public sealed class PolicyPermissions
{
    private PolicyPermissions(Sid? owner, bool hasList, IReadOnlyList<PermissionEntry> entries, int unknownEntries)
    {
        Owner = owner;
        HasList = hasList;
        Entries = entries;
        UnknownEntries = unknownEntries;
    }

    /// <summary>Null when the descriptor was read without it.</summary>
    public Sid? Owner { get; }

    /// <summary>Whether there is a list at all. Without one, everybody may do everything.</summary>
    public bool HasList { get; }

    /// <summary>The entries, in their order.</summary>
    public IReadOnlyList<PermissionEntry> Entries { get; }

    /// <summary>How many entries of a kind that is not known are in the list, and not in <see cref="Entries"/>.</summary>
    public int UnknownEntries { get; }

    /// <summary>
    /// What each account may do, in the order of its first entry. Those of the groups of an account are not added to it.
    /// </summary>
    public IReadOnlyList<AccountPermission> Accounts =>
        [.. Entries.Where(entry => !entry.IsInheritOnly).GroupBy(entry => entry.Sid).Select(ForAccount)];

    /// <summary>Reads a security descriptor.</summary>
    /// <exception cref="WireFormatException">It cannot be read.</exception>
    public static PolicyPermissions Parse(ReadOnlySpan<byte> descriptor)
    {
        var reader = AccessListReader.Create(descriptor);
        var entries = new List<PermissionEntry>();
        var unknown = 0;
        while (reader.Next())
        {
            if (reader.ReadEntry() is { } entry)
            {
                entries.Add(entry);
            }
            else if (!reader.IsAudit)
            {
                unknown++;
            }
        }

        return new PolicyPermissions(reader.Owner, reader.HasList, entries, unknown);
    }

    /// <summary>
    /// Whether another descriptor says the same. The directory puts the entries in its own order, which says nothing among those
    /// that allow, or among those that deny.
    /// </summary>
    public bool IsSameAs(PolicyPermissions other) =>
        Owner == other.Owner
        && HasList == other.HasList
        && UnknownEntries == other.UnknownEntries
        && Runs(Entries).SequenceEqual(Runs(other.Entries), HashSet<PermissionEntry>.CreateSetComparer());

    private static List<HashSet<PermissionEntry>> Runs(IReadOnlyList<PermissionEntry> entries)
    {
        var runs = new List<HashSet<PermissionEntry>>();
        for (var index = 0; index < entries.Count; index++)
        {
            if (index == 0 || entries[index].IsAllow != entries[index - 1].IsAllow)
            {
                runs.Add([]);
            }

            runs[^1].Add(entries[index]);
        }

        return runs;
    }

    private static AccountPermission ForAccount(IGrouping<Sid, PermissionEntry> entries)
    {
        const uint Read = 0x0002_0014;
        const uint Edit = Read | 0x23;
        const uint Full = Edit | 0x000D_0000;
        const uint GenericRead = 0x8000_0000;
        const uint GenericAll = 0x1000_0000;
        const uint ControlAccess = 0x100;

        var mask = 0u;
        var (canApply, isCustom) = (false, false);
        foreach (var entry in entries)
        {
            if (!entry.IsAllow || entry.HasCondition)
            {
                isCustom = true;
            }
            else if (entry.ObjectType is null)
            {
                mask |= entry.Mask;
                canApply |= (entry.Mask & (ControlAccess | GenericAll)) != 0;
            }
            else if (entry.ObjectType == PolicyAccessCheck.ApplyGroupPolicy)
            {
                canApply |= (entry.Mask & ControlAccess) != 0;
            }
            else
            {
                isCustom = true;
            }
        }

        var level = Has(Full) ? PermissionLevel.Full
            : Has(Edit) ? PermissionLevel.Edit
            : Has(Read) || (mask & GenericRead) != 0 ? PermissionLevel.Read
            : PermissionLevel.None;
        return new AccountPermission(entries.Key, level, canApply && level != PermissionLevel.None, isCustom);

        bool Has(uint rights) => (mask & rights) == rights || (mask & GenericAll) != 0;
    }
}
