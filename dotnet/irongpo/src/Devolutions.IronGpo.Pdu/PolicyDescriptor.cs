using System.Buffers.Binary;
using System.Numerics;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>What the access list of the policy in the directory is for in SYSVOL.</summary>
public enum SysvolItem
{
    /// <summary>The folder of the policy.</summary>
    Root,

    /// <summary>A folder in it.</summary>
    Folder,
    File,
}

/// <summary>
/// The permissions of the files of a policy: who may read, change or delete its object may do the same with them.
/// </summary>
public static class SysvolPermissions
{
    private const uint Synchronize = 0x0010_0000;

    /// <summary>
    /// The security descriptor for the folder of a policy, or for something in it, that goes with the one of its object. It has
    /// only an access list.
    /// </summary>
    /// <exception cref="WireFormatException">That of the policy cannot be read, or has no access list.</exception>
    public static byte[] Create(ReadOnlySpan<byte> policy, SysvolItem item)
    {
        var reader = PolicyDescriptor.Open(policy);

        // "Pre-Windows 2000 Compatible Access" is for old programs that read the directory, and "Creator Owner" is nobody yet.
        var (oldPrograms, creator) = (Sid.Parse("S-1-5-32-554"), Sid.Parse("S-1-3-0"));
        var entries = new List<byte[]>();
        while (reader.Next())
        {
            // Entries for one right or property say nothing about files.
            if (reader.ReadEntry() is not { HasCondition: false } entry
                || reader.IsForObject
                || ToFile(entry.Mask) is not (not 0 and var mask)
                || entry.Sid == oldPrograms
                || (entry.Sid == creator && item == SysvolItem.File))
            {
                continue;
            }

            var flags = item switch
            {
                SysvolItem.Root => PolicyDescriptor.ToFiles | PolicyDescriptor.ToContainers,
                SysvolItem.Folder =>
                    PolicyDescriptor.ToFiles | PolicyDescriptor.ToContainers | PolicyDescriptor.Inherited,
                _ => PolicyDescriptor.Inherited,
            };

            // One that is only for what is below the object is only for what is below the folder.
            if (entry.Sid == creator || (item == SysvolItem.Root && entry.IsInheritOnly))
            {
                flags |= PolicyDescriptor.InheritOnly;
            }

            entries.Add(PolicyDescriptor.Entry(
                (byte)(entry.IsAllow ? 0 : 1), (byte)flags, [.. PolicyDescriptor.Number(mask), .. entry.Sid.ToBytes()]));
        }

        const ushort Protected = 0x1000;
        const ushort Inherited = 0x0500;
        return PolicyDescriptor.Create(item == SysvolItem.Root ? Protected : Inherited, null, null, entries);
    }

    /// <summary>
    /// Whether the folder of a policy gives the same accounts the same rights as <see cref="Create"/>. An interrupted change of
    /// permissions, or another tool, makes them differ.
    /// </summary>
    /// <exception cref="WireFormatException">One of them cannot be read, or that of the policy has no list.</exception>
    public static bool AreInStep(ReadOnlySpan<byte> policy, ReadOnlySpan<byte> folder)
    {
        var (wanted, found) = (Rights(Create(policy, SysvolItem.Root)), Rights(folder));
        return wanted.Count == found.Count
            && wanted.All(item => found.TryGetValue(item.Key, out var mask) && mask == item.Value);

        // Whoever may read or change a file may also wait for it, which some lists do not say.
        static Dictionary<(Sid, bool, bool), uint> Rights(ReadOnlySpan<byte> descriptor) =>
            PolicyPermissions.Parse(descriptor).Entries
                .GroupBy(entry => (entry.Sid, entry.IsAllow, entry.IsInheritOnly))
                .ToDictionary(
                    group => group.Key,
                    group => group.Aggregate(0u, (mask, entry) => mask | (entry.Mask & ~Synchronize)));
    }

    /// <summary>The rights on a file for those on an object.</summary>
    private static uint ToFile(uint mask)
    {
        const uint CreateChild = 0x01;
        const uint DeleteChild = 0x02;
        const uint ListAndRead = 0x14;
        const uint WriteProperty = 0x20;
        const uint Standard = 0x000F_0000;
        const uint GenericAll = 0x1000_0000;
        const uint GenericRead = 0x8000_0000;

        var file = mask & Standard;

        // Read, with the attributes, and execute.
        file |= (mask & ListAndRead) == ListAndRead || (mask & GenericRead) != 0 ? Synchronize | 0xA9 : 0;
        file |= (mask & WriteProperty) != 0 ? Synchronize | 0x116 : 0;
        file |= (mask & CreateChild) != 0 ? 0x06u : 0;
        file |= (mask & DeleteChild) != 0 ? 0x40u : 0;
        file |= (mask & GenericAll) != 0 ? 0x001F_01FFu : 0;
        return file;
    }
}

/// <summary>Writes security descriptors.</summary>
internal static class PolicyDescriptor
{
    public const int ToFiles = 0x01;
    public const int ToContainers = 0x02;
    public const int InheritOnly = 0x08;
    public const int Inherited = 0x10;

    public static AccessListReader Open(ReadOnlySpan<byte> descriptor)
    {
        var reader = AccessListReader.Create(descriptor);
        return reader.HasList
            ? reader
            : throw new WireFormatException("A policy without an access list, where everybody may do everything.");
    }

    /// <summary>
    /// The descriptor of a policy with other permissions for one account. All other entries stay as they are, byte by byte.
    /// </summary>
    public static byte[] SetPermission(ReadOnlySpan<byte> from, Sid account, PermissionLevel level, bool applies)
    {
        if (level == PermissionLevel.None && applies)
        {
            throw new ArgumentException("A policy cannot apply to an account that may not read it.", nameof(applies));
        }

        var reader = Open(from);
        var entries = new List<byte[]>();

        // After the entries that deny, and before those from above.
        var at = 0;
        while (reader.Next())
        {
            var entry = reader.ReadEntry();
            if (entry is { IsInherited: false } && entry.Sid == account)
            {
                continue;
            }

            entries.Add(Entry(reader.Kind, reader.Flags, reader.Contents));
            if (entry is { IsInherited: false, IsAllow: false })
            {
                at = entries.Count;
            }
        }

        if (level != PermissionLevel.None)
        {
            var mask = level switch
            {
                PermissionLevel.Full => 0x000F_00FFu,
                PermissionLevel.Edit => 0x0002_00B7u,
                _ => 0x0002_0094u,
            };
            var sid = account.ToBytes();
            entries.Insert(at, Entry(0, ToContainers, [.. Number(mask), .. sid]));
            if (applies)
            {
                entries.Insert(at + 1, Entry(
                    5,
                    ToContainers,
                    [.. Number(0x100), .. Number(1), .. PolicyAccessCheck.ApplyGroupPolicy.ToByteArray(), .. sid]));
            }
        }

        // The list is defaulted, auto-inherited or protected as before.
        var control = BinaryPrimitives.ReadUInt16LittleEndian(from[2..]);
        return Create((ushort)(control & 0x1408), reader.Owner, AccessListReader.ReadGroup(from), entries);
    }

    /// <summary>
    /// The access list of a backup with other accounts, for a policy that has the descriptor <paramref name="now"/>, or for a new
    /// one. The directory gives a new one its owner, and the entries from above.
    /// </summary>
    public static byte[] WithAccounts(ReadOnlySpan<byte> backup, byte[]? now, Func<Sid, Sid> map)
    {
        const int Protected = 0x1000;
        const int AutoInherited = 0x0400;

        var reader = Open(backup);
        var control = BinaryPrimitives.ReadUInt16LittleEndian(backup[2..]);
        var isProtected = (control & Protected) != 0;
        var entries = new List<byte[]>();
        while (reader.Next())
        {
            if ((reader.Flags & Inherited) != 0 && !isProtected)
            {
                continue;
            }

            var contents = reader.Contents.ToArray();
            if (reader.ReadEntry() is { } entry)
            {
                // After the mask, and the kinds of objects that the entry is for.
                var at = 4;
                if (reader.IsForObject)
                {
                    at += 4 + (16 * BitOperations.PopCount(contents[4] & 3u));
                }

                contents = [.. contents[..at], .. map(entry.Sid).ToBytes(), .. contents[(at + entry.Sid.ToBytes().Length)..]];
            }

            entries.Add(Entry(reader.Kind, reader.Flags, contents));
        }

        if (now is null)
        {
            return Create((ushort)(control & Protected), null, null, entries);
        }

        var old = Open(now);
        while (!isProtected && old.Next())
        {
            if ((old.Flags & Inherited) != 0)
            {
                entries.Add(Entry(old.Kind, old.Flags, old.Contents));
            }
        }

        return Create(
            (ushort)(control & (Protected | AutoInherited)), old.Owner, AccessListReader.ReadGroup(now), entries);
    }

    public static byte[] Entry(byte kind, byte flags, ReadOnlySpan<byte> contents) =>
        [kind, flags, .. Short(contents.Length + 4), .. contents];

    public static byte[] Create(ushort control, Sid? owner, Sid? group, List<byte[]> entries)
    {
        const int Header = 20;

        byte[] ownerBytes = owner?.ToBytes() ?? [];
        byte[] groupBytes = group?.ToBytes() ?? [];
        var size = entries.Sum(entry => entry.Length) + 8;
        return
        [
            1, 0, .. Short(control | 0x8004),
            .. Number(owner is null ? 0 : (uint)Header),
            .. Number(group is null ? 0 : (uint)(Header + ownerBytes.Length)),
            .. Number(0),
            .. Number((uint)(Header + ownerBytes.Length + groupBytes.Length)),
            .. ownerBytes,
            .. groupBytes,

            // Revision 4 is that of a list with entries for objects.
            4, 0, .. Short(size), .. Short(entries.Count), 0, 0,
            .. entries.SelectMany(entry => entry),
        ];
    }

    public static byte[] Number(uint number)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, number);
        return bytes;
    }

    private static byte[] Short(int number) => number <= ushort.MaxValue
        ? Number((uint)number)[..2]
        : throw new ArgumentException("The access list is too long.");
}
