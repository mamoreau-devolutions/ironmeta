using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>Rights on a CA (MS-CSRA 3.1.1.7).</summary>
[Flags]
public enum CaRights : uint
{
    None = 0,

    /// <summary>"Manage CA": its settings, its templates and its CRLs.</summary>
    Administrator = 0x1,

    /// <summary>"Issue and Manage Certificates": approve, deny and revoke.</summary>
    Officer = 0x2,
    Auditor = 0x4,

    /// <summary>Backs up and restores.</summary>
    Operator = 0x8,

    /// <summary>Reads the database.</summary>
    Read = 0x100,

    /// <summary>Asks for certificates.</summary>
    Enroll = 0x200,
}

/// <summary>An entry that allows or denies.</summary>
/// <param name="Sid">The account or the group.</param>
/// <param name="IsAllowed">Whether it allows.</param>
/// <param name="Rights">What it is about.</param>
public sealed record CaAce(RpcSid Sid, bool IsAllowed, CaRights Rights);

/// <summary>The permissions of a CA, from its security descriptor.</summary>
/// <param name="Entries">
/// In their order: the first about a right and an account decides. Null without a DACL, which lets everyone do everything.
/// </param>
/// <param name="IsUncertain">
/// Whether there are also entries that deny something under a condition or for an object, which are not in
/// <paramref name="Entries"/>. A CA should have none.
/// </param>
public sealed record CaPermissions(IReadOnlyList<CaAce>? Entries, bool IsUncertain = false)
{
    /// <summary>Reads a self-relative security descriptor.</summary>
    /// <exception cref="WireFormatException">It is malformed.</exception>
    public static CaPermissions Read(ReadOnlySpan<byte> descriptor)
    {
        const byte inheritOnly = 0x08;
        if (!SecurityDescriptor.TryFindDacl(descriptor, out var aces, out var count))
        {
            return new((IReadOnlyList<CaAce>?)null);
        }

        var entries = new List<CaAce>();
        var isUncertain = false;
        for (; count > 0; count--)
        {
            var ace = SecurityDescriptor.TakeAce(ref aces);

            if ((ace[1] & inheritOnly) != 0)
            {
                continue;
            }

            // ACCESS_DENIED_OBJECT_ACE, ACCESS_DENIED_CALLBACK_ACE and ACCESS_DENIED_CALLBACK_OBJECT_ACE. Without the
            // others, which allow or audit, nobody gets too many rights.
            isUncertain |= ace[0] is 6 or 10 or 12;
            if (ace[0] <= 1)
            {
                var rights = (CaRights)BinaryPrimitives.ReadUInt32LittleEndian(ace[4..]);
                var sid = ace[8..];
                entries.Add(new(SecurityDescriptor.TakeSid(ref sid), ace[0] == 0, rights));
            }
        }

        return new(entries, isUncertain);
    }

    /// <summary>
    /// What an account may do: <paramref name="sids"/> are its own and those of its groups, <c>S-1-1-0</c> and
    /// <c>S-1-5-11</c> among them.
    /// </summary>
    /// <returns>
    /// Null when it <see cref="IsUncertain"/>: the account may have fewer rights than the entries say.
    /// </returns>
    public CaRights? GetRights(IReadOnlyCollection<RpcSid> sids)
    {
        if (IsUncertain)
        {
            return null;
        }

        if (Entries is null)
        {
            return (CaRights)uint.MaxValue;
        }

        var (allowed, denied) = (CaRights.None, CaRights.None);
        foreach (var entry in Entries.Where(entry => sids.Contains(entry.Sid)))
        {
            if (entry.IsAllowed)
            {
                allowed |= entry.Rights & ~denied;
            }
            else
            {
                denied |= entry.Rights & ~allowed;
            }
        }

        return allowed;
    }

    /// <summary>A self-relative security descriptor with a DACL only.</summary>
    internal byte[] Write()
    {
        var descriptor = new List<byte> { 1, 0, 0x04, 0x80 };
        descriptor.AddRange(TableWriter.Numbers(0, 0, 0, Entries is null ? 0u : 20));
        if (Entries is null)
        {
            return [.. descriptor];
        }

        var aces = new List<byte>();
        foreach (var entry in Entries)
        {
            aces.AddRange([(byte)(entry.IsAllowed ? 0 : 1), 0]);
            aces.AddRange(BitConverter.GetBytes((ushort)(16 + (entry.Sid.SubAuthority.Length * 4))));
            aces.AddRange(TableWriter.Numbers((uint)entry.Rights));
            aces.AddRange([entry.Sid.Revision, entry.Sid.SubAuthorityCount, .. entry.Sid.IdentifierAuthority]);
            aces.AddRange(TableWriter.Numbers(entry.Sid.SubAuthority));
        }

        descriptor.AddRange([2, 0]);
        descriptor.AddRange(BitConverter.GetBytes((ushort)(aces.Count + 8)));
        descriptor.AddRange(BitConverter.GetBytes((ushort)Entries.Count));
        descriptor.AddRange([0, 0, .. aces]);
        return [.. descriptor];
    }
}

/// <summary>
/// What an officer or an enrollment agent may do, for whom and with which template (MS-CSRA 2.2.1.11).
/// </summary>
/// <param name="Sid">The officer or the agent.</param>
/// <param name="IsAllowed">Whether it allows.</param>
/// <param name="Subjects">The accounts and groups whose requests it is about.</param>
/// <param name="Template">The <c>cn</c> of a template, or its object identifier. Null for all of them.</param>
public sealed record RestrictedAce(RpcSid Sid, bool IsAllowed, IReadOnlyList<RpcSid> Subjects, string? Template);

/// <summary>The limits of the officers and of the enrollment agents of a CA.</summary>
/// <param name="Officers">Null when officers are not limited.</param>
/// <param name="EnrollmentAgents">Null when enrollment agents are not limited.</param>
public sealed record OfficerRights(
    IReadOnlyList<RestrictedAce>? Officers, IReadOnlyList<RestrictedAce>? EnrollmentAgents)
{
    /// <summary>Reads the answer of <c>GetOfficerRights</c>.</summary>
    /// <exception cref="WireFormatException">It is malformed.</exception>
    public static OfficerRights Read(bool isEnabled, ReadOnlySpan<byte> bytes)
    {
        var officers = isEnabled ? Take(ref bytes) : null;

        // Older servers do not know the limits of agents, and end here.
        if (bytes.IsEmpty)
        {
            return new(officers, null);
        }

        if (bytes.Length < 4)
        {
            throw SecurityDescriptor.Bad();
        }

        var hasAgents = BinaryPrimitives.ReadUInt32LittleEndian(bytes) != 0;
        bytes = bytes[4..];
        return new(officers, hasAgents ? Take(ref bytes) : null);
    }

    private static List<RestrictedAce> Take(ref ReadOnlySpan<byte> bytes)
    {
        var length = SecurityDescriptor.LengthOf(bytes);
        var descriptor = bytes[..length];
        bytes = bytes[length..];
        var entries = new List<RestrictedAce>();
        if (!SecurityDescriptor.TryFindDacl(descriptor, out var aces, out var count))
        {
            return entries;
        }

        for (; count > 0; count--)
        {
            var ace = SecurityDescriptor.TakeAce(ref aces);

            // ACCESS_ALLOWED_CALLBACK_ACE and ACCESS_DENIED_CALLBACK_ACE
            if (ace[0] is not (9 or 10))
            {
                continue;
            }

            var left = ace[8..];
            var sid = SecurityDescriptor.TakeSid(ref left);
            if (left.Length < 4)
            {
                throw SecurityDescriptor.Bad();
            }

            var subjects = new List<RpcSid>();
            var subjectCount = BinaryPrimitives.ReadUInt32LittleEndian(left);
            left = left[4..];
            for (; subjectCount > 0; subjectCount--)
            {
                subjects.Add(SecurityDescriptor.TakeSid(ref left));
            }

            var template = TransBlob.ToText(left);
            entries.Add(new(sid, ace[0] == 9, subjects, template.Length == 0 ? null : template));
        }

        return entries;
    }
}

/// <summary>The parts of a self-relative security descriptor (MS-DTYP 2.4.6).</summary>
internal static class SecurityDescriptor
{
    private const int Header = 20;

    public static WireFormatException Bad() => new("a malformed security descriptor");

    /// <summary>The length of the descriptor at the start of these bytes.</summary>
    public static int LengthOf(ReadOnlySpan<byte> bytes)
    {
        long length = Header;
        foreach (var field in (ReadOnlySpan<int>)[4, 8, 12, 16])
        {
            var offset = OffsetAt(bytes, field);
            if (offset != 0)
            {
                var part = bytes[offset..];
                if (part.Length < 4)
                {
                    throw Bad();
                }

                // The owner and the group are SIDs, the others are lists.
                var size = field < 12 ? 8 + (part[1] * 4) : BinaryPrimitives.ReadUInt16LittleEndian(part[2..]);
                length = Math.Max(length, (long)offset + size);
            }
        }

        return length <= bytes.Length ? (int)length : throw Bad();
    }

    /// <summary>Finds the entries of the DACL. False without a DACL.</summary>
    public static bool TryFindDacl(ReadOnlySpan<byte> descriptor, out ReadOnlySpan<byte> aces, out int count)
    {
        const ushort daclPresent = 0x4;
        aces = default;
        count = 0;
        var offset = OffsetAt(descriptor, 16);
        if (offset == 0 || (BinaryPrimitives.ReadUInt16LittleEndian(descriptor[2..]) & daclPresent) == 0)
        {
            return false;
        }

        var acl = descriptor[offset..];
        var size = acl.Length < 8 ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(acl[2..]);
        if (size < 8 || size > acl.Length)
        {
            throw Bad();
        }

        aces = acl[8..size];
        count = BinaryPrimitives.ReadUInt16LittleEndian(acl[4..]);
        return true;
    }

    /// <summary>The next entry, with its header and its mask.</summary>
    public static ReadOnlySpan<byte> TakeAce(ref ReadOnlySpan<byte> aces)
    {
        var length = aces.Length < 8 ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(aces[2..]);
        if (length < 8 || length > aces.Length)
        {
            throw Bad();
        }

        var ace = aces[..length];
        aces = aces[length..];
        return ace;
    }

    public static RpcSid TakeSid(ref ReadOnlySpan<byte> bytes)
    {
        var length = bytes.Length < 8 ? int.MaxValue : 8 + (bytes[1] * 4);
        if (length > bytes.Length)
        {
            throw Bad();
        }

        var parts = new uint[bytes[1]];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(8 + (i * 4))..]);
        }

        var sid = new RpcSid
        {
            Revision = bytes[0],
            SubAuthorityCount = bytes[1],
            IdentifierAuthority = bytes[2..8].ToArray(),
            SubAuthority = parts,
        };
        bytes = bytes[length..];
        return sid;
    }

    private static int OffsetAt(ReadOnlySpan<byte> bytes, int field)
    {
        var offset = bytes.Length < Header ? uint.MaxValue : BinaryPrimitives.ReadUInt32LittleEndian(bytes[field..]);
        return offset <= bytes.Length ? (int)offset : throw Bad();
    }
}
