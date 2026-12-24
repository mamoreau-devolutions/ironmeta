using System.Buffers.Binary;
using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The security identifier of an account or a group.</summary>
public sealed record Sid
{
    private const int MaxParts = 15;

    private readonly string _text;

    private Sid(string text)
    {
        _text = text;
    }

    /// <exception cref="WireFormatException">It is not a SID, such as <c>S-1-5-11</c>.</exception>
    public static Sid Parse(string text)
    {
        var numbers = new List<ulong>();
        if (text.StartsWith("S-1-", StringComparison.Ordinal))
        {
            foreach (var part in text[4..].Split('-'))
            {
                // The first one has 48 bits, the others have 32.
                if (!ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                    || number >> (numbers.Count == 0 ? 48 : 32) != 0)
                {
                    numbers.Clear();
                    break;
                }

                numbers.Add(number);
            }
        }

        return numbers.Count is > 0 and <= MaxParts + 1
            ? new Sid("S-1-" + string.Join('-', numbers.Select(number => number.ToString(CultureInfo.InvariantCulture))))
            : throw new WireFormatException($"'{text}' is not a SID.");
    }

    /// <summary>Reads the bytes of a SID, as the attribute <c>objectSid</c> has them.</summary>
    /// <exception cref="WireFormatException">It is not a SID.</exception>
    public static Sid FromBytes(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        return Read(ref reader);
    }

    public override string ToString() => _text;

    /// <summary>The bytes, as the attribute <c>objectSid</c> has them.</summary>
    public byte[] ToBytes()
    {
        var numbers = _text.Split('-').Skip(2).Select(part => ulong.Parse(part, CultureInfo.InvariantCulture)).ToArray();
        var bytes = new byte[8 + (4 * (numbers.Length - 1))];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, numbers[0]);
        (bytes[0], bytes[1]) = (1, (byte)(numbers.Length - 1));
        for (var index = 1; index < numbers.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4 + (4 * index)), (uint)numbers[index]);
        }

        return bytes;
    }

    /// <summary>
    /// Whether the computers of a domain are in this group: everybody, those who have logged in, or "Domain Computers".
    /// </summary>
    internal bool HasAllComputers => _text is "S-1-1-0" or "S-1-5-11"
        || (_text.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            && _text.EndsWith("-515", StringComparison.Ordinal)
            && _text.Count(c => c == '-') == 7);

    internal static Sid Read(ref WireReader reader)
    {
        var revision = reader.ReadByte();
        var count = reader.ReadByte();
        var authority = ((ulong)reader.ReadUInt16BigEndian() << 32) | reader.ReadUInt32BigEndian();
        if (revision != 1 || count > MaxParts)
        {
            throw new WireFormatException("A SID that is not valid.");
        }

        var text = "S-1-" + authority.ToString(CultureInfo.InvariantCulture);
        for (var index = 0; index < count; index++)
        {
            text += "-" + reader.ReadUInt32LittleEndian().ToString(CultureInfo.InvariantCulture);
        }

        return new Sid(text);
    }
}

/// <summary>What an account needs to get a policy. It needs both.</summary>
public enum PolicyRight
{
    /// <summary>To read the attributes of the policy.</summary>
    Read,

    /// <summary>The extended right "Apply Group Policy".</summary>
    Apply,
}

public enum PolicyAccess
{
    Granted,

    /// <summary>An entry denies it to the account or to one of its groups.</summary>
    Denied,

    /// <summary>No entry grants it.</summary>
    NotGranted,

    /// <summary>
    /// An entry that decides has a condition, which only a domain controller can evaluate, or cannot be read.
    /// </summary>
    NotEvaluated,
}

/// <summary>
/// The check of an access list for the two rights of policies. .NET has one only for Windows.
/// </summary>
public static class PolicyAccessCheck
{
    internal static readonly Guid ApplyGroupPolicy = new("EDACFD8F-FFB3-11D1-B41D-00A0C968F939");

    /// <summary>
    /// Checks the access list of a security descriptor for an account with these SIDs: its own, those of its groups, and those
    /// that everybody has, such as <c>S-1-1-0</c> and <c>S-1-5-11</c>.
    /// </summary>
    public static PolicyAccess Check(ReadOnlySpan<byte> descriptor, IReadOnlySet<Sid> sids, PolicyRight right)
    {
        try
        {
            return Evaluate(descriptor, sids, right);
        }
        catch (WireFormatException)
        {
            return PolicyAccess.NotEvaluated;
        }
    }

    private static PolicyAccess Evaluate(ReadOnlySpan<byte> descriptor, IReadOnlySet<Sid> sids, PolicyRight right)
    {
        // The entries are read one by one: what comes after the one that decides does not count.
        var reader = AccessListReader.Create(descriptor);
        if (!reader.HasList)
        {
            // Without a list, everybody may do everything.
            return PolicyAccess.Granted;
        }

        // Entries that cannot be evaluated: one that may grant, and one that may deny.
        var (mayGrant, mayDeny) = (false, false);
        while (reader.Next())
        {
            if (reader.IsInheritOnly || reader.IsAudit)
            {
                continue;
            }

            if (reader.ReadEntry() is not { } entry)
            {
                (mayGrant, mayDeny) = (true, true);
            }
            else if (!IsFor(entry, right) || !sids.Contains(entry.Sid))
            {
                continue;
            }
            else if (entry.HasCondition)
            {
                mayGrant |= entry.IsAllow;
                mayDeny |= !entry.IsAllow;
            }
            else if (entry.IsAllow)
            {
                return mayDeny ? PolicyAccess.NotEvaluated : PolicyAccess.Granted;
            }
            else
            {
                return mayGrant ? PolicyAccess.NotEvaluated : PolicyAccess.Denied;
            }
        }

        return mayGrant ? PolicyAccess.NotEvaluated : PolicyAccess.NotGranted;
    }

    private static bool IsFor(PermissionEntry entry, PolicyRight right)
    {
        const uint ReadProperty = 0x10;
        const uint ControlAccess = 0x100;
        const uint GenericRead = 0x8000_0000;
        const uint GenericAll = 0x1000_0000;

        return right == PolicyRight.Read
            // One for a property or a set of them does not make the policy readable.
            ? (entry.Mask & (ReadProperty | GenericRead | GenericAll)) != 0 && entry.ObjectType is null
            : (entry.Mask & (ControlAccess | GenericAll)) != 0
                && (entry.ObjectType is null || entry.ObjectType == ApplyGroupPolicy);
    }
}

/// <summary>Reads the owner and the entries of the access list of a self-relative security descriptor.</summary>
internal ref struct AccessListReader
{
    private WireReader _entries;
    private ReadOnlySpan<byte> _contents;
    private int _left;
    private byte _kind;
    private byte _flags;

    public Sid? Owner { get; private init; }

    public readonly byte Kind => _kind;

    public readonly byte Flags => _flags;

    /// <summary>What comes after the kind, the flags and the size of the entry.</summary>
    public readonly ReadOnlySpan<byte> Contents => _contents;

    /// <summary>Whether the entry has a form that can be for one right, property or class, also when it is for all.</summary>
    public readonly bool IsForObject => _kind is 0x05 or 0x06 or 0x0B or 0x0C;

    /// <summary>Whether there is a list at all.</summary>
    public bool HasList { get; private init; }

    /// <summary>Whether the entry is only for objects below.</summary>
    public readonly bool IsInheritOnly => (_flags & 0x08) != 0;

    /// <summary>Whether the entry only audits, and decides nothing.</summary>
    public readonly bool IsAudit => _kind is 0x02 or 0x07 or 0x0D or 0x0F;

    /// <exception cref="WireFormatException">It is not a security descriptor.</exception>
    public static AccessListReader Create(ReadOnlySpan<byte> descriptor)
    {
        const int DaclPresent = 0x0004;
        const int SelfRelative = 0x8000;

        var reader = new WireReader(descriptor);
        var revision = reader.ReadByte();
        reader.Skip(1);
        var control = reader.ReadUInt16LittleEndian();
        var owner = reader.ReadUInt32LittleEndian();
        reader.Skip(8);
        var offset = reader.ReadUInt32LittleEndian();
        if (revision != 1 || (control & SelfRelative) == 0)
        {
            throw new WireFormatException("A security descriptor of another form.");
        }

        var ownerSid = ReadSid(descriptor, owner);

        if ((control & DaclPresent) == 0 || offset == 0)
        {
            return new AccessListReader { Owner = ownerSid };
        }

        var list = At(descriptor, offset);
        list.Skip(2);
        var size = list.ReadUInt16LittleEndian();
        var count = list.ReadUInt16LittleEndian();
        list.Skip(2);
        if (size < 8)
        {
            throw new WireFormatException("An access list that is too short.");
        }

        return new AccessListReader
        {
            Owner = ownerSid,
            HasList = true,
            _entries = new WireReader(list.ReadBytes(size - 8)),
            _left = count,
        };
    }

    /// <summary>Goes to the next entry.</summary>
    public bool Next()
    {
        if (_left == 0)
        {
            return false;
        }

        _left--;
        _kind = _entries.ReadByte();
        _flags = _entries.ReadByte();
        var size = _entries.ReadUInt16LittleEndian();
        _contents = size >= 4
            ? _entries.ReadBytes(size - 4)
            : throw new WireFormatException("An entry of an access list that is too short.");
        return true;
    }

    /// <summary>The entry, or null for one that neither grants nor denies, or is not known.</summary>
    public readonly PermissionEntry? ReadEntry()
    {
        if (_kind is not (0x00 or 0x01 or 0x05 or 0x06 or 0x09 or 0x0A or 0x0B or 0x0C))
        {
            return null;
        }

        var reader = new WireReader(_contents);
        var mask = reader.ReadUInt32LittleEndian();
        Guid? type = null;
        if (IsForObject)
        {
            var flags = reader.ReadUInt32LittleEndian();
            type = (flags & 1) != 0 ? reader.ReadGuid() : null;
            reader.Skip((flags & 2) != 0 ? 16 : 0);
        }

        return new PermissionEntry(Sid.Read(ref reader), _kind is 0x00 or 0x05 or 0x09 or 0x0B, mask)
        {
            ObjectType = type,
            IsInherited = (_flags & 0x10) != 0,
            IsInheritOnly = IsInheritOnly,
            HasCondition = _kind >= 0x09,
        };
    }

    /// <summary>The group of the owner.</summary>
    /// <exception cref="WireFormatException">It is not a SID.</exception>
    public static Sid? ReadGroup(ReadOnlySpan<byte> descriptor)
    {
        var reader = new WireReader(descriptor);
        reader.Skip(8);
        return ReadSid(descriptor, reader.ReadUInt32LittleEndian());
    }

    private static Sid? ReadSid(ReadOnlySpan<byte> descriptor, uint offset)
    {
        if (offset == 0)
        {
            return null;
        }

        var part = At(descriptor, offset);
        return Sid.Read(ref part);
    }

    private static WireReader At(ReadOnlySpan<byte> descriptor, uint offset) => offset <= descriptor.Length
        ? new WireReader(descriptor[(int)offset..])
        : throw new WireFormatException("A part of a security descriptor beyond its end.");
}
