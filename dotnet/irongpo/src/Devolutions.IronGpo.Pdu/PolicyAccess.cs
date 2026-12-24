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

    public override string ToString() => _text;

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
    private static readonly Guid ApplyGroupPolicy = new("EDACFD8F-FFB3-11D1-B41D-00A0C968F939");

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
        const int DaclPresent = 0x0004;
        const int SelfRelative = 0x8000;
        const byte InheritOnly = 0x08;

        var reader = new WireReader(descriptor);
        var revision = reader.ReadByte();
        reader.Skip(1);
        var control = reader.ReadUInt16LittleEndian();
        reader.Skip(12);
        var offset = reader.ReadUInt32LittleEndian();
        if (revision != 1 || (control & SelfRelative) == 0)
        {
            return PolicyAccess.NotEvaluated;
        }

        if ((control & DaclPresent) == 0 || offset == 0)
        {
            // Without a list, everybody may do everything.
            return PolicyAccess.Granted;
        }

        if (offset > descriptor.Length)
        {
            return PolicyAccess.NotEvaluated;
        }

        var list = new WireReader(descriptor[(int)offset..]);
        list.Skip(2);
        var listSize = list.ReadUInt16LittleEndian();
        var count = list.ReadUInt16LittleEndian();
        list.Skip(2);
        if (listSize < 8)
        {
            return PolicyAccess.NotEvaluated;
        }

        var entries = new WireReader(list.ReadBytes(listSize - 8));

        // Entries that cannot be evaluated: one that may grant, and one that may deny.
        var (mayGrant, mayDeny) = (false, false);
        for (var index = 0; index < count; index++)
        {
            var kind = entries.ReadByte();
            var flags = entries.ReadByte();
            var entrySize = entries.ReadUInt16LittleEndian();
            if (entrySize < 4)
            {
                return PolicyAccess.NotEvaluated;
            }

            var entry = entries.ReadBytes(entrySize - 4);
            if ((flags & InheritOnly) != 0)
            {
                continue;
            }

            // Whether it grants, has an object, has a condition.
            (bool IsGrant, bool HasObject, bool HasCondition) form;
            switch (kind)
            {
                case 0x00 or 0x01 or 0x05 or 0x06:
                    form = (kind is 0x00 or 0x05, kind is 0x05 or 0x06, false);
                    break;
                case 0x09 or 0x0A or 0x0B or 0x0C:
                    form = (kind is 0x09 or 0x0B, kind is 0x0B or 0x0C, true);
                    break;
                case 0x02 or 0x07 or 0x0D or 0x0F:
                    // They audit, and decide nothing.
                    continue;
                default:
                    (mayGrant, mayDeny) = (true, true);
                    continue;
            }

            if (!Matches(entry, form.HasObject, sids, right))
            {
                continue;
            }

            if (form.HasCondition)
            {
                mayGrant |= form.IsGrant;
                mayDeny |= !form.IsGrant;
            }
            else if (form.IsGrant)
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

    /// <summary>Whether an entry is about this right and one of these SIDs. It starts at its access mask.</summary>
    private static bool Matches(ReadOnlySpan<byte> entry, bool hasObject, IReadOnlySet<Sid> sids, PolicyRight right)
    {
        const uint ReadProperty = 0x10;
        const uint ControlAccess = 0x100;
        const uint GenericRead = 0x8000_0000;
        const uint GenericAll = 0x1000_0000;

        var reader = new WireReader(entry);
        var mask = reader.ReadUInt32LittleEndian();
        Guid? type = null;
        if (hasObject)
        {
            var flags = reader.ReadUInt32LittleEndian();
            type = (flags & 1) != 0 ? reader.ReadGuid() : null;
            reader.Skip((flags & 2) != 0 ? 16 : 0);
        }

        var isRight = right == PolicyRight.Read
            // One for a property or a set of them does not make the policy readable.
            ? (mask & (ReadProperty | GenericRead | GenericAll)) != 0 && type is null
            : (mask & (ControlAccess | GenericAll)) != 0 && (type is null || type == ApplyGroupPolicy);
        return isRight && sids.Contains(Sid.Read(ref reader));
    }
}
