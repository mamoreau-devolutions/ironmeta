using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// The SDDL text of security descriptors and SIDs (MS-DTYP 2.5.1), as Windows writes them: for reading the
/// <c>nTSecurityDescriptor</c> a domain controller returns.
/// </summary>
public static class Sddl
{
    private const byte MandatoryLabelAce = 0x11;

    /// <summary>The aliases of well-known SIDs that do not depend on a domain (MS-DTYP 2.5.1.1).</summary>
    private static readonly Dictionary<string, string> SidAliases = new()
    {
        ["S-1-1-0"] = "WD",
        ["S-1-3-0"] = "CO",
        ["S-1-3-1"] = "CG",
        ["S-1-3-4"] = "OW",
        ["S-1-5-2"] = "NU",
        ["S-1-5-4"] = "IU",
        ["S-1-5-6"] = "SU",
        ["S-1-5-7"] = "AN",
        ["S-1-5-9"] = "ED",
        ["S-1-5-10"] = "PS",
        ["S-1-5-11"] = "AU",
        ["S-1-5-12"] = "RC",
        ["S-1-5-18"] = "SY",
        ["S-1-5-19"] = "LS",
        ["S-1-5-20"] = "NS",
        ["S-1-5-32-544"] = "BA",
        ["S-1-5-32-545"] = "BU",
        ["S-1-5-32-546"] = "BG",
        ["S-1-5-32-547"] = "PU",
        ["S-1-5-32-548"] = "AO",
        ["S-1-5-32-549"] = "SO",
        ["S-1-5-32-550"] = "PO",
        ["S-1-5-32-551"] = "BO",
        ["S-1-5-32-552"] = "RE",
        ["S-1-5-32-554"] = "RU",
        ["S-1-5-32-555"] = "RD",
        ["S-1-5-32-556"] = "NO",
        ["S-1-5-32-558"] = "MU",
        ["S-1-5-32-559"] = "LU",
        ["S-1-5-32-568"] = "IS",
        ["S-1-5-32-569"] = "CY",
        ["S-1-5-32-573"] = "ER",
        ["S-1-5-32-574"] = "CD",
        ["S-1-5-32-575"] = "RA",
        ["S-1-5-32-576"] = "ES",
        ["S-1-5-32-577"] = "MS",
        ["S-1-5-32-578"] = "HA",
        ["S-1-5-32-579"] = "AA",
        ["S-1-5-32-580"] = "RM",
        ["S-1-5-33"] = "WR",
        ["S-1-5-80-0"] = "SS",
        ["S-1-5-84-0-0-0-0-0"] = "UD",
        ["S-1-15-2-1"] = "AC",
        ["S-1-16-4096"] = "LW",
        ["S-1-16-8192"] = "ME",
        ["S-1-16-8448"] = "MP",
        ["S-1-16-12288"] = "HI",
        ["S-1-16-16384"] = "SI",
    };

    /// <summary>
    /// The access rights letters of directory objects (MS-DTYP 2.5.1.1, MS-ADTS 5.1.3.2), in the order Windows writes
    /// them.
    /// </summary>
    private static readonly (uint Bit, string Letters)[] Rights =
    [
        (0x8000_0000, "GR"),
        (0x4000_0000, "GW"),
        (0x2000_0000, "GX"),
        (0x1000_0000, "GA"),
        (0x0000_0001, "CC"),
        (0x0000_0002, "DC"),
        (0x0000_0004, "LC"),
        (0x0000_0008, "SW"),
        (0x0000_0010, "RP"),
        (0x0000_0020, "WP"),
        (0x0000_0040, "DT"),
        (0x0000_0080, "LO"),
        (0x0000_0100, "CR"),
        (0x0001_0000, "SD"),
        (0x0002_0000, "RC"),
        (0x0004_0000, "WD"),
        (0x0008_0000, "WO"),
    ];

    /// <summary>The rights of a mandatory label ACE.</summary>
    private static readonly (uint Bit, string Letters)[] LabelRights = [(0x1, "NW"), (0x2, "NR"), (0x4, "NX")];

    /// <summary>The ACE flags, in the order Windows writes them.</summary>
    private static readonly (uint Bit, string Letters)[] AceFlags =
    [
        (0x01, "OI"),
        (0x02, "CI"),
        (0x04, "NP"),
        (0x08, "IO"),
        (0x10, "ID"),
        (0x40, "SA"),
        (0x80, "FA"),
    ];

    /// <summary>
    /// The SDDL of a SID: its alias when it has one, such as <c>BA</c>, else its <c>S-1-…</c> string; null when the
    /// bytes are not a SID.
    /// </summary>
    public static string? Sid(ReadOnlySpan<byte> sid) =>
        ActiveDirectory.SidString(sid) is { } text ? SidAliases.GetValueOrDefault(text, text) : null;

    /// <summary>
    /// The SDDL of a self-relative <c>SECURITY_DESCRIPTOR</c> (MS-DTYP 2.4.6), such as
    /// <c>O:DAG:DAD:AI(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)…</c>; null when it is malformed or holds an ACE SDDL cannot
    /// write (a callback ACE's condition, an unknown type).
    /// </summary>
    public static string? SecurityDescriptor(ReadOnlySpan<byte> descriptor)
    {
        const int HeaderLength = 20;
        if (descriptor.Length < HeaderLength)
        {
            return null;
        }

        var control = BinaryPrimitives.ReadUInt16LittleEndian(descriptor[2..]);
        if ((control & 0x8000) == 0)
        {
            return null;
        }

        var text = new StringBuilder();
        return AppendSid(text, "O:", descriptor, 4)
            && AppendSid(text, "G:", descriptor, 8)
            && AppendAcl(text, "D:", descriptor, 16, control, 0x0004, 0x1000, 0x0400, 0x0100)
            && AppendAcl(text, "S:", descriptor, 12, control, 0x0010, 0x2000, 0x0800, 0x0200)
                ? text.ToString()
                : null;
    }

    private static bool AppendSid(StringBuilder text, string prefix, ReadOnlySpan<byte> descriptor, int field)
    {
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[field..]);
        if (offset == 0)
        {
            return true;
        }

        if (ActiveDirectory.SidLength(descriptor, offset) is not { } length)
        {
            return false;
        }

        text.Append(prefix).Append(Sid(descriptor.Slice((int)offset, length)));
        return true;
    }

    /// <summary>The control bits: present, protected, auto-inherited and auto-inherit-request.</summary>
    private static bool AppendAcl(
        StringBuilder text,
        string prefix,
        ReadOnlySpan<byte> descriptor,
        int field,
        ushort control,
        ushort present,
        ushort isProtected,
        ushort inherited,
        ushort request)
    {
        if ((control & present) == 0)
        {
            return true;
        }

        text.Append(prefix);
        text.Append((control & isProtected) != 0 ? "P" : "");
        text.Append((control & inherited) != 0 ? "AI" : "");
        text.Append((control & request) != 0 ? "AR" : "");
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[field..]);
        if (offset == 0)
        {
            text.Append("NO_ACCESS_CONTROL");
            return true;
        }

        return offset <= descriptor.Length && AppendAces(text, descriptor[(int)offset..]);
    }

    /// <summary>The ACEs of an ACL, each in parentheses.</summary>
    private static bool AppendAces(StringBuilder text, ReadOnlySpan<byte> acl)
    {
        const int AclHeader = 8;
        if (acl.Length < AclHeader)
        {
            return false;
        }

        var size = BinaryPrimitives.ReadUInt16LittleEndian(acl[2..]);
        var count = BinaryPrimitives.ReadUInt16LittleEndian(acl[4..]);
        if (size < AclHeader || size > acl.Length)
        {
            return false;
        }

        var rest = acl[AclHeader..size];
        for (var i = 0; i < count; i++)
        {
            var length = rest.Length >= 4 ? BinaryPrimitives.ReadUInt16LittleEndian(rest[2..]) : 0;
            if (length < 8 || length > rest.Length || AceText(rest[..length]) is not { } ace)
            {
                return false;
            }

            text.Append('(').Append(ace).Append(')');
            rest = rest[length..];
        }

        return true;
    }

    /// <summary>One ACE: <c>type;flags;rights;object;inherited object;sid</c>.</summary>
    private static string? AceText(ReadOnlySpan<byte> ace)
    {
        var kind = ace[0];
        var name = kind switch
        {
            0x00 => "A",
            0x01 => "D",
            0x02 => "AU",
            0x03 => "AL",
            0x05 => "OA",
            0x06 => "OD",
            0x07 => "OU",
            0x08 => "OL",
            MandatoryLabelAce => "ML",
            _ => null,
        };
        if (name is null)
        {
            return null;
        }

        var mask = BinaryPrimitives.ReadUInt32LittleEndian(ace[4..]);
        var rest = ace[8..];
        string? objectType = null;
        string? inheritedType = null;
        if (kind is >= 0x05 and <= 0x08)
        {
            if (rest.Length < 4)
            {
                return null;
            }

            var present = BinaryPrimitives.ReadUInt32LittleEndian(rest);
            rest = rest[4..];
            if (!TryTakeGuid(ref rest, (present & 1) != 0, out objectType)
                || !TryTakeGuid(ref rest, (present & 2) != 0, out inheritedType))
            {
                return null;
            }
        }

        if (ActiveDirectory.SidLength(rest, 0) is not { } length)
        {
            return null;
        }

        var flags = Letters(ace[1], AceFlags);
        var rights = Letters(mask, kind == MandatoryLabelAce ? LabelRights : Rights);
        var known = (kind == MandatoryLabelAce ? LabelRights : Rights).Aggregate(0u, (all, right) => all | right.Bit);
        if ((mask & ~known) != 0)
        {
            // A bit without letters: the mask in hexadecimal.
            rights = string.Create(CultureInfo.InvariantCulture, $"0x{mask:x}");
        }

        return $"{name};{flags};{rights};{objectType};{inheritedType};{Sid(rest[..length])}";
    }

    private static bool TryTakeGuid(ref ReadOnlySpan<byte> rest, bool isPresent, out string? guid)
    {
        guid = null;
        if (!isPresent)
        {
            return true;
        }

        if (rest.Length < 16)
        {
            return false;
        }

        guid = ActiveDirectory.GuidString(rest[..16]);
        rest = rest[16..];
        return true;
    }

    private static string Letters(uint bits, (uint Bit, string Letters)[] table) =>
        string.Concat(table.Where(entry => (bits & entry.Bit) != 0).Select(entry => entry.Letters));
}
