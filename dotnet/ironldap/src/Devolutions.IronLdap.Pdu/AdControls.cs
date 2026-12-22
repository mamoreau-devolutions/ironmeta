using System.Buffers.Binary;

namespace Devolutions.IronLdap.Pdu;

// The Active Directory controls that carry a value (MS-ADTS 3.1.1.3.4.1). The 32-bit flags are an INTEGER holding the
// bits as a signed value, as Windows sends them: 0x80000000 takes four bytes. Both readings are accepted.

/// <summary>
/// <c>LDAP_SERVER_DOMAIN_SCOPE_OID</c>: no continuation references are generated. Sent with a zero-length value, as the
/// specification requires.
/// </summary>
public sealed record DomainScope : IControlValue<DomainScope>
{
    public static string Oid => AdControlOids.DomainScope;

    public byte[]? EncodeValue() => [];

    public static DomainScope DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>SECURITY_INFORMATION</c> bits of <see cref="SdFlags"/>: the parts of a security descriptor to read or write.
/// </summary>
[Flags]
public enum SecurityInformation : uint
{
    None = 0,
    Owner = 0x1,
    Group = 0x2,
    Dacl = 0x4,
    Sacl = 0x8,
    All = Owner | Group | Dacl | Sacl,
}

/// <summary>
/// <c>LDAP_SERVER_SD_FLAGS_OID</c>: which parts of <c>nTSecurityDescriptor</c> a search returns or a modify sets. No
/// flags means all four parts. Reading the SACL needs <c>SeSecurityPrivilege</c>, so a search for the descriptor
/// usually asks for the owner, the group and the DACL.
/// </summary>
public sealed record SdFlags(SecurityInformation Flags) : IControlValue<SdFlags>
{
    public static string Oid => AdControlOids.SdFlags;

    public byte[]? EncodeValue() => AdWire.EncodeFlags((uint)Flags);

    public static SdFlags DecodeValue(byte[]? value) =>
        new((SecurityInformation)AdWire.DecodeFlags(value, nameof(SdFlags)));
}

/// <summary>Flags of <see cref="SearchOptions"/>.</summary>
[Flags]
public enum SearchOptionsFlags : uint
{
    None = 0,

    /// <summary><c>SERVER_SEARCH_FLAG_DOMAIN_SCOPE</c>: no continuation references.</summary>
    DomainScope = 0x1,

    /// <summary>
    /// <c>SERVER_SEARCH_FLAG_PHANTOM_ROOT</c>: searches every NC replica under the base, even if the base is not
    /// instantiated on the DC.
    /// </summary>
    PhantomRoot = 0x2,
}

/// <summary><c>LDAP_SERVER_SEARCH_OPTIONS_OID</c>.</summary>
public sealed record SearchOptions(SearchOptionsFlags Flags) : IControlValue<SearchOptions>
{
    public static string Oid => AdControlOids.SearchOptions;

    public byte[]? EncodeValue() => AdWire.EncodeFlags((uint)Flags);

    public static SearchOptions DecodeValue(byte[]? value) =>
        new((SearchOptionsFlags)AdWire.DecodeFlags(value, nameof(SearchOptions)));
}

/// <summary>Flags of <see cref="DirSyncRequest"/>.</summary>
[Flags]
public enum DirSyncFlags : uint
{
    None = 0,

    /// <summary><c>LDAP_DIRSYNC_OBJECT_SECURITY</c>: only returns what the caller can otherwise read.</summary>
    ObjectSecurity = 0x0000_0001,

    /// <summary><c>LDAP_DIRSYNC_ANCESTORS_FIRST_ORDER</c>: parents before children.</summary>
    AncestorsFirstOrder = 0x0000_0800,

    /// <summary><c>LDAP_DIRSYNC_PUBLIC_DATA_ONLY</c>: accepted, no effect.</summary>
    PublicDataOnly = 0x0000_2000,

    /// <summary><c>LDAP_DIRSYNC_INCREMENTAL_VALUES</c>: only the changed values of forward links.</summary>
    IncrementalValues = 0x8000_0000,
}

/// <summary>The value of DirSync requests: <c>DirSyncRequestValue</c>.</summary>
/// <param name="Flags">What to return.</param>
/// <param name="MaxBytes">The reply size limit; values under <c>0x100000</c> mean <c>0x100000</c>.</param>
/// <param name="Cookie">Empty on the first search, then the one of the last <see cref="DirSyncResponse"/>.</param>
public sealed record DirSyncRequestValue(DirSyncFlags Flags, uint MaxBytes, byte[] Cookie)
{
    internal byte[] Encode() => Wire.EncodeSequence(d =>
    {
        AdWire.WriteFlags(d, (uint)Flags);
        d.WriteInteger(BerTag.Integer, MaxBytes);
        d.WriteOctetString(BerTag.OctetString, Cookie);
    });

    internal static DirSyncRequestValue Decode(byte[]? value)
    {
        var contents = Wire.Sequence(value, "DirSyncRequest");
        return new DirSyncRequestValue(
            (DirSyncFlags)AdWire.ReadFlags(ref contents),
            contents.ReadUInt32(BerTag.Integer, "MaxBytes"),
            contents.ReadOctetString(BerTag.OctetString).ToArray());
    }
}

/// <summary>
/// <c>LDAP_SERVER_DIRSYNC_OID</c>: a search returning the changes since the cookie. The response carries
/// <see cref="DirSyncResponse"/>.
/// </summary>
public sealed record DirSyncRequest(DirSyncRequestValue Value) : IControlValue<DirSyncRequest>
{
    public static string Oid => AdControlOids.DirSync;

    public byte[]? EncodeValue() => Value.Encode();

    public static DirSyncRequest DecodeValue(byte[]? value) => new(DirSyncRequestValue.Decode(value));
}

/// <summary>
/// <c>LDAP_SERVER_DIRSYNC_EX_OID</c>: as <see cref="DirSyncRequest"/>, but returns the unchanged requested attributes
/// too.
/// </summary>
public sealed record DirSyncExRequest(DirSyncRequestValue Value) : IControlValue<DirSyncExRequest>
{
    public static string Oid => AdControlOids.DirSyncEx;

    public byte[]? EncodeValue() => Value.Encode();

    public static DirSyncExRequest DecodeValue(byte[]? value) => new(DirSyncRequestValue.Decode(value));
}

/// <summary>
/// The response control of a DirSync search (<c>DirSyncResponseValue</c>), under either DirSync OID.
/// </summary>
/// <param name="MoreResults">There are more changes to retrieve.</param>
/// <param name="Cookie"><c>CookieServer</c>: the cookie of the next DirSync search.</param>
public sealed record DirSyncResponse(bool MoreResults, byte[] Cookie) : IControlValue<DirSyncResponse>
{
    public static string Oid => AdControlOids.DirSync;

    public static bool MatchesOid(string oid) => oid is AdControlOids.DirSync or AdControlOids.DirSyncEx;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        d.WriteInteger(BerTag.Integer, MoreResults ? 1 : 0);
        d.WriteInteger(BerTag.Integer, 0);
        d.WriteOctetString(BerTag.OctetString, Cookie);
    });

    public static DirSyncResponse DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(DirSyncResponse));
        var moreResults = contents.ReadInteger(BerTag.Integer) != 0;
        contents.ReadInteger(BerTag.Integer);
        return new DirSyncResponse(moreResults, contents.ReadOctetString(BerTag.OctetString).ToArray());
    }
}

/// <summary>The format of the GUID and SID of extended DNs.</summary>
public enum ExtendedDnFormat
{
    /// <summary><c>Flag</c> 0: hexadecimal of the binary values.</summary>
    Hex,

    /// <summary><c>Flag</c> 1: dashed GUID string and SDDL SID string (<c>S-1-5-…</c>).</summary>
    String,
}

/// <summary>
/// <c>LDAP_SERVER_EXTENDED_DN_OID</c>: DNs are returned as <c>&lt;GUID=…&gt;;&lt;SID=…&gt;;dn</c>.
/// </summary>
/// <param name="Format">
/// Null omits the value (as for Windows 2000), which means <see cref="ExtendedDnFormat.Hex"/>.
/// </param>
public sealed record ExtendedDn(ExtendedDnFormat? Format) : IControlValue<ExtendedDn>
{
    public static string Oid => AdControlOids.ExtendedDn;

    public byte[]? EncodeValue() =>
        Format is { } format ? Wire.EncodeSequence(d => d.WriteInteger(BerTag.Integer, (int)format)) : null;

    public static ExtendedDn DecodeValue(byte[]? value)
    {
        if (value is null)
        {
            return new ExtendedDn((ExtendedDnFormat?)null);
        }

        var contents = Wire.Sequence(value, nameof(ExtendedDn));
        return contents.ReadInteger(BerTag.Integer) switch
        {
            0 => new ExtendedDn(ExtendedDnFormat.Hex),
            1 => new ExtendedDn(ExtendedDnFormat.String),
            var other => throw new LdapFormatException($"ExtendedDn: unknown flag {other}"),
        };
    }
}

/// <summary>Request values of <see cref="GetStats"/>.</summary>
[Flags]
public enum GetStatsFlags : uint
{
    None = 0,

    /// <summary><c>SO_STATS</c>: runs the search and returns statistics.</summary>
    Stats = 0x1,

    /// <summary><c>SO_ONLY_OPTIMIZE</c>: returns how the search would run, without results.</summary>
    OnlyOptimize = 0x2,

    /// <summary>
    /// <c>SO_EXTENDED_FMT</c>: statistics in the named format (<c>StatsResponseValueV4</c>).
    /// </summary>
    ExtendedFormat = 0x4,
}

/// <summary>
/// <c>LDAP_SERVER_GET_STATS_OID</c>, as a request: the response carries <see cref="GetStatsResponse"/>. The value is a
/// 32-bit unsigned integer that is not BER, sent little-endian: checked against a Windows Server domain controller,
/// which answers <c>SO_STATS | SO_EXTENDED_FMT</c> (<c>05 00 00 00</c>) in the named format, and ignores a BER
/// <c>INTEGER</c>.
/// </summary>
/// <param name="Flags">Null omits the value, which means <c>SO_STATS</c>.</param>
public sealed record GetStats(GetStatsFlags? Flags) : IControlValue<GetStats>
{
    public static string Oid => AdControlOids.GetStats;

    public byte[]? EncodeValue()
    {
        if (Flags is not { } flags)
        {
            return null;
        }

        var value = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(value, (uint)flags);
        return value;
    }

    public static GetStats DecodeValue(byte[]? value) => value?.Length switch
    {
        null => new GetStats((GetStatsFlags?)null),
        sizeof(uint) => new GetStats((GetStatsFlags)BinaryPrimitives.ReadUInt32LittleEndian(value)),
        _ => throw new LdapFormatException("GetStats: not a 32-bit integer"),
    };
}

/// <summary>
/// One statistic of <see cref="GetStatsResponse"/>: identified by an integer tag in the positional formats (V1 to V3),
/// by a name in the extended one (V4); an integer or a string.
/// </summary>
public sealed record Stat
{
    /// <summary>The name, in the extended format; null in the positional ones.</summary>
    public string? Name { get; init; }

    /// <summary>The integer tag, in the positional formats.</summary>
    public long Tag { get; init; }

    /// <summary>The value, unless <see cref="Text"/> is set.</summary>
    public long Number { get; init; }

    /// <summary>The value when it is a string.</summary>
    public byte[]? Text { get; init; }
}

/// <summary>
/// <c>LDAP_SERVER_GET_STATS_OID</c>, as a response: <c>StatsResponseValueV1</c> to <c>V4</c>. The positional formats
/// are kept as (tag, value) pairs; their meaning depends on the DC version.
/// </summary>
public sealed record GetStatsResponse(IReadOnlyList<Stat> Stats) : IControlValue<GetStatsResponse>
{
    private static readonly BerTag NamedNumber = BerTag.Context(0, false);
    private static readonly BerTag NamedText = BerTag.Context(1, false);

    public static string Oid => AdControlOids.GetStats;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        foreach (var stat in Stats)
        {
            if (stat.Name is null)
            {
                d.WriteInteger(BerTag.Integer, stat.Tag);
                WriteValue(d, stat, BerTag.Integer, BerTag.OctetString);
                continue;
            }

            using var sequence = d.WriteConstructed(BerTag.Sequence);
            d.WriteString(BerTag.OctetString, stat.Name);
            WriteValue(d, stat, NamedNumber, NamedText);
        }
    });

    public static GetStatsResponse DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(GetStatsResponse));
        var stats = new List<Stat>();
        while (!contents.IsEmpty)
        {
            if (!contents.TryReadElement(BerTag.Sequence, out var named))
            {
                var tag = contents.ReadInteger(BerTag.Integer);
                stats.Add(contents.TryReadElement(BerTag.OctetString, out var text)
                    ? new Stat { Tag = tag, Text = text.ReadRemaining().ToArray() }
                    : new Stat { Tag = tag, Number = contents.ReadInteger(BerTag.Integer) });
                continue;
            }

            var name = named.ReadString(BerTag.OctetString);
            var statistic = named.ReadElement(out var kind);
            stats.Add((kind.Class, kind.Number) switch
            {
                (BerTagClass.ContextSpecific, 0) =>
                    new Stat { Name = name, Number = BerReader.DecodeInteger(statistic.ReadRemaining()) },
                (BerTagClass.ContextSpecific, 1) =>
                    new Stat { Name = name, Text = statistic.ReadRemaining().ToArray() },
                _ => throw new LdapFormatException($"GetStatsResponse: unexpected {kind}"),
            });
        }

        return new GetStatsResponse(stats);
    }

    private static void WriteValue(BerWriter destination, Stat stat, BerTag number, BerTag text)
    {
        if (stat.Text is null)
        {
            destination.WriteInteger(number, stat.Number);
        }
        else
        {
            destination.WriteOctetString(text, stat.Text);
        }
    }
}

/// <summary>
/// <c>LDAP_SERVER_VERIFY_NAME_OID</c>: the GC an add or modify uses to verify DN-valued attributes.
/// </summary>
/// <param name="ServerName">FQDN of the GC, sent as UTF-16LE.</param>
/// <param name="Flags">Ignored by the DC.</param>
public sealed record VerifyName(string ServerName, uint Flags = 0) : IControlValue<VerifyName>
{
    public static string Oid => AdControlOids.VerifyName;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        AdWire.WriteFlags(d, Flags);
        d.WriteOctetString(BerTag.OctetString, ActiveDirectory.StrictUtf16.GetBytes(ServerName));
    });

    public static VerifyName DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(VerifyName));
        var flags = AdWire.ReadFlags(ref contents);
        return ActiveDirectory.DecodeUtf16(contents.ReadOctetString(BerTag.OctetString)) is { } name
            ? new VerifyName(name, flags)
            : throw new LdapFormatException("VerifyName: ServerName is not UTF-16");
    }
}

/// <summary>
/// <c>LDAP_SERVER_ASQ_OID</c>, as a request: an attribute scoped query, which searches the objects named by a DN-valued
/// attribute of the base. The response carries <see cref="AsqResponse"/>.
/// </summary>
public sealed record Asq(string SourceAttribute) : IControlValue<Asq>
{
    public static string Oid => AdControlOids.Asq;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d => d.WriteString(BerTag.OctetString, SourceAttribute));

    public static Asq DecodeValue(byte[]? value) =>
        new(Wire.Sequence(value, nameof(Asq)).ReadString(BerTag.OctetString));
}

/// <summary><c>LDAP_SERVER_ASQ_OID</c>, as a response.</summary>
/// <param name="Result">
/// <c>success</c>, <c>invalidAttributeSyntax</c>, <c>unwillingToPerform</c> or <c>affectsMultipleDSAs</c>.
/// </param>
public sealed record AsqResponse(ResultCode Result) : IControlValue<AsqResponse>
{
    public static string Oid => AdControlOids.Asq;

    public byte[]? EncodeValue() => Wire.EncodeSequence(Result.Write);

    public static AsqResponse DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(AsqResponse));
        return new AsqResponse(ResultCode.Read(ref contents));
    }
}

/// <summary><c>LDAP_SERVER_QUOTA_CONTROL_OID</c>: retrieves the quota of another security principal.</summary>
/// <param name="QuerySid">The binary SID of the principal.</param>
public sealed record Quota(byte[] QuerySid) : IControlValue<Quota>
{
    public static string Oid => AdControlOids.Quota;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d => d.WriteOctetString(BerTag.OctetString, QuerySid));

    public static Quota DecodeValue(byte[]? value) =>
        new(Wire.Sequence(value, nameof(Quota)).ReadOctetString(BerTag.OctetString).ToArray());
}

/// <summary>
/// <c>LDAP_SERVER_DN_INPUT_OID</c>: the DN of a principal, used to read <c>msDS-IsUserCachableAtRodc</c>.
/// </summary>
public sealed record DnInput(string InputDn) : IControlValue<DnInput>
{
    public static string Oid => AdControlOids.DnInput;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d => d.WriteString(BerTag.OctetString, InputDn));

    public static DnInput DecodeValue(byte[]? value) =>
        new(Wire.Sequence(value, nameof(DnInput)).ReadString(BerTag.OctetString));
}

/// <summary>
/// <c>LDAP_SERVER_POLICY_HINTS_OID</c>: with <see cref="Enforce"/>, a password set enforces the history and age
/// policies.
/// </summary>
public sealed record PolicyHints(uint Flags) : IControlValue<PolicyHints>
{
    /// <summary>Enforces the password history and age policies.</summary>
    public const uint Enforce = 0x1;

    public static string Oid => AdControlOids.PolicyHints;

    public byte[]? EncodeValue() => AdWire.EncodeFlags(Flags);

    public static PolicyHints DecodeValue(byte[]? value) => new(AdWire.DecodeFlags(value, nameof(PolicyHints)));
}

/// <summary>
/// <c>LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID</c>: <see cref="PolicyHints"/> for DCs without the newer OID.
/// </summary>
public sealed record PolicyHintsDeprecated(uint Flags) : IControlValue<PolicyHintsDeprecated>
{
    public static string Oid => AdControlOids.PolicyHintsDeprecated;

    public byte[]? EncodeValue() => AdWire.EncodeFlags(Flags);

    public static PolicyHintsDeprecated DecodeValue(byte[]? value) =>
        new(AdWire.DecodeFlags(value, nameof(PolicyHintsDeprecated)));
}

/// <summary>One statistic of <see cref="UpdateStatsResponse"/>.</summary>
public sealed record UpdateStat(string StatId, byte[] StatValue);

/// <summary>
/// <c>LDAP_SERVER_UPDATE_STATS_OID</c>, as a response: <c>UpdateStatsResponseValue</c>.
/// </summary>
public sealed record UpdateStatsResponse(IReadOnlyList<UpdateStat> Stats) : IControlValue<UpdateStatsResponse>
{
    public static string Oid => AdControlOids.UpdateStats;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        foreach (var stat in Stats)
        {
            AdWire.WritePair(d, stat.StatId, stat.StatValue);
        }
    });

    public static UpdateStatsResponse DecodeValue(byte[]? value) => new(
        AdWire.ReadPairs(value, nameof(UpdateStatsResponse)).ConvertAll(p => new UpdateStat(p.Id, p.Value)));
}

/// <summary>
/// <c>LDAP_SERVER_TREE_DELETE_EX_OID</c>: a subtree delete of at most <paramref name="CountOfObjectsToDelete"/>
/// objects.
/// </summary>
public sealed record TreeDeleteEx(uint CountOfObjectsToDelete) : IControlValue<TreeDeleteEx>
{
    public static string Oid => AdControlOids.TreeDeleteEx;

    public byte[]? EncodeValue() =>
        Wire.EncodeSequence(d => d.WriteInteger(BerTag.Integer, CountOfObjectsToDelete));

    public static TreeDeleteEx DecodeValue(byte[]? value) =>
        new(Wire.Sequence(value, nameof(TreeDeleteEx)).ReadUInt32(BerTag.Integer, "countOfObjectsToDelete"));
}

/// <summary>One hint of <see cref="SearchHints"/>.</summary>
/// <param name="HintId">The OID of the hint.</param>
/// <param name="HintValue">Its value, in BER.</param>
public sealed record SearchHint(string HintId, byte[] HintValue)
{
    /// <summary>"Require Sort Index": sorts with an index over the attribute of the sort control.</summary>
    public static SearchHint RequireSortIndex(bool indexOnly) => new(
        AdControlOids.RequireSortIndexHint,
        Wire.EncodeSequence(d => d.WriteBoolean(BerTag.Boolean, indexOnly)));

    /// <summary>
    /// "Soft Size Limit": with a sort control, returns at most <paramref name="limit"/> entries.
    /// </summary>
    public static SearchHint SoftSizeLimit(uint limit) => new(
        AdControlOids.SoftSizeLimitHint,
        Wire.EncodeSequence(d => d.WriteInteger(BerTag.Integer, limit)));
}

/// <summary><c>LDAP_SERVER_SEARCH_HINTS_OID</c>: hints on how to run a search.</summary>
public sealed record SearchHints(params IReadOnlyList<SearchHint> Hints) : IControlValue<SearchHints>
{
    public static string Oid => AdControlOids.SearchHints;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        foreach (var hint in Hints)
        {
            AdWire.WritePair(d, hint.HintId, hint.HintValue);
        }
    });

    public static SearchHints DecodeValue(byte[]? value) =>
        new(AdWire.ReadPairs(value, nameof(SearchHints)).ConvertAll(p => new SearchHint(p.Id, p.Value)));
}

/// <summary>
/// <c>LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID</c>: a successful search returning fewer than <paramref name="Min"/> or more
/// than
/// <paramref name="Max"/> entries fails with <c>constraintViolation</c>.
/// </summary>
public sealed record ExpectedEntryCount(uint Min, uint Max) : IControlValue<ExpectedEntryCount>
{
    public static string Oid => AdControlOids.ExpectedEntryCount;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        d.WriteInteger(BerTag.Integer, Min);
        d.WriteInteger(BerTag.Integer, Max);
    });

    public static ExpectedEntryCount DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(ExpectedEntryCount));
        return new ExpectedEntryCount(
            contents.ReadUInt32(BerTag.Integer, "searchEntriesMin"),
            contents.ReadUInt32(BerTag.Integer, "searchEntriesMax"));
    }
}

/// <summary>
/// <c>LDAP_SERVER_SET_OWNER_OID</c>: the owner of an object being added. The value is the SDDL form of the SID as raw
/// UTF-8, not BER. MS-ADTS 3.1.1.3.4.1.34 describes a BER <c>OCTET STRING</c>, but Windows Server refuses that (and a
/// <c>SEQUENCE</c> around it) with <c>ERROR_INVALID_PARAMETER</c>, and applies the raw string: checked against a
/// Windows Server domain controller.
/// </summary>
/// <param name="Sid">SDDL SID string, such as <c>S-1-5-21-…-500</c>.</param>
public sealed record SetOwner(string Sid) : IControlValue<SetOwner>
{
    public static string Oid => AdControlOids.SetOwner;

    public byte[]? EncodeValue() => BerReader.StrictUtf8.GetBytes(Sid);

    public static SetOwner DecodeValue(byte[]? value) =>
        new(BerReader.DecodeUtf8(Wire.Required(value, nameof(SetOwner))));
}

/// <summary>
/// <c>LDAP_SERVER_SET_CORRELATION_ID_OID</c>: an identifier for troubleshooting, sent as the 16 raw bytes of the GUID.
/// </summary>
public sealed record SetCorrelationId(Guid Id) : IControlValue<SetCorrelationId>
{
    public static string Oid => AdControlOids.SetCorrelationId;

    public byte[]? EncodeValue() => Id.ToByteArray();

    public static SetCorrelationId DecodeValue(byte[]? value) =>
        Wire.Required(value, nameof(SetCorrelationId)) is { Length: 16 } id
            ? new SetCorrelationId(new Guid(id))
            : throw new LdapFormatException("SetCorrelationId: not 16 bytes");
}

/// <summary>
/// <c>LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID</c>: a modify DN that moves an object to another domain.
/// </summary>
/// <param name="DcName">FQDN of a DC of the target domain, sent as raw UTF-8 (not BER).</param>
public sealed record CrossDomainMoveTarget(string DcName) : IControlValue<CrossDomainMoveTarget>
{
    public static string Oid => AdControlOids.CrossDomainMoveTarget;

    public byte[]? EncodeValue() => BerReader.StrictUtf8.GetBytes(DcName);

    public static CrossDomainMoveTarget DecodeValue(byte[]? value) =>
        new(BerReader.DecodeUtf8(Wire.Required(value, nameof(CrossDomainMoveTarget))));
}

internal static class AdWire
{
    public static void WriteFlags(BerWriter destination, uint flags) =>
        destination.WriteInteger(BerTag.Integer, unchecked((int)flags));

    public static uint ReadFlags(ref BerReader source)
    {
        var value = source.ReadInteger(BerTag.Integer);
        return value is >= int.MinValue and <= uint.MaxValue
            ? unchecked((uint)value)
            : throw new LdapFormatException($"flags: {value} does not fit 32 bits");
    }

    public static byte[] EncodeFlags(uint flags) => Wire.EncodeSequence(d => WriteFlags(d, flags));

    public static uint DecodeFlags(byte[]? value, string context)
    {
        var contents = Wire.Sequence(value, context);
        return ReadFlags(ref contents);
    }

    public static void WritePair(BerWriter destination, string id, byte[] value)
    {
        using var pair = destination.WriteConstructed(BerTag.Sequence);
        destination.WriteString(BerTag.OctetString, id);
        destination.WriteOctetString(BerTag.OctetString, value);
    }

    public static List<(string Id, byte[] Value)> ReadPairs(byte[]? value, string context)
    {
        var contents = Wire.Sequence(value, context);
        var pairs = new List<(string, byte[])>();
        while (!contents.IsEmpty)
        {
            var pair = contents.ReadElement(BerTag.Sequence);
            pairs.Add((
                pair.ReadString(BerTag.OctetString),
                pair.ReadOctetString(BerTag.OctetString).ToArray()));
        }

        return pairs;
    }
}
