namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// <c>PartialAttribute</c>: an attribute description, such as <c>cn</c> or <c>member;range=0-1499</c>, and its values
/// in wire order. An <c>Attribute</c>, of an add request, has at least one value.
/// </summary>
public sealed record PartialAttribute(string AttributeType, IReadOnlyList<byte[]> Values)
{
    public PartialAttribute(string attributeType, params string[] values)
        : this(attributeType, Array.ConvertAll(values, BerReader.StrictUtf8.GetBytes))
    {
    }

    /// <summary>The values that are UTF-8 text, skipping the others.</summary>
    public IEnumerable<string> StringValues =>
        Values.Where(v => System.Text.Unicode.Utf8.IsValid(v)).Select(v => BerReader.DecodeUtf8(v));

    /// <summary>The first value, if any.</summary>
    public byte[]? FirstValue => Values.Count == 0 ? null : Values[0];

    /// <summary>Whether the description is <paramref name="name"/>, compared case-insensitively.</summary>
    public bool Is(string name) => string.Equals(AttributeType, name, StringComparison.OrdinalIgnoreCase);

    internal void Encode(BerWriter destination)
    {
        using var attribute = destination.WriteConstructed(BerTag.Sequence);
        destination.WriteString(BerTag.OctetString, AttributeType);
        using var set = destination.WriteConstructed(BerTag.Set);
        foreach (var value in Values)
        {
            destination.WriteOctetString(BerTag.OctetString, value);
        }
    }

    internal static PartialAttribute Decode(ref BerReader source)
    {
        var contents = source.ReadElement(BerTag.Sequence);
        var type = contents.ReadString(BerTag.OctetString);
        var set = contents.ReadElement(BerTag.Set);
        var values = new List<byte[]>();
        while (!set.IsEmpty)
        {
            values.Add(set.ReadOctetString(BerTag.OctetString).ToArray());
        }

        return new PartialAttribute(type, values);
    }

    internal static void EncodeList(BerWriter destination, IReadOnlyList<PartialAttribute> attributes)
    {
        using var list = destination.WriteConstructed(BerTag.Sequence);
        foreach (var attribute in attributes)
        {
            attribute.Encode(destination);
        }
    }

    internal static List<PartialAttribute> DecodeList(ref BerReader source)
    {
        var contents = source.ReadElement(BerTag.Sequence);
        var attributes = new List<PartialAttribute>();
        while (!contents.IsEmpty)
        {
            attributes.Add(Decode(ref contents));
        }

        return attributes;
    }
}

/// <summary><c>AuthenticationChoice</c> of a bind request.</summary>
public abstract record BindAuthentication
{
    private protected BindAuthentication()
    {
    }

    /// <summary><c>simple [0]</c>: a password; empty for an anonymous or unauthenticated bind.</summary>
    public sealed record Simple(byte[] Password) : BindAuthentication
    {
        public override string ToString() => $"Simple(<{Password.Length} bytes>)";
    }

    /// <summary><c>sasl [3]</c>: a mechanism, such as <c>GSS-SPNEGO</c>, <c>GSSAPI</c> or <c>EXTERNAL</c>.</summary>
    public sealed record Sasl(string Mechanism, byte[]? Credentials) : BindAuthentication;

    /// <summary>
    /// <c>sicilyPackageDiscovery [9]</c> (MS-ADTS 5.1.1.1.3): asks which Sicily packages the DC supports.
    /// </summary>
    public sealed record SicilyPackageDiscovery(byte[] Value) : BindAuthentication;

    /// <summary><c>sicilyNegotiate [10]</c>: the NTLM NEGOTIATE message of a Sicily bind.</summary>
    public sealed record SicilyNegotiate(byte[] Token) : BindAuthentication;

    /// <summary><c>sicilyResponse [11]</c>: the NTLM AUTHENTICATE message of a Sicily bind.</summary>
    public sealed record SicilyResponse(byte[] Token) : BindAuthentication;
}

/// <summary><c>BindRequest [APPLICATION 0]</c>.</summary>
/// <param name="BindName">
/// The DN (or, for Active Directory, UPN or <c>DOMAIN\user</c>) to bind as; empty for SASL.
/// </param>
/// <param name="Authentication">How.</param>
public sealed record BindRequest(string BindName, BindAuthentication Authentication) : ProtocolOp
{
    /// <summary>3, from 1 to 127.</summary>
    public int Version { get; init; } = 3;

    public override BerTag Tag => BerTag.Application(0, true);

    public override string Name => "BindRequest";

    public static BindRequest Simple(string name, string password) =>
        new(name, new BindAuthentication.Simple(BerReader.StrictUtf8.GetBytes(password)));

    public static BindRequest Anonymous() => Simple("", "");

    public static BindRequest Sasl(string mechanism, byte[]? credentials) =>
        new("", new BindAuthentication.Sasl(mechanism, credentials));

    internal override void EncodeContents(BerWriter destination)
    {
        if (Version is < 1 or > 127)
        {
            throw new ArgumentException($"bind version {Version} is outside 1..127");
        }

        destination.WriteInteger(BerTag.Integer, Version);
        destination.WriteString(BerTag.OctetString, BindName);
        switch (Authentication)
        {
            case BindAuthentication.Simple simple:
                destination.WriteOctetString(BerTag.Context(0, false), simple.Password);
                break;
            case BindAuthentication.Sasl sasl:
                using (destination.WriteConstructed(BerTag.Context(3, true)))
                {
                    destination.WriteString(BerTag.OctetString, sasl.Mechanism);
                    if (sasl.Credentials is not null)
                    {
                        destination.WriteOctetString(BerTag.OctetString, sasl.Credentials);
                    }
                }

                break;
            case BindAuthentication.SicilyPackageDiscovery discovery:
                destination.WriteOctetString(BerTag.Context(9, false), discovery.Value);
                break;
            case BindAuthentication.SicilyNegotiate negotiate:
                destination.WriteOctetString(BerTag.Context(10, false), negotiate.Token);
                break;
            case BindAuthentication.SicilyResponse response:
                destination.WriteOctetString(BerTag.Context(11, false), response.Token);
                break;
            default:
                throw new ArgumentException("a bind request needs an authentication choice");
        }
    }

    internal static BindRequest DecodeContents(ref BerReader source)
    {
        var version = source.ReadInteger(BerTag.Integer);
        if (version is < 1 or > 127)
        {
            throw new LdapFormatException($"bind version {version} is outside 1..127");
        }

        var name = source.ReadString(BerTag.OctetString);
        var choice = source.ReadElement(out var tag);
        BindAuthentication authentication = (tag.Class, tag.IsConstructed, tag.Number) switch
        {
            (BerTagClass.ContextSpecific, false, 0) =>
                new BindAuthentication.Simple(choice.ReadRemaining().ToArray()),
            (BerTagClass.ContextSpecific, true, 3) => new BindAuthentication.Sasl(
                choice.ReadString(BerTag.OctetString),
                Wire.ReadOptionalBytes(ref choice, BerTag.OctetString)),
            (BerTagClass.ContextSpecific, false, 9) =>
                new BindAuthentication.SicilyPackageDiscovery(choice.ReadRemaining().ToArray()),
            (BerTagClass.ContextSpecific, false, 10) =>
                new BindAuthentication.SicilyNegotiate(choice.ReadRemaining().ToArray()),
            (BerTagClass.ContextSpecific, false, 11) =>
                new BindAuthentication.SicilyResponse(choice.ReadRemaining().ToArray()),
            _ => throw new LdapFormatException($"unknown authentication choice {tag}"),
        };
        return new BindRequest(name, authentication) { Version = (int)version };
    }
}

/// <summary>
/// <c>BindResponse [APPLICATION 1]</c>. A Sicily response (MS-ADTS 5.1.1.1.3) carries its <c>serverCreds</c> (binary,
/// such as the NTLM CHALLENGE) where <c>matchedDN</c> is. Decoding keeps a <c>matchedDN</c> that is not UTF-8 in
/// <see cref="ServerSaslCreds"/>, which Sicily responses do not use; <see cref="SicilyServerCreds"/> returns them in
/// either case.
/// </summary>
/// <param name="Result">The outcome.</param>
/// <param name="ServerSaslCreds">
/// <c>serverSaslCreds [7]</c>: the server's SASL token (or the Sicily challenge).
/// </param>
public sealed record BindResponse(LdapResult Result, byte[]? ServerSaslCreds = null) : ResultResponse(Result)
{
    internal static readonly BerTag ResponseTag = BerTag.Application(1, true);
    private static readonly BerTag SaslCredsTag = BerTag.Context(7, false);

    public override BerTag Tag => ResponseTag;

    public override string Name => "BindResponse";

    /// <summary>The <c>serverCreds</c> of a Sicily response: the bytes of the <c>matchedDN</c> element.</summary>
    public byte[] SicilyServerCreds => ServerSaslCreds ?? BerReader.StrictUtf8.GetBytes(Result.MatchedDn);

    internal override void EncodeContents(BerWriter destination)
    {
        Result.EncodeComponents(destination);
        if (ServerSaslCreds is not null)
        {
            destination.WriteOctetString(SaslCredsTag, ServerSaslCreds);
        }
    }

    internal static BindResponse DecodeContents(ref BerReader source)
    {
        var result = LdapResult.DecodeComponents(ref source, out var binary);
        return new BindResponse(result, Wire.ReadOptionalBytes(ref source, SaslCredsTag) ?? binary);
    }
}

/// <summary><c>scope</c> of a search request.</summary>
public enum SearchScope
{
    /// <summary>The base entry only.</summary>
    BaseObject,

    /// <summary>The immediate children of the base.</summary>
    SingleLevel,

    /// <summary>The base and all its descendants.</summary>
    WholeSubtree,

    /// <summary>The descendants, without the base (draft-sermersheim-ldap-subordinate-scope).</summary>
    SubordinateSubtree,
}

/// <summary><c>derefAliases</c> of a search request.</summary>
public enum DerefAliases
{
    NeverDerefAliases,
    DerefInSearching,
    DerefFindingBaseObj,
    DerefAlways,
}

/// <summary><c>SearchRequest [APPLICATION 3]</c>.</summary>
/// <param name="BaseObject">Empty for the rootDSE.</param>
/// <param name="Scope">The entries to consider.</param>
/// <param name="Filter">The condition they must meet.</param>
public sealed record SearchRequest(string BaseObject, SearchScope Scope, Filter Filter) : ProtocolOp
{
    public SearchRequest(string baseObject, SearchScope scope, Filter filter, params string[] attributes)
        : this(baseObject, scope, filter)
    {
        Attributes = attributes;
    }

    public DerefAliases DerefAliases { get; init; }

    /// <summary>0 for no client-requested limit.</summary>
    public int SizeLimit { get; init; }

    /// <summary>In seconds; 0 for no client-requested limit.</summary>
    public int TimeLimit { get; init; }

    /// <summary>Returns attribute descriptions without values.</summary>
    public bool TypesOnly { get; init; }

    /// <summary>
    /// Empty (or <c>*</c>) for all user attributes, <c>+</c> for operational ones, <c>1.1</c> for none.
    /// </summary>
    public IReadOnlyList<string> Attributes { get; init; } = [];

    public override BerTag Tag => BerTag.Application(3, true);

    public override string Name => "SearchRequest";

    /// <summary>A base search of the rootDSE.</summary>
    public static SearchRequest RootDse(params string[] attributes) =>
        new("", SearchScope.BaseObject, Filter.MatchAll, attributes);

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, BaseObject);
        destination.WriteInteger(BerTag.Enumerated, (int)Scope);
        destination.WriteInteger(BerTag.Enumerated, (int)DerefAliases);
        destination.WriteMaxInt(SizeLimit, "sizeLimit");
        destination.WriteMaxInt(TimeLimit, "timeLimit");
        destination.WriteBoolean(BerTag.Boolean, TypesOnly);
        Filter.Encode(destination);
        using var attributes = destination.WriteConstructed(BerTag.Sequence);
        Wire.WriteStrings(destination, Attributes);
    }

    internal static SearchRequest DecodeContents(ref BerReader source)
    {
        var baseObject = source.ReadString(BerTag.OctetString);
        var scope = (SearchScope)Wire.ReadEnum(ref source, 3, "scope");
        var derefAliases = (DerefAliases)Wire.ReadEnum(ref source, 3, "derefAliases");
        var sizeLimit = Wire.ReadMaxInt(ref source, "sizeLimit");
        var timeLimit = Wire.ReadMaxInt(ref source, "timeLimit");
        var typesOnly = source.ReadBoolean(BerTag.Boolean);
        var filter = Filter.Decode(ref source);
        var attributes = source.ReadElement(BerTag.Sequence);
        return new SearchRequest(baseObject, scope, filter)
        {
            DerefAliases = derefAliases,
            SizeLimit = sizeLimit,
            TimeLimit = timeLimit,
            TypesOnly = typesOnly,
            Attributes = Wire.ReadStrings(ref attributes),
        };
    }
}

/// <summary><c>SearchResultEntry [APPLICATION 4]</c>.</summary>
public sealed record SearchResultEntry(string ObjectName, IReadOnlyList<PartialAttribute> Attributes) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(4, true);

    public override string Name => "SearchResultEntry";

    /// <summary>The attribute whose description is <paramref name="name"/>, compared case-insensitively.</summary>
    public PartialAttribute? Attribute(string name) => Attributes.FirstOrDefault(a => a.Is(name));

    /// <summary>The first value of an attribute, as text; null without one.</summary>
    public string? FirstText(string name) => Attribute(name)?.StringValues.FirstOrDefault();

    /// <summary>
    /// The values of <paramref name="attribute"/> in this entry and their range: a ranged description
    /// (<c>member;range=0-1499</c>), or the plain one, which holds every value (0 to the end). The ranged one wins when
    /// both are there: the plain one is then empty.
    /// </summary>
    public (PartialAttribute Attribute, ValueRange Range)? RangedAttribute(string attribute)
    {
        foreach (var candidate in Attributes)
        {
            if (ValueRange.TryParseDescription(candidate.AttributeType, out var name, out var range)
                && name.Equals(attribute, StringComparison.OrdinalIgnoreCase))
            {
                return (candidate, range);
            }
        }

        return Attribute(attribute) is { } plain ? (plain, ValueRange.From(0)) : null;
    }

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, ObjectName);
        PartialAttribute.EncodeList(destination, Attributes);
    }

    internal static SearchResultEntry DecodeContents(ref BerReader source) =>
        new(source.ReadString(BerTag.OctetString), PartialAttribute.DecodeList(ref source));
}

/// <summary><c>SearchResultReference [APPLICATION 19]</c>: continuation references (LDAP URLs).</summary>
public sealed record SearchResultReference(IReadOnlyList<string> Uris) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(19, true);

    public override string Name => "SearchResultReference";

    internal override void EncodeContents(BerWriter destination) => Wire.WriteStrings(destination, Uris);
}

/// <summary><c>operation</c> of a modify change.</summary>
public enum ModifyOperation
{
    Add,
    Delete,
    Replace,

    /// <summary>RFC 4525.</summary>
    Increment,
}

/// <summary>
/// One change of a modify request. A new password is not text: use <see cref="ModifyRequest.ResetPassword"/>.
/// </summary>
public sealed record Change(ModifyOperation Operation, PartialAttribute Modification)
{
    public static Change Add(string attribute, params string[] values) =>
        new(ModifyOperation.Add, new PartialAttribute(attribute, values));

    /// <summary>Adds a value that is not text.</summary>
    public static Change Add(string attribute, byte[] value) =>
        new(ModifyOperation.Add, new PartialAttribute(attribute, [value]));

    /// <summary>Deletes values, or the whole attribute when none is given.</summary>
    public static Change Delete(string attribute, params string[] values) =>
        new(ModifyOperation.Delete, new PartialAttribute(attribute, values));

    /// <summary>Deletes a value that is not text.</summary>
    public static Change Delete(string attribute, byte[] value) =>
        new(ModifyOperation.Delete, new PartialAttribute(attribute, [value]));

    /// <summary>Replaces every value; with none, removes the attribute if it is there.</summary>
    public static Change Replace(string attribute, params string[] values) =>
        new(ModifyOperation.Replace, new PartialAttribute(attribute, values));

    /// <summary>Replaces every value with one that is not text.</summary>
    public static Change Replace(string attribute, byte[] value) =>
        new(ModifyOperation.Replace, new PartialAttribute(attribute, [value]));
}

/// <summary><c>ModifyRequest [APPLICATION 6]</c>.</summary>
public sealed record ModifyRequest(string Object, IReadOnlyList<Change> Changes) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(6, true);

    public override string Name => "ModifyRequest";

    /// <summary>
    /// A password change (MS-ADTS 3.1.1.3.1.5.1): deletes the old <c>unicodePwd</c> value and adds the new one. Any
    /// user may change their own password this way, knowing the old one.
    /// </summary>
    public static ModifyRequest ChangePassword(string entry, string oldPassword, string newPassword) => new(
        entry,
        [
            new Change(ModifyOperation.Delete, Password(oldPassword)),
            new Change(ModifyOperation.Add, Password(newPassword)),
        ]);

    /// <summary>
    /// A password reset (MS-ADTS 3.1.1.3.1.5.1): replaces <c>unicodePwd</c>, which needs the "Reset Password" right on
    /// the object.
    /// </summary>
    public static ModifyRequest ResetPassword(string entry, string newPassword) =>
        new(entry, [new Change(ModifyOperation.Replace, Password(newPassword))]);

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, Object);
        using var changes = destination.WriteConstructed(BerTag.Sequence);
        foreach (var change in Changes)
        {
            using var sequence = destination.WriteConstructed(BerTag.Sequence);
            destination.WriteInteger(BerTag.Enumerated, (int)change.Operation);
            change.Modification.Encode(destination);
        }
    }

    internal static ModifyRequest DecodeContents(ref BerReader source)
    {
        var entry = source.ReadString(BerTag.OctetString);
        var list = source.ReadElement(BerTag.Sequence);
        var changes = new List<Change>();
        while (!list.IsEmpty)
        {
            var change = list.ReadElement(BerTag.Sequence);
            changes.Add(new Change(
                (ModifyOperation)Wire.ReadEnum(ref change, 3, "operation"),
                PartialAttribute.Decode(ref change)));
        }

        return new ModifyRequest(entry, changes);
    }

    private static PartialAttribute Password(string password) =>
        new(ActiveDirectory.UnicodePwd, new[] { ActiveDirectory.EncodeUnicodePwd(password) });
}

/// <summary><c>AddRequest [APPLICATION 8]</c>.</summary>
public sealed record AddRequest(string Entry, IReadOnlyList<PartialAttribute> Attributes) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(8, true);

    public override string Name => "AddRequest";

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, Entry);
        PartialAttribute.EncodeList(destination, Attributes);
    }

    internal static AddRequest DecodeContents(ref BerReader source) =>
        new(source.ReadString(BerTag.OctetString), PartialAttribute.DecodeList(ref source));
}

/// <summary><c>DelRequest [APPLICATION 10]</c>: the DN of the entry to delete (a primitive element).</summary>
public sealed record DelRequest(string Entry) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(10, false);

    public override string Name => "DelRequest";

    internal override void EncodeContents(BerWriter destination) => destination.WriteString(Tag, Entry);
}

/// <summary><c>ModifyDNRequest [APPLICATION 12]</c>: renames or moves an entry.</summary>
/// <param name="Entry">The entry.</param>
/// <param name="NewRdn">Its new relative name.</param>
/// <param name="DeleteOldRdn">Removes the old RDN values from the entry.</param>
/// <param name="NewSuperior"><c>newSuperior [0]</c>: the new parent.</param>
public sealed record ModifyDnRequest(string Entry, string NewRdn, bool DeleteOldRdn, string? NewSuperior = null)
    : ProtocolOp
{
    private static readonly BerTag NewSuperiorTag = BerTag.Context(0, false);

    public override BerTag Tag => BerTag.Application(12, true);

    public override string Name => "ModifyDNRequest";

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, Entry);
        destination.WriteString(BerTag.OctetString, NewRdn);
        destination.WriteBoolean(BerTag.Boolean, DeleteOldRdn);
        if (NewSuperior is not null)
        {
            destination.WriteString(NewSuperiorTag, NewSuperior);
        }
    }

    internal static ModifyDnRequest DecodeContents(ref BerReader source) => new(
        source.ReadString(BerTag.OctetString),
        source.ReadString(BerTag.OctetString),
        source.ReadBoolean(BerTag.Boolean),
        Wire.ReadOptionalString(ref source, NewSuperiorTag));
}

/// <summary><c>CompareRequest [APPLICATION 14]</c>.</summary>
public sealed record CompareRequest(string Entry, string AttributeDescription, byte[] AssertionValue) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(14, true);

    public override string Name => "CompareRequest";

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(BerTag.OctetString, Entry);
        using var assertion = destination.WriteConstructed(BerTag.Sequence);
        destination.WriteString(BerTag.OctetString, AttributeDescription);
        destination.WriteOctetString(BerTag.OctetString, AssertionValue);
    }

    internal static CompareRequest DecodeContents(ref BerReader source)
    {
        var entry = source.ReadString(BerTag.OctetString);
        var assertion = source.ReadElement(BerTag.Sequence);
        return new CompareRequest(
            entry,
            assertion.ReadString(BerTag.OctetString),
            assertion.ReadOctetString(BerTag.OctetString).ToArray());
    }
}

/// <summary>
/// <c>AbandonRequest [APPLICATION 16]</c>: the message ID of the operation to abandon (a primitive element).
/// </summary>
public sealed record AbandonRequest(int MessageId) : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(16, false);

    public override string Name => "AbandonRequest";

    internal override void EncodeContents(BerWriter destination)
    {
        if (MessageId < 0)
        {
            throw new ArgumentException("the message ID to abandon is negative");
        }

        destination.WriteInteger(Tag, MessageId);
    }
}
