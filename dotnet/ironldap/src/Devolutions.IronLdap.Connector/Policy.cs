using System.Text;
using System.Text.Unicode;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Connector;

/// <summary>An operation a <see cref="Policy"/> may refuse.</summary>
/// <param name="Kind">The kind of operation.</param>
/// <param name="ExtendedOid">The OID of an extended operation.</param>
public readonly record struct LdapOperation(LdapOperationKind Kind, string? ExtendedOid = null)
{
    /// <summary>The extended operation named <paramref name="oid"/>.</summary>
    public static LdapOperation Extended(string oid) => new(LdapOperationKind.Extended, oid);

    public static implicit operator LdapOperation(LdapOperationKind kind) => new(kind);
}

/// <summary>The kinds of <see cref="LdapOperation"/>.</summary>
public enum LdapOperationKind
{
    Bind,
    Search,
    Modify,
    Add,
    Delete,
    ModifyDn,
    Compare,
    Extended,
}

/// <summary>
/// A ready-made <see cref="IMessageFilter"/> for a proxy: rules on operations, DN subtrees, attributes and controls.
/// The default allows everything.
/// </summary>
/// <remarks>
/// <para>
/// A request it refuses is answered with <c>insufficientAccessRights</c>, or <c>unavailableCriticalExtension</c> for a
/// critical control. What it hides is removed from the responses, and the rest goes unchanged. The rules reach inside
/// Active Directory's batch requests: every batched request must pass them as if sent alone, or the whole batch is
/// refused.
/// </para>
/// <para>
/// A policy sees only what the relay sees: once a bind sets up a SASL security layer, the messages pass the proxy
/// encrypted. A proxy that enforces rules must refuse that traffic (<see cref="RelayOptions.AllowSaslLayer"/> false),
/// or end the binds itself.
/// </para>
/// </remarks>
public sealed record Policy : IMessageFilter
{
    private const string PreReadOid = "1.3.6.1.1.13.1";
    private const string PostReadOid = "1.3.6.1.1.13.2";
    private const string MatchedValuesOid = "1.2.826.0.1.3344810.2.3";

    /// <summary>The types of the RDNs that make a value count as a DN.</summary>
    private static readonly HashSet<string> NamingAttributes =
        ["cn", "ou", "dc", "o", "c", "l", "st", "street", "uid"];

    /// <summary>
    /// Active Directory's replication metadata of link values: constructed attributes that list the values of every
    /// link of the entry with the DNs they name, as XML or, with <c>;binary</c>, a structure (MS-ADTS 3.1.1.4.5.13).
    /// </summary>
    private static readonly HashSet<string> LinkMetadata =
        new(StringComparer.OrdinalIgnoreCase) { "msDS-ReplValueMetaData", "msDS-ReplValueMetaDataExt" };

    /// <summary>The extended operations that name no entry, or whose entries the policy checks.</summary>
    private static readonly HashSet<string> PlacedExtendedOperations =
    [
        ExtendedOids.StartTls,
        ExtendedOids.WhoAmI,
        ExtendedOids.Cancel,
        ExtendedOids.FastBind,
        ExtendedOids.BatchRequest,
        ExtendedOids.TtlRefresh,
    ];

    /// <summary>
    /// The controls that test or return attributes the policy does not look for: assertion (RFC 4528), matched values
    /// (RFC 3876), pre-read and post-read (RFC 4527).
    /// </summary>
    internal static readonly IReadOnlyList<string> RevealingControls =
        [ControlOids.Assertion, MatchedValuesOid, PreReadOid, PostReadOid];

    /// <summary>
    /// Attributes of Active Directory that hold the same links seen from either end, or derived from them: hiding one
    /// hides the others, or a client would read from one what another hides.
    /// </summary>
    public static IReadOnlyList<IReadOnlyList<string>> LinkedAttributes { get; } =
    [
        [
            "member",
            "memberOf",
            "msds-memberTransitive",
            "msds-memberOfTransitive",
            "tokenGroups",
            "tokenGroupsGlobalAndUniversal",
            "tokenGroupsNoGCAcceptable",
            "msds-tokenGroupNames",
            "msds-tokenGroupNamesGlobalAndUniversal",
            "msds-tokenGroupNamesNoGCAcceptable",
        ],
        ["manager", "directReports"],
        ["managedBy", "managedObjects"],
    ];

    /// <summary>
    /// Refuses adds, modifies, deletes, renames and every extended operation but StartTLS and "Who am I?".
    /// </summary>
    public bool ReadOnly { get; init; }

    public IReadOnlyList<LdapOperation> DeniedOperations { get; init; } = [];

    /// <summary>
    /// When not empty, the entries that requests may name, with their subtrees. A search must have its base there (or
    /// read the rootDSE); entries elsewhere are removed from the results, and so are values, matched DNs and referrals
    /// that name them. A DN the proxy cannot place (<c>&lt;GUID=…&gt;</c>, <c>&lt;SID=…&gt;</c>, also before a DN) is
    /// refused, and so is an extended operation the policy does not know.
    /// </summary>
    public IReadOnlyList<string> Subtrees { get; init; } = [];

    /// <summary>
    /// Attributes hidden from the client, with those that hold the same links (<see cref="LinkedAttributes"/>): removed
    /// from entries, and refused in requests. While some are hidden, requests may not name attributes in ways the proxy
    /// cannot tell apart from them (<see cref="Conceals"/>), nor carry the assertion, matched values, pre-read or
    /// post-read controls.
    /// </summary>
    public IReadOnlyList<string> HiddenAttributes { get; init; } = [];

    /// <summary>
    /// Controls refused, by OID: a request with one of them critical is refused, one that is not critical is removed.
    /// </summary>
    public IReadOnlyList<string> DeniedControls { get; init; } = [];

    /// <summary>Whether the policy has no rules, and lets everything through.</summary>
    public bool IsEmpty =>
        !ReadOnly
        && DeniedOperations.Count == 0
        && Subtrees.Count == 0
        && HiddenAttributes.Count == 0
        && DeniedControls.Count == 0;

    /// <inheritdoc/>
    public Verdict Filter(Direction direction, LdapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return direction == Direction.ClientToServer ? CheckRequest(message) : CheckResponse(message);
    }

    /// <summary>
    /// Whether a request may not name <paramref name="attribute"/>: a hidden one or, while some are hidden, one the
    /// proxy cannot tell apart from them. Active Directory takes an attribute by its OID (<c>2.5.4.20</c> or
    /// <c>OID.2.5.4.20</c>), <c>anr</c> matches whatever the schema marks for ambiguous name resolution, an extensible
    /// match without an attribute (named <c>""</c> here) matches every attribute, and <c>msDS-ReplValueMetaData</c>
    /// lists the values of every link.
    /// </summary>
    public bool Conceals(string attribute)
    {
        if (HiddenAttributes.Count == 0)
        {
            return false;
        }

        var name = WithoutOptions(attribute);
        var oid = name.StartsWith("oid.", StringComparison.OrdinalIgnoreCase) ? name[4..] : name;
        return name.Length == 0
            || IsHidden(name)
            || LinkMetadata.Contains(name)
            || name.Equals("anr", StringComparison.OrdinalIgnoreCase)
            || (oid.Length > 0 && char.IsAsciiDigit(oid[0]));
    }

    /// <summary>
    /// Whether <paramref name="attribute"/>, with or without options such as <c>;range=0-1499</c>, is one of
    /// <see cref="HiddenAttributes"/>, or holds the same links as one of them.
    /// </summary>
    public bool IsHidden(string attribute)
    {
        var name = WithoutOptions(attribute);
        return HiddenAttributes.Any(hidden =>
            hidden.Equals(name, StringComparison.OrdinalIgnoreCase)
            || LinkedAttributes.Any(group =>
                group.Contains(hidden, StringComparer.OrdinalIgnoreCase)
                && group.Contains(name, StringComparer.OrdinalIgnoreCase)));
    }

    /// <summary>Whether <paramref name="dn"/> is one of <see cref="Subtrees"/> or below one.</summary>
    public bool IsInSubtrees(string dn)
    {
        // An extended DN, as entries carry it: its last part is the DN.
        dn = DistinguishedName.WithoutExtension(dn);

        // RDN by RDN: a comma inside a value (`CN=a\,OU=Sales`) does not start a new one.
        if (dn.StartsWith('<') || DistinguishedName.Parse(dn) is not { } rdns)
        {
            return false;
        }

        return Subtrees.Any(subtree =>
            DistinguishedName.Parse(subtree) is { Count: > 0 } suffix
            && rdns.Count >= suffix.Count
            && rdns.Skip(rdns.Count - suffix.Count).SequenceEqual(suffix));
    }

    private static string WithoutOptions(string attribute) =>
        attribute.IndexOf(';') is >= 0 and var end ? attribute[..end] : attribute;

    private static Verdict.Deny Refused(string reason) =>
        new(new LdapResult(ResultCode.InsufficientAccessRights, reason));

    private Verdict CheckRequest(LdapMessage message)
    {
        var verdict = CheckSingleRequest(message);
        if (message.ProtocolOp is not ExtendedRequest { RequestName: ExtendedOids.BatchRequest } request
            || verdict is not Verdict.Rewrite && verdict != Verdict.Forward)
        {
            return verdict;
        }

        var outer = verdict is Verdict.Rewrite rewrite ? rewrite.Message : message;
        var changed = verdict is Verdict.Rewrite;
        IReadOnlyList<LdapMessage> batched;
        try
        {
            batched = request.DecodeBatch();
        }
        catch (LdapFormatException)
        {
            return Refused("the proxy cannot read this batch");
        }

        List<LdapMessage> messages = [];
        foreach (var inner in batched)
        {
            // A batch in a batch could hide its requests from the checks below.
            if (inner.ProtocolOp is ExtendedRequest)
            {
                return Refused("the proxy does not allow extended operations in a batch");
            }

            switch (CheckSingleRequest(inner))
            {
                case Verdict.Rewrite rewritten:
                    changed = true;
                    messages.Add(rewritten.Message);
                    break;
                case Verdict.Deny denied:
                    return denied;
                default:
                    messages.Add(inner);
                    break;
            }
        }

        return changed
            ? new Verdict.Rewrite(outer with { ProtocolOp = ExtendedRequest.Batch(messages) })
            : Verdict.Forward;
    }

    /// <summary>The verdict on one request, without looking into the requests a batch holds.</summary>
    private Verdict CheckSingleRequest(LdapMessage message)
    {
        LdapOperation operation;
        switch (message.ProtocolOp)
        {
            case BindRequest:
                operation = LdapOperationKind.Bind;
                break;
            case SearchRequest:
                operation = LdapOperationKind.Search;
                break;
            case ModifyRequest:
                operation = LdapOperationKind.Modify;
                break;
            case AddRequest:
                operation = LdapOperationKind.Add;
                break;
            case DelRequest:
                operation = LdapOperationKind.Delete;
                break;
            case ModifyDnRequest:
                operation = LdapOperationKind.ModifyDn;
                break;
            case CompareRequest:
                operation = LdapOperationKind.Compare;
                break;
            case ExtendedRequest extended:
                operation = LdapOperation.Extended(extended.RequestName);
                break;
            default:
                // Abandon and unbind requests.
                return Verdict.Forward;
        }

        if (DeniedOperations.Contains(operation))
        {
            return Refused("the proxy does not allow this operation");
        }

        var writes = operation.Kind switch
        {
            LdapOperationKind.Modify or LdapOperationKind.Add => true,
            LdapOperationKind.Delete or LdapOperationKind.ModifyDn => true,
            LdapOperationKind.Extended =>
                operation.ExtendedOid is not (ExtendedOids.StartTls or ExtendedOids.WhoAmI),
            _ => false,
        };
        if (ReadOnly && writes)
        {
            return Refused("the proxy is read-only");
        }

        List<string> dns = [];
        List<string> attributes = [];
        try
        {
            CollectNames(message, dns, attributes);
        }
        catch (LdapFormatException)
        {
            return Refused("the proxy cannot read this request or one of its controls");
        }

        if (Subtrees.Count > 0)
        {
            // A server goes by the `<GUID=...>` or `<SID=...>` before a DN, not by the DN.
            if (!dns.TrueForAll(dn => !dn.TrimStart().StartsWith('<') && IsInSubtrees(dn)))
            {
                return Refused("the proxy does not allow this part of the directory");
            }

            // An operation the policy does not know can name any entry: the Password Modify operation names a user.
            if (operation is { Kind: LdapOperationKind.Extended, ExtendedOid: { } oid }
                && !PlacedExtendedOperations.Contains(oid))
            {
                return Refused("the proxy cannot tell which part of the directory this operation reaches");
            }

            // Their answer is an entry in a response control, whose values the policy does not check.
            if (message.Controls.Any(c => c.ControlType is PreReadOid or PostReadOid))
            {
                return Refused("the proxy cannot check the entry that a control of this request returns");
            }
        }

        if (message.ProtocolOp is ModifyDnRequest rename && (Subtrees.Count > 0 || HiddenAttributes.Count > 0))
        {
            // A new RDN of several (`CN=a,OU=HR`) would name another place than the superior checked above, and its
            // attributes are written.
            if (DistinguishedName.Parse(rename.NewRdn) is not [var newRdn])
            {
                return Refused("the proxy cannot read the new name of this rename");
            }

            attributes.AddRange(newRdn.Split('+').Select(ava => ava.Split('=')[0]));
        }

        if (HiddenAttributes.Count > 0 && message.Controls.Any(c => RevealingControls.Contains(c.ControlType)))
        {
            return Refused("the proxy hides attributes that a control of this request can reveal");
        }

        if (attributes.Exists(Conceals))
        {
            return Refused("the proxy hides an attribute this request names");
        }

        if (message.Controls.Any(c => c.Criticality && DeniedControls.Contains(c.ControlType)))
        {
            return new Verdict.Deny(new LdapResult(
                ResultCode.UnavailableCriticalExtension,
                "the proxy does not allow a control of this request"));
        }

        var allowed = message.Controls.Where(c => !DeniedControls.Contains(c.ControlType)).ToArray();
        return allowed.Length == message.Controls.Count
            ? Verdict.Forward
            : new Verdict.Rewrite(message with { Controls = allowed });
    }

    /// <summary>The DNs a request names, and the attributes it reads or writes.</summary>
    private static void CollectNames(LdapMessage message, List<string> dns, List<string> attributes)
    {
        switch (message.ProtocolOp)
        {
            case SearchRequest search:
                // Not the rootDSE.
                if (search.BaseObject.Length > 0 || search.Scope != SearchScope.BaseObject)
                {
                    dns.Add(search.BaseObject);
                }

                CollectAttributes(search.Filter, attributes);
                break;
            case ModifyRequest modify:
                dns.Add(modify.Object);
                attributes.AddRange(modify.Changes.Select(c => c.Modification.AttributeType));
                break;
            case AddRequest add:
                dns.Add(add.Entry);
                attributes.AddRange(add.Attributes.Select(a => a.AttributeType));
                break;
            case DelRequest delete:
                dns.Add(delete.Entry);
                break;
            case ModifyDnRequest rename:
                dns.Add(rename.Entry);
                if (rename.NewSuperior is { } superior)
                {
                    dns.Add(superior);
                }

                break;
            case CompareRequest compare:
                dns.Add(compare.Entry);
                attributes.Add(compare.AttributeDescription);
                break;
            case ExtendedRequest { RequestName: ExtendedOids.TtlRefresh } refresh:
                dns.Add(refresh.DecodeTtlRefresh().EntryName);
                break;
        }

        // A sort (with a virtual list view, a sort on a hidden attribute finds its values), and an attribute scoped
        // query (which reads the entries a hidden DN-valued attribute names). Every one: which of two the server takes
        // is its business.
        foreach (var control in message.Controls)
        {
            if (control.ValueAs<SortRequest>() is { } sort)
            {
                attributes.AddRange(sort.Keys.Select(k => k.AttributeType));
            }

            if (control.ValueAs<Asq>() is { } asq)
            {
                attributes.Add(asq.SourceAttribute);
            }
        }
    }

    /// <summary>The attributes a filter tests.</summary>
    private static void CollectAttributes(Filter filter, List<string> attributes)
    {
        switch (filter)
        {
            case Filter.And and:
                foreach (var inner in and.Filters)
                {
                    CollectAttributes(inner, attributes);
                }

                break;
            case Filter.Or or:
                foreach (var inner in or.Filters)
                {
                    CollectAttributes(inner, attributes);
                }

                break;
            case Filter.Not not:
                CollectAttributes(not.Inner, attributes);
                break;
            case Filter.Comparison comparison:
                attributes.Add(comparison.Attribute);
                break;
            case Filter.Substrings substrings:
                attributes.Add(substrings.Attribute);
                break;
            case Filter.Present present:
                attributes.Add(present.Attribute);
                break;

            // Without an attribute, an extensible match tries every one.
            case Filter.ExtensibleMatch match:
                attributes.Add(match.Attribute ?? "");
                break;
            default:
                throw new InvalidOperationException("unknown filter");
        }
    }

    private Verdict CheckResponse(LdapMessage message) => message.ProtocolOp switch
    {
        SearchResultEntry entry => CheckEntry(message, entry),
        SearchResultReference reference => CheckReference(message, reference),
        ExtendedResponse { ResponseName: ExtendedOids.BatchRequest } batch => CheckBatchResponse(message, batch),

        // The name is optional (RFC 4511 section 4.12): only its value tells a batch response then.
        ExtendedResponse { ResponseName: null, ResponseValue: not null } unnamed when IsBatch(unnamed) =>
            CheckBatchResponse(message, unnamed),
        ResultResponse response => ScrubResult(message, response),
        _ => Verdict.Forward,
    };

    private Verdict CheckEntry(LdapMessage message, SearchResultEntry entry)
    {
        if (Subtrees.Count > 0 && entry.ObjectName.Length > 0 && !IsInSubtrees(entry.ObjectName))
        {
            return Verdict.Drop;
        }

        var changed = false;
        List<PartialAttribute> attributes = [];
        foreach (var attribute in entry.Attributes)
        {
            // A server may name an attribute as the request did, by OID: `Conceals` drops those too.
            var name = attribute.AttributeType;
            if (Conceals(name))
            {
                changed = true;
                continue;
            }

            var values = attribute.Values.Where(v => !NamesElsewhere(name, v)).ToArray();
            if (values.Length == attribute.Values.Count)
            {
                attributes.Add(attribute);
                continue;
            }

            // An attribute whose every value named an entry elsewhere goes too, but not a range that others follow:
            // without it, the client would stop there.
            changed = true;
            if (values.Length > 0 || (ValueRange.TryParseDescription(name, out _, out var range) && !range.IsLast))
            {
                attributes.Add(attribute with { Values = values });
            }
        }

        return changed
            ? new Verdict.Rewrite(message with { ProtocolOp = entry with { Attributes = attributes } })
            : Verdict.Forward;
    }

    /// <summary>
    /// Keeps the continuation references whose URL names a DN in the allowed subtrees; drops the message when none is
    /// left.
    /// </summary>
    private Verdict CheckReference(LdapMessage message, SearchResultReference reference)
    {
        if (Subtrees.Count == 0)
        {
            return Verdict.Forward;
        }

        var kept = reference.Uris.Where(IsUrlInSubtrees).ToArray();
        if (kept.Length == reference.Uris.Count)
        {
            return Verdict.Forward;
        }

        return kept.Length == 0
            ? Verdict.Drop
            : new Verdict.Rewrite(message with { ProtocolOp = new SearchResultReference(kept) });
    }

    /// <summary>
    /// Removes from a result the DNs outside the allowed subtrees: the matched DN of an error (which Active Directory
    /// repeats in its diagnostic message, after <c>best match of:</c>), and the URLs of a referral. A referral with no
    /// URL left becomes <c>insufficientAccessRights</c>.
    /// </summary>
    private Verdict ScrubResult(LdapMessage message, ResultResponse response)
    {
        if (Subtrees.Count == 0)
        {
            return Verdict.Forward;
        }

        var result = response.Result;
        if (result.MatchedDn.Length > 0 && !IsInSubtrees(result.MatchedDn))
        {
            var diagnostic = result.DiagnosticMessage;
            if (diagnostic.IndexOf("best match of", StringComparison.OrdinalIgnoreCase) is >= 0 and var start)
            {
                diagnostic = diagnostic[..start].TrimEnd(',', ' ', '\n', '\t');
            }

            result = result with
            {
                MatchedDn = "",
                DiagnosticMessage = diagnostic.Replace(result.MatchedDn, "", StringComparison.Ordinal),
            };
        }

        if (result.Referral is { } urls)
        {
            var kept = urls.Where(IsUrlInSubtrees).ToArray();
            if (kept.Length != urls.Count)
            {
                result = kept.Length > 0
                    ? result with { Referral = kept }
                    : new LdapResult(
                        ResultCode.InsufficientAccessRights,
                        "the proxy does not allow this part of the directory");
            }
        }

        return ReferenceEquals(result, response.Result)
            ? Verdict.Forward
            : new Verdict.Rewrite(message with { ProtocolOp = response with { Result = result } });
    }

    /// <summary>
    /// Whether a value of <paramref name="attribute"/> in a response is a DN outside the subtrees. Active Directory
    /// does not say which attributes hold DNs, so a value counts as one when it reads as a DN of at least two RDNs
    /// whose types are all naming attributes, in any of the forms of <see cref="DistinguishedName.InValue"/>. Link
    /// metadata counts whole: it names the other end of every link. <c>objectCategory</c> is spared: it names a class
    /// in the schema, which every client may read.
    /// </summary>
    private bool NamesElsewhere(string attribute, byte[] value)
    {
        if (Subtrees.Count == 0 || attribute.Equals("objectCategory", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (LinkMetadata.Contains(WithoutOptions(attribute)))
        {
            return true;
        }

        if (!Utf8.IsValid(value))
        {
            return false;
        }

        var dn = DistinguishedName.InValue(Encoding.UTF8.GetString(value));
        return DistinguishedName.Parse(dn) is { Count: >= 2 } rdns
            && rdns.TrueForAll(rdn =>
                rdn.IndexOf('=') is >= 0 and var end && NamingAttributes.Contains(rdn[..end].Trim()))
            && !IsInSubtrees(dn);
    }

    private static bool IsBatch(ExtendedResponse response)
    {
        try
        {
            return BatchResponse.Decode(response).Messages.Count > 0;
        }
        catch (LdapFormatException)
        {
            return false;
        }
    }

    private bool IsUrlInSubtrees(string url)
    {
        try
        {
            return IsInSubtrees(LdapUrl.Parse(url).Dn);
        }
        catch (LdapUrlException)
        {
            return false;
        }
    }

    /// <summary>
    /// Filters the entries of a batch response as those of a search. One the proxy cannot read is replaced by an error,
    /// so that nothing passes unfiltered.
    /// </summary>
    private Verdict CheckBatchResponse(LdapMessage message, ExtendedResponse response)
    {
        if (response.ResponseValue is null)
        {
            return ScrubResult(message, response);
        }

        var unreadable = new Verdict.Deny(new LdapResult(
            ResultCode.OperationsError,
            "the proxy cannot read this batch response"));
        IReadOnlyList<LdapMessage> batched;
        try
        {
            batched = BatchResponse.Decode(response).Messages;
        }
        catch (LdapFormatException)
        {
            return unreadable;
        }

        var changed = false;
        List<LdapMessage> messages = [];
        foreach (var inner in batched)
        {
            // A batch response holds no batch response.
            if (inner.ProtocolOp is ExtendedResponse)
            {
                return unreadable;
            }

            var verdict = CheckResponse(inner);
            changed |= verdict != Verdict.Forward;
            if (verdict == Verdict.Forward)
            {
                messages.Add(inner);
            }
            else if (verdict is Verdict.Rewrite rewrite)
            {
                messages.Add(rewrite.Message);
            }
        }

        // The result of the batch itself may name a DN too.
        var filtered = changed ? response with { ResponseValue = new BatchResponse(messages).EncodeValue() } : response;
        var rewritten = message with { ProtocolOp = filtered };
        var scrubbed = ScrubResult(rewritten, filtered);
        return scrubbed == Verdict.Forward && changed ? new Verdict.Rewrite(rewritten) : scrubbed;
    }
}
