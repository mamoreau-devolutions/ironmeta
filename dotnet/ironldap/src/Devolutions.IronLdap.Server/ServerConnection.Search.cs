using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <content>Searches.</content>
internal sealed partial class ServerConnection
{
    private const string GuidAttribute = "objectGUID";
    private const string DescriptorAttribute = "nTSecurityDescriptor";

    /// <summary>A cookie of a paged search: the offset of the next page, then the fingerprint of the search.</summary>
    private const int PagedCookieLength = 12;

    /// <summary>The attributes whose values are DNs, as far as a server without a schema knows.</summary>
    private static readonly string[] DnAttributes =
    [
        "member", "memberOf", "manager", "directReports", "managedBy", "owner", "seeAlso", "distinguishedName",
    ];

    private List<LdapMessage> Search(int id, SearchRequest request, IReadOnlyList<Control> controls)
    {
        if (!MayRead)
        {
            throw NotBound();
        }

        if (controls.Any(c => c.Is<Notification>()))
        {
            StartWatch(id, request);
            return [];
        }

        if (controls.Find<DirSyncRequest>()?.Value is { } dirSync)
        {
            return DirSync(id, request, dirSync, false);
        }

        if (controls.Find<DirSyncExRequest>()?.Value is { } dirSyncEx)
        {
            return DirSync(id, request, dirSyncEx, true);
        }

        var paged = controls.Find<PagedResults>();
        if (paged is { HasMore: true, Cookie.Length: not PagedCookieLength })
        {
            // Not a cookie of this server. As on a domain controller, a control that is not critical is then ignored.
            if (controls.Any(c => c.Is<PagedResults>() && c.Criticality))
            {
                throw Failure(
                    ResultCode.UnavailableCriticalExtension,
                    "00000057: LdapErr: DSID-0C090E41, comment: Error processing control, data 0, v65f4");
            }

            paged = null;
        }

        var sort = controls.Find<SortRequest>();
        var vlv = controls.Find<VlvRequest>();
        var asq = controls.Find<Asq>();
        CheckAsq(request, asq);
        CheckView(vlv, sort, paged);
        var selection = _server.Access(directory => Select(directory, request, controls, sort, vlv, asq));

        // The controls that every response has: the sort's (RFC 2891) and the attribute scoped query's.
        List<Control> response = [];
        if (sort is not null)
        {
            response.Add(Control.Create(new SortResponse(ResultCode.Success)));
        }

        if (selection.AsqResult is { } asqResult)
        {
            response.Add(Control.Create(new AsqResponse(asqResult)));
        }

        if (selection.View is { } view)
        {
            response.Add(Control.Create(view));
            return Respond(id, selection.Entries, [], new LdapResult(view.Result), response);
        }

        return paged is null
            ? RespondAll(id, request, controls, selection, response)
            : RespondPage(id, request, paged, selection, response);
    }

    private static List<LdapMessage> Respond(
        int id,
        IEnumerable<SearchResultEntry> entries,
        IEnumerable<IReadOnlyList<string>> references,
        LdapResult result,
        IReadOnlyList<Control> controls) =>
    [
        .. entries.Select(entry => new LdapMessage(id, entry)),
        .. references.Select(uris => new LdapMessage(id, new SearchResultReference(uris))),
        new LdapMessage(id, new SearchResultDone(result), controls),
    ];

    /// <summary>
    /// As on a domain controller, an attribute scoped query that cannot run fails the search, critical or not, with the
    /// reason in its response control.
    /// </summary>
    private void CheckAsq(SearchRequest request, Asq? asq)
    {
        if (asq is null)
        {
            return;
        }

        var refusal = request.Scope != SearchScope.BaseObject
            ? ResultCode.UnwillingToPerform
            : _server.Access(directory => IsDnValued(directory[request.BaseObject], asq.SourceAttribute))
                ? ResultCode.Success
                : ResultCode.InvalidAttributeSyntax;
        if (!refusal.IsSuccess)
        {
            var result = new LdapResult(
                ResultCode.UnavailableCriticalExtension,
                $"attribute scoped query: {refusal}");
            throw new LdapResultException("search", result) { Controls = [Control.Create(new AsqResponse(refusal))] };
        }
    }

    /// <summary>
    /// Whether every value of an attribute is a DN or, without values, whether it is known to hold DNs. The search
    /// reports an entry that does not exist.
    /// </summary>
    private static bool IsDnValued(LdapEntry? entry, string attribute) => entry is null
        || (entry.Values(attribute) is { Count: > 0 } values
            ? values.All(v => DistinguishedName.Normalize(Encoding.UTF8.GetString(v)) is { Length: > 0 })
            : DnAttributes.Contains(attribute, StringComparer.OrdinalIgnoreCase));

    /// <summary>A virtual list view needs a sort, and is a way of paging of its own.</summary>
    private static void CheckView(VlvRequest? vlv, SortRequest? sort, PagedResults? paged)
    {
        if (vlv is null || (sort is not null && paged is null))
        {
            return;
        }

        var (code, message) = sort is null
            ? (ResultCode.SortControlMissing, "a virtual list view needs a sort")
            : (ResultCode.UnwillingToPerform, "a virtual list view and paged results do not combine");
        throw new LdapResultException("search", new LdapResult(code, message))
        {
            Controls = [Control.Create(new VlvResponse(0, 0, code, vlv.ContextId))],
        };
    }

    private List<LdapMessage> RespondAll(
        int id,
        SearchRequest request,
        IReadOnlyList<Control> controls,
        Selection selection,
        List<Control> response)
    {
        var limit = request.SizeLimit == 0 ? Options.SizeLimit : Math.Min(request.SizeLimit, Options.SizeLimit);
        var returned = Math.Min(selection.Entries.Count, limit);
        var result = LdapResult.Success;
        if (selection.Entries.Count > limit)
        {
            // A domain controller sends no message, and the references all the same.
            result = new LdapResult(ResultCode.SizeLimitExceeded);
        }
        else if (FindOrNull<ExpectedEntryCount>(controls) is { } expected
            && (returned < expected.Min || returned > expected.Max))
        {
            // The entries are sent all the same (MS-ADTS 3.1.1.3.4.1.33).
            result = new LdapResult(
                ResultCode.ConstraintViolation,
                $"{returned} entries, expected {expected.Min} to {expected.Max}");
        }

        return Respond(id, selection.Entries.Take(limit), selection.References, result, response);
    }

    /// <summary>
    /// A page. The cookie ties the next one to this search, as a domain controller's does, but not to its page size;
    /// the result is computed again for each page.
    /// </summary>
    private List<LdapMessage> RespondPage(
        int id,
        SearchRequest request,
        PagedResults paged,
        Selection selection,
        List<Control> response)
    {
        var fingerprint = Fingerprint(request);
        var offset = 0L;
        if (paged.HasMore)
        {
            if (!paged.Cookie.AsSpan(sizeof(uint)).SequenceEqual(fingerprint))
            {
                throw Failure(
                    ResultCode.UnavailableCriticalExtension,
                    "00002040: SvcErr: DSID-03140489, problem 5010 (UNAVAIL_EXTENSION), data 0\n");
            }

            offset = BinaryPrimitives.ReadUInt32BigEndian(paged.Cookie);
        }

        // A size of 0 ends the paged search.
        var total = selection.Entries.Count;
        var start = (int)Math.Min(offset, total);
        var end = paged.Size == 0
            ? total
            : (int)Math.Min((long)start + Math.Clamp(paged.Size, 1, Math.Max(1, Options.SizeLimit)), total);
        var isLast = end == total;
        byte[] cookie = [];
        if (!isLast)
        {
            cookie = new byte[PagedCookieLength];
            BinaryPrimitives.WriteInt32BigEndian(cookie, end);
            fingerprint.CopyTo(cookie, sizeof(uint));
        }

        response.Add(Control.Create(new PagedResults(total, cookie)));
        return Respond(
            id,
            paged.Size == 0 ? [] : selection.Entries.Take(start..end),
            isLast ? selection.References : [],
            LdapResult.Success,
            response);
    }

    private static byte[] Fingerprint(SearchRequest request)
    {
        var search = string.Join(
            '\0',
            [request.BaseObject, $"{request.Scope}", $"{request.Filter}", .. request.Attributes]);
        return SHA256.HashData(Encoding.UTF8.GetBytes(search.ToLowerInvariant()))[..(PagedCookieLength - sizeof(uint))];
    }

    /// <summary>
    /// The answer to an LDAP ping (MS-ADTS 6.3.3.2). The filter is no filter here: its items are the arguments. Without
    /// the attribute, when they do not suit the server (section 6.3.3.3).
    /// </summary>
    private static SearchResultEntry Ping(NetlogonResponse response, Filter filter)
    {
        var items = filter is Filter.And { Filters: var filters }
            ? filters.OfType<Filter.EqualityMatch>().ToList() : [];
        byte[]? Argument(string name) =>
            items.Find(item => item.Attribute.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;

        // Only the kind of response of NETLOGON_NT_VERSION_5EX.
        var isKnown = Argument("NtVer") is [var version, ..] && (version & 4) != 0;
        var isServed = Argument("DnsDomain") is not { } domain
            || Encoding.UTF8.GetString(domain).Equals(response.DnsDomainName, StringComparison.OrdinalIgnoreCase);
        return new SearchResultEntry(
            "",
            isKnown && isServed ? [new PartialAttribute(NetlogonResponse.AttributeName, [response.Encode()])] : []);
    }

    /// <summary>The entries a search returns, with the attributes it asks for.</summary>
    private Selection Select(
        LdapDirectory directory,
        SearchRequest request,
        IReadOnlyList<Control> controls,
        SortRequest? sort,
        VlvRequest? vlv,
        Asq? asq)
    {
        var options = controls.Find<SearchOptions>()?.Flags ?? SearchOptionsFlags.None;
        var sdFlags = controls.Find<SdFlags>()?.Flags;
        var extendedDn = controls.Find<ExtendedDn>();
        var key = DistinguishedName.Normalize(request.BaseObject)
            ?? throw Failure(ResultCode.InvalidDnSyntax, $"invalid DN: {request.BaseObject}");
        if (key.Length == 0 && request.Scope == SearchScope.BaseObject)
        {
            if (Options.Netlogon is { } netlogon
                && request.Attributes is [var asked]
                && asked.Equals(NetlogonResponse.AttributeName, StringComparison.OrdinalIgnoreCase))
            {
                return new Selection([Ping(netlogon, request.Filter)], [], null, null);
            }

            var root = RootDse(directory);
            if (request.Attributes.Contains("tokenGroups", StringComparer.OrdinalIgnoreCase)
                && TokenGroups(directory) is { } groups)
            {
                root = root with { Attributes = [.. root.Attributes, groups] };
            }

            return new Selection(root.Matches(request.Filter) ? [Project(root, request)] : [], [], null, null);
        }

        // With deleted objects shown, the base may be one of them, or hold some (CN=Deleted Objects).
        List<LdapEntry> deleted = ShowsDeleted(controls)
            ? [.. directory.Deleted.Where(e => IsInScope(e.Dn, key, SearchScope.WholeSubtree))]
            : [];

        // As on port 389 of a domain controller, the empty base holds nothing below it, unless the phantom root flag
        // asks for every naming context.
        if (key.Length == 0
            ? !options.HasFlag(SearchOptionsFlags.PhantomRoot)
            : directory.ByKey(key) is null && deleted.Count == 0)
        {
            throw directory.NoSuchObject("search", key, request.BaseObject);
        }

        IEnumerable<LdapEntry> found;
        List<IReadOnlyList<string>> references = [];
        ResultCode? asqResult = null;
        if (asq is not null)
        {
            // The entries that an attribute of the base names. One that the directory does not hold makes the result
            // partial.
            var named = (directory.ByKey(key)?.Values(asq.SourceAttribute) ?? [])
                .Select(value => directory[Encoding.UTF8.GetString(value)])
                .ToList();
            asqResult = named.Contains(null) ? ResultCode.AffectsMultipleDsas : ResultCode.Success;
            found = named.OfType<LdapEntry>();
        }
        else
        {
            var isManager = controls.Any(c => c.Is<ManageDsaIt>());
            found = InScope(directory, key, request.Scope, isManager ? null : references)
                .Concat(deleted.Where(e => IsInScope(e.Dn, key, request.Scope)));
        }

        List<LdapEntry> entries = [.. found.Where(entry => entry.Matches(request.Filter))];
        VlvResponse? view = null;
        if (sort is not null)
        {
            // Entries that compare equal keep the directory's order.
            entries = [.. entries.Order(Comparer<LdapEntry>.Create((x, y) => Compare(x, y, (SortRequest)sort)))];
            if (vlv is not null)
            {
                (var window, view) = View(entries, (VlvRequest)vlv, (SortRequest)sort);
                entries = [.. entries.Take(window)];
            }
        }

        if (options.HasFlag(SearchOptionsFlags.DomainScope) || controls.Any(c => c.Is<DomainScope>()))
        {
            references = [];
        }

        IEnumerable<SearchResultEntry> results = entries.Select(entry => Project(entry, request));
        if (extendedDn is not null)
        {
            results = results.Select(e => ExtendDns(directory, extendedDn.Format ?? ExtendedDnFormat.Hex, e));
        }

        if (sdFlags is { } parts)
        {
            byte[] Filter(byte[] value) => ActiveDirectory.FilterSecurityDescriptor(value, parts) ?? value;
            results = results.Select(entry => entry with
            {
                Attributes = [.. entry.Attributes.Select(a => a.Is(DescriptorAttribute)
                    ? a with { Values = [.. a.Values.Select(Filter)] }
                    : a)],
            });
        }

        return new Selection([.. results], references, asqResult, view);
    }

    /// <summary>
    /// The entries in the scope of a search. RFC 3296: a referral object there is a continuation reference, whatever
    /// the filter, and what lies below it is held by another server; without <paramref name="references"/>, they are
    /// plain entries.
    /// </summary>
    private static List<LdapEntry> InScope(
        LdapDirectory directory,
        string key,
        SearchScope scope,
        List<IReadOnlyList<string>>? references)
    {
        var entries = new List<LdapEntry>();
        var referenceScope = scope switch
        {
            SearchScope.BaseObject => null,
            SearchScope.SingleLevel => "base",
            _ => "sub",
        };
        foreach (var (at, entry) in directory.Subtree(key))
        {
            if (!IsInScope(at, key, scope))
            {
                continue;
            }

            if (references is null || directory.ReferralAbove(at) is not { } referral)
            {
                entries.Add(entry);
            }
            else if (referral.Key == at && directory.ReferralAbove(DistinguishedName.Parent(at)) is null)
            {
                references.Add([.. referral.Urls.Select(url => Referrals.Retarget(url, "", referenceScope))]);
            }
        }

        return entries;
    }

    private static bool IsInScope(string dn, string normalizedBase, SearchScope scope)
    {
        if (DistinguishedName.Normalize(dn) is not { } key || !DistinguishedName.IsUnder(key, normalizedBase))
        {
            return false;
        }

        return scope switch
        {
            SearchScope.BaseObject => key == normalizedBase,
            SearchScope.SingleLevel => (DistinguishedName.Parent(key) ?? "") == normalizedBase && key != normalizedBase,
            _ => true,
        };
    }

    private static int Compare(LdapEntry x, LdapEntry y, SortRequest sort)
    {
        foreach (var key in sort.Keys)
        {
            var order = Matching.CompareBy(x, y, key.AttributeType);
            if (order != 0)
            {
                return key.ReverseOrder ? -order : order;
            }
        }

        return 0;
    }

    /// <summary>
    /// The window of a virtual list view (draft-ietf-ldapext-ldapv3-vlv) over sorted entries: some before the target
    /// and some after. The target is a position from 1, scaled from the client's estimate of the size of the list to
    /// the real one (0, and anything past the end, are the last entry), or the first entry whose first sort key is at
    /// least a value (one past the last when there is none).
    /// </summary>
    private static (Range Window, VlvResponse Response) View(List<LdapEntry> entries, VlvRequest vlv, SortRequest sort)
    {
        long count = entries.Count;
        long target;
        if (vlv.Target is VlvTarget.ByOffset(var offset, var estimate))
        {
            target = offset == 0 ? count
                : estimate == 0 || estimate == count ? offset
                : offset >= estimate ? count
                : Math.Max(1, ((offset * count) + (estimate / 2)) / estimate);
            target = Math.Clamp(target, 1, Math.Max(1, count));
        }
        else
        {
            var value = ((VlvTarget.GreaterThanOrEqual)vlv.Target).Value;
            var index = entries.FindIndex(entry => sort.Keys is [var key, ..]
                && Matching.Smallest(entry, key.AttributeType) is { } smallest
                && (key.ReverseOrder
                    ? Matching.CompareValues(smallest, value) <= 0
                    : Matching.CompareValues(smallest, value) >= 0));
            target = index < 0 ? count + 1 : index + 1;
        }

        var first = Math.Max(1, target - vlv.BeforeCount) - 1;
        var last = Math.Max(first, Math.Min(count, target + vlv.AfterCount));
        return ((int)first..(int)last, new VlvResponse((int)target, entries.Count, ResultCode.Success));
    }

    /// <summary>The attributes of an entry that a search asks for, cut to ranges of values.</summary>
    private SearchResultEntry Project(LdapEntry entry, SearchRequest request)
    {
        var isAll = request.Attributes.Count == 0 || request.Attributes.Any(a => a is "*" or "+");
        var attributes = new List<PartialAttribute>();
        foreach (var attribute in entry.Attributes)
        {
            if (attribute.Is(LdapServer.PasswordAttribute) || attribute.Is(LdapDirectory.TimeToDieAttribute))
            {
                continue;
            }

            ValueRange? range = isAll ? ValueRange.From(0) : null;
            foreach (var asked in request.Attributes)
            {
                if (attribute.Is(asked))
                {
                    range = ValueRange.From(0);
                    break;
                }

                if (ValueRange.TryParseDescription(asked, out var name, out var part) && attribute.Is(name))
                {
                    range = part;
                    break;
                }
            }

            if (range is { } values && Cut(attribute, values, request.TypesOnly) is { } cut)
            {
                attributes.Add(cut);
            }
        }

        // entryTTL is constructed: only when asked for by name.
        if (LdapDirectory.TimeToLive(entry) is { } ttl
            && request.Attributes.Contains("entryTTL", StringComparer.OrdinalIgnoreCase))
        {
            attributes.Add(new PartialAttribute(
                "entryTTL",
                request.TypesOnly ? [] : [Utf8(ttl.ToString(CultureInfo.InvariantCulture))]));
        }

        return new SearchResultEntry(entry.Dn, attributes);
    }

    /// <summary>
    /// The values of an attribute in a range, at most so many; null when it starts past the last one.
    /// </summary>
    private PartialAttribute? Cut(PartialAttribute attribute, ValueRange range, bool typesOnly)
    {
        var (count, maximum) = (attribute.Values.Count, Math.Max(1, Options.MaxValueRange));
        if (range == ValueRange.From(0) && count <= maximum)
        {
            return typesOnly ? attribute with { Values = [] } : attribute;
        }

        if (range.Low >= count)
        {
            return null;
        }

        var low = (int)range.Low;
        var end = (int)Math.Min(Math.Min((long)(range.High ?? uint.MaxValue) + 1, count), (long)low + maximum);
        var returned = end == count
            ? ValueRange.From(range.Low)
            : new ValueRange(range.Low, (uint)Math.Max(low, end - 1));
        return new PartialAttribute(
            returned.Describe(attribute.AttributeType),
            typesOnly ? [] : [.. attribute.Values.Take(low..Math.Max(low, end))]);
    }

    /// <summary>
    /// <c>LDAP_SERVER_EXTENDED_DN_OID</c>: the DN of the entry, and those in its attributes that name entries here,
    /// become <c>&lt;GUID=…&gt;;&lt;SID=…&gt;;dn</c>.
    /// </summary>
    private static SearchResultEntry ExtendDns(
        LdapDirectory directory,
        ExtendedDnFormat format,
        SearchResultEntry entry)
    {
        return new SearchResultEntry(
            Extend(entry.ObjectName) ?? entry.ObjectName,
            [
                .. entry.Attributes.Select(a =>
                    DnAttributes.Contains(a.AttributeType.Split(';')[0], StringComparer.OrdinalIgnoreCase)
                        ? a with { Values = [.. a.Values.Select(ExtendValue)] }
                        : a),
            ]);

        byte[] ExtendValue(byte[] value) =>
            Extend(Encoding.UTF8.GetString(value)) is { } dn ? Utf8(dn) : value;
        string? Extend(string dn) => dn.Length > 0 && directory[dn] is { } named
            ? ActiveDirectory.FormatExtendedDn(
                format,
                named.Attribute(GuidAttribute)?.FirstValue,
                named.Attribute("objectSid")?.FirstValue,
                named.Dn)
            : null;
    }

    /// <summary>
    /// A DirSync search (MS-ADTS 3.1.1.3.4.1.3): the entries of a naming context that changed since the cookie, a USN,
    /// with only what changed among the attributes asked for (without values when the attribute went away), then those
    /// deleted since, under their deleted name. As on a domain controller, an entry comes back only when an attribute
    /// asked for changed: a search for <c>description</c> misses a deletion.
    /// </summary>
    /// <param name="id">The message ID.</param>
    /// <param name="request">The search. Its scope is always the subtree.</param>
    /// <param name="value">The value of the control.</param>
    /// <param name="isExtended">
    /// <c>LDAP_SERVER_DIRSYNC_EX_OID</c>: an attribute asked for as <c>name;dirSyncAlwaysReturn</c> comes back with
    /// every entry returned, changed or not.
    /// </param>
    private List<LdapMessage> DirSync(int id, SearchRequest request, DirSyncRequestValue value, bool isExtended)
    {
        const string AlwaysReturn = ";dirSyncAlwaysReturn";
        if (value.Cookie.Length is not (0 or sizeof(ulong)))
        {
            throw Failure(ResultCode.UnwillingToPerform, "invalid DirSync cookie");
        }

        var since = value.Cookie.Length == 0 ? 0 : BinaryPrimitives.ReadUInt64BigEndian(value.Cookie);
        var always = isExtended
            ? request.Attributes
                .Where(a => a.EndsWith(AlwaysReturn, StringComparison.OrdinalIgnoreCase))
                .Select(a => a[..^AlwaysReturn.Length])
                .ToList()
            : [];
        var names = request.Attributes
            .Select(a => isExtended && a.EndsWith(AlwaysReturn, StringComparison.OrdinalIgnoreCase)
                ? a[..^AlwaysReturn.Length]
                : a)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var isIncremental = value.Flags.HasFlag(DirSyncFlags.IncrementalValues);
        var (entries, usn) = _server.Access<(List<(ulong Usn, SearchResultEntry Entry)>, ulong)>(directory =>
        {
            var key = DistinguishedName.Normalize(request.BaseObject)
                ?? throw Failure(ResultCode.InvalidDnSyntax, "invalid base DN");
            if (!NamingContexts(directory).Contains(key))
            {
                throw Failure(
                    ResultCode.UnwillingToPerform,
                    "a DirSync search starts at the root of a naming context");
            }

            // Each with the USN of its last change that the search asks for.
            var changed = new List<(ulong Usn, SearchResultEntry Entry)>();
            foreach (var (at, entry) in directory.Subtree(key))
            {
                var wanted = directory.ChangedAttributes(at, since).Where(IsWanted).ToList();
                if (wanted.Count == 0 || !entry.Matches(request.Filter))
                {
                    continue;
                }

                var attributes = wanted.SelectMany(name => Changes(directory, at, entry, name)).ToList();
                if (attributes.Count > 0)
                {
                    attributes.AddRange(always
                        .Where(name => !attributes.Exists(a => a.Is(name)))
                        .Select(entry.Attribute)
                        .OfType<PartialAttribute>());
                    if (!attributes.Exists(a => a.Is(GuidAttribute)) && entry.Attribute(GuidAttribute) is { } guid)
                    {
                        attributes.Insert(0, guid);
                    }

                    changed.Add((
                        wanted.Max(name => directory.ChangedAt(at, name)),
                        new SearchResultEntry(entry.Dn, attributes)));
                }
            }

            foreach (var tombstone in directory.TombstonesAfter(since))
            {
                var attributes = tombstone.Entry.Attributes.Where(a => IsWanted(a.AttributeType)).ToList();
                if (tombstone.Deleted is { } deleted
                    && attributes.Count > 0
                    && IsInScope(deleted.Dn, key, SearchScope.WholeSubtree)
                    && tombstone.Entry.Matches(request.Filter))
                {
                    changed.Add((tombstone.Usn, new SearchResultEntry(deleted.Dn, attributes)));
                }
            }

            return ([.. changed.OrderBy(c => c.Usn)], directory.HighestUsn);
        });

        // A round returns the oldest changes, up to the size limit but all those of the same USN. The cookie is where
        // it stopped.
        var end = entries.Count;
        var limit = Math.Max(1, Options.SizeLimit);
        if (entries.Count > limit)
        {
            var boundary = entries[limit - 1].Usn;
            end = entries.Count(e => e.Usn <= boundary);
            usn = end < entries.Count ? boundary : usn;
        }

        var cookie = new byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(cookie, usn);
        return Respond(
            id,
            entries.Take(end).Select(e => e.Entry),
            [],
            LdapResult.Success,
            [Control.Create(new DirSyncResponse(end < entries.Count, cookie))]);

        bool IsWanted(string name) => !name.Equals(LdapServer.PasswordAttribute, StringComparison.OrdinalIgnoreCase)
            && !name.Equals(LdapDirectory.TimeToDieAttribute, StringComparison.OrdinalIgnoreCase)
            && (names.Count == 0 || names.Contains("*") || names.Contains(name));

        IEnumerable<PartialAttribute> Changes(LdapDirectory directory, string key, LdapEntry entry, string name)
        {
            var attribute = entry.Attribute(name) ?? new PartialAttribute(name);
            if (!isIncremental || !LdapDirectory.LinkedAttributes.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                yield return attribute;
                yield break;
            }

            // The values that changed only: those added, then those removed.
            var (added, removed) = directory.ValueChanges(key, name, since);
            if (added.Count > 0)
            {
                yield return new PartialAttribute($"{attribute.AttributeType};range=1-1", added);
            }

            if (removed.Count > 0)
            {
                yield return new PartialAttribute($"{attribute.AttributeType};range=0-0", removed);
            }
        }
    }

    /// <summary>
    /// Starts a change notification search (MS-ADTS 3.1.1.3.4.1.9), which returns nothing until an entry in its scope
    /// changes.
    /// </summary>
    private void StartWatch(int id, SearchRequest request)
    {
        if (request.Filter is not Filter.Present { Attribute: var attribute }
            || !attribute.Equals("objectClass", StringComparison.OrdinalIgnoreCase))
        {
            throw Failure(
                ResultCode.UnwillingToPerform,
                "change notifications need the filter (objectClass=*)");
        }

        if (_watches.Count >= Options.MaxNotificationsPerConnection)
        {
            throw Failure(
                ResultCode.AdminLimitExceeded,
                "00002024: LdapErr: DSID-0C090B2A, comment: Error processing notification request, data 0, v65f4");
        }

        var key = DistinguishedName.Normalize(request.BaseObject)
            ?? throw Failure(ResultCode.InvalidDnSyntax, $"invalid DN: {request.BaseObject}");
        var seen = _server.Access(directory => directory.ByKey(key) is null
            ? throw directory.NoSuchObject("search", key, request.BaseObject)
            : directory.HighestUsn);
        _watches.Add(new Watch(id, request, key) { Seen = seen });
    }

    /// <summary>What changed in the scope of the change notification searches since they last looked.</summary>
    private List<LdapMessage> Notifications() => _server.Access(directory =>
    {
        var messages = new List<LdapMessage>();
        foreach (var watch in _watches.Where(watch => watch.Seen != directory.HighestUsn))
        {
            // As on a domain controller, a deletion comes under the name of the deleted object, whether the search
            // shows deleted objects or not.
            var changed = directory.ChangedSince(watch.Seen)
                .Where(entry => IsInScope(entry.Key, watch.Base, watch.Request.Scope))
                .Select(entry => entry.Value)
                .Concat(directory.TombstonesAfter(watch.Seen)
                    .Where(tombstone => IsInScope(tombstone.Entry.Dn, watch.Base, watch.Request.Scope))
                    .Select(tombstone => tombstone.Deleted)
                    .OfType<LdapEntry>());
            messages.AddRange(changed.Select(e => new LdapMessage(watch.MessageId, Project(e, watch.Request))));
            watch.Seen = directory.HighestUsn;
        }

        return messages;
    });

    /// <summary>What a search selects.</summary>
    /// <param name="Entries">The entries, with the attributes asked for.</param>
    /// <param name="References">Continuation references: alternative URLs each.</param>
    /// <param name="AsqResult">The result of an attribute scoped query, for one.</param>
    /// <param name="View">The response of a virtual list view, for one.</param>
    private sealed record Selection(
        IReadOnlyList<SearchResultEntry> Entries,
        IReadOnlyList<IReadOnlyList<string>> References,
        ResultCode? AsqResult,
        VlvResponse? View);
}
