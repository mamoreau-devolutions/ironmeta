using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// An in-memory directory: its entries, and the operations that change them, which happen as a whole or not at all. A
/// failure is an <see cref="LdapResultException"/>. Not safe for several threads: see
/// <see cref="LdapServer.Access{T}"/>.
/// </summary>
public sealed class LdapDirectory
{
    /// <summary>
    /// Where a dynamic object (RFC 2589) keeps when it expires, in seconds since 1970 (Active Directory keeps a time
    /// there). Searches do not show it; they construct <c>entryTTL</c> from it.
    /// </summary>
    internal const string TimeToDieAttribute = "msDS-Entry-Time-To-Die";

    /// <summary>The time to live of a dynamic object that asks for none (<c>DynamicObjectDefaultTTL</c>).</summary>
    private const uint DefaultTimeToLive = 86_400;

    private State _state;

    public LdapDirectory()
        : this(new State())
    {
    }

    private LdapDirectory(State state) => _state = state;

    /// <summary>
    /// The attributes whose values DirSync can return one by one: forward links. This server knows <c>member</c>.
    /// </summary>
    internal static IReadOnlyList<string> LinkedAttributes { get; } = ["member"];

    /// <summary>
    /// The shortest time to live of a dynamic object, in seconds (<c>DynamicObjectMinTTL</c>); 900 by default.
    /// </summary>
    public uint MinTimeToLive { get; set; } = 900;

    /// <summary>The number of entries.</summary>
    public int Count => _state.Entries.Count;

    /// <summary>The naming contexts, as the rootDSE lists them.</summary>
    public IReadOnlyList<string> NamingContexts => _state.NamingContexts;

    /// <summary>
    /// The update sequence number of the last change, which the rootDSE shows as <c>highestCommittedUSN</c>.
    /// </summary>
    public ulong HighestUsn => _state.Usn;

    /// <summary>The deleted objects that have not been restored.</summary>
    internal IEnumerable<LdapEntry> Deleted => _state.Tombstones.Select(t => t.Deleted).OfType<LdapEntry>();

    /// <summary>An entry, or null.</summary>
    public LdapEntry? this[string dn] => DistinguishedName.Normalize(dn) is { } key ? ByKey(key) : null;

    /// <summary>A copy, at no cost.</summary>
    public LdapDirectory Clone() => new(_state) { MinTimeToLive = MinTimeToLive };

    /// <summary>Takes all that another directory holds.</summary>
    internal void Replace(LdapDirectory other) => _state = other._state;

    /// <summary>
    /// Adds a naming context: an entry without a parent, such as <c>DC=example,DC=com</c>. Returns the directory.
    /// </summary>
    public LdapDirectory PutNamingContext(string dn, params PartialAttribute[] attributes)
    {
        _state = _state with { NamingContexts = _state.NamingContexts.Add(dn) };
        return Put(dn, attributes);
    }

    /// <summary>
    /// Adds an entry, whose parent need not exist, or replaces the one of that name. Returns the directory.
    /// </summary>
    public LdapDirectory Put(string dn, params PartialAttribute[] attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        var key = DistinguishedName.Normalize(dn) ?? throw new ArgumentException($"invalid DN: {dn}", nameof(dn));
        Create(key, new LdapEntry(dn, [.. attributes]));
        return this;
    }

    /// <summary>The Add operation. The parent must exist, if there is one.</summary>
    public void Add(string dn, IReadOnlyList<PartialAttribute> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        const string Operation = "add";
        var key = KeyOf(Operation, dn);
        if (key.Length == 0)
        {
            throw Failure(Operation, ResultCode.UnwillingToPerform, "cannot add the rootDSE");
        }

        if (_state.Entries.ContainsKey(key))
        {
            throw Failure(Operation, ResultCode.EntryAlreadyExists, $"{dn} already exists");
        }

        if (DistinguishedName.Parent(key) is { } parent && !_state.Entries.ContainsKey(parent))
        {
            throw NoSuchObject(Operation, parent, dn);
        }

        var editor = new EntryEditor();
        foreach (var attribute in attributes)
        {
            if (attribute.Values.Count == 0)
            {
                throw Failure(Operation, ResultCode.ConstraintViolation, $"{attribute.AttributeType} has no value");
            }

            if (!attribute.Values.All(value => editor.AddValue(attribute.AttributeType, value)))
            {
                throw Failure(
                    Operation,
                    ResultCode.AttributeOrValueExists,
                    $"duplicate value of {attribute.AttributeType}");
            }
        }

        // The naming attribute holds the RDN's value.
        var (naming, name) = FirstRdn(dn)!.Value;
        editor.AddValue(naming, Encoding.UTF8.GetBytes(name));
        SetTimeToLive(Operation, editor, DefaultTimeToLive);
        Create(key, editor.ToEntry(dn));
    }

    /// <summary>The Delete operation: only a leaf can be deleted.</summary>
    public void Delete(string dn)
    {
        const string Operation = "delete";
        var key = ExistingKeyOf(Operation, dn);
        if (Subtree(key).Any(entry => entry.Key != key))
        {
            throw Failure(Operation, ResultCode.NotAllowedOnNonLeaf, $"{dn} has children");
        }

        Remove(key);
    }

    /// <summary>
    /// The Delete operation with a tree delete control: the entry and all below it. With a <paramref name="limit"/> and
    /// more objects than that, deletes so many of the deepest, never <paramref name="dn"/> itself, and still fails,
    /// with <c>adminLimitExceeded</c>: the client deletes again.
    /// </summary>
    public void DeleteTree(string dn, int limit = int.MaxValue)
    {
        const string Operation = "delete";
        var key = ExistingKeyOf(Operation, dn);
        var keys = DeepestFirst(key);
        if (keys.Count <= limit)
        {
            keys.ForEach(Remove);
            return;
        }

        keys.Where(k => k != key).Take(limit).ToList().ForEach(Remove);
        throw Failure(
            Operation,
            ResultCode.AdminLimitExceeded,
            "00002141: SvcErr: DSID-..., problem 5003 (WILL_NOT_PERFORM): the tree delete is not finished");
    }

    /// <summary>The Modify operation.</summary>
    /// <param name="dn">The entry.</param>
    /// <param name="changes">The changes, in order.</param>
    /// <param name="isPermissive">
    /// Active Directory's permissive modify: adding a value the attribute has, or deleting one it lacks, is no error.
    /// </param>
    public void Modify(string dn, IReadOnlyList<Change> changes, bool isPermissive = false)
    {
        ArgumentNullException.ThrowIfNull(changes);
        const string Operation = "modify";
        var key = ExistingKeyOf(Operation, dn);
        var before = _state.Entries[key];
        var editor = new EntryEditor(before);
        foreach (var change in changes)
        {
            Apply(Operation, editor, change, isPermissive);
        }

        SetTimeToLive(Operation, editor, null);
        var after = editor.ToEntry(before.Dn);

        // An entry built in code may never have had the value of its RDN.
        if (MissingNamingAttribute(before) is null && MissingNamingAttribute(after) is { } missing)
        {
            throw Failure(Operation, ResultCode.NotAllowedOnRdn, $"{missing} holds the RDN");
        }

        Touch(key, changes.Select(change => change.Modification.AttributeType));
        TouchLinks(key, before, after);
        _state = _state with { Entries = _state.Entries.SetItem(key, after) };
    }

    /// <summary>
    /// The Modify DN operation: renames an entry and moves it, with all below it, under <paramref name="newSuperior"/>.
    /// </summary>
    public void ModifyDn(string dn, string newRdn, bool deleteOldRdn, string? newSuperior = null)
    {
        const string Operation = "modify DN";
        var key = ExistingKeyOf(Operation, dn);
        var entry = _state.Entries[key];

        // One RDN: a comma would put the entry under another parent, which may not exist.
        if (DistinguishedName.Split(newRdn).Count != 1
            || DistinguishedName.ParseRdn(newRdn) is not var (newAttribute, newValue))
        {
            throw Failure(Operation, ResultCode.InvalidDnSyntax, $"invalid RDN: {newRdn}");
        }

        var superior = newSuperior ?? DistinguishedName.Parent(entry.Dn) ?? "";
        if (newSuperior is not null)
        {
            var superiorKey = KeyOf(Operation, newSuperior);
            if (superiorKey.Length > 0 && !_state.Entries.ContainsKey(superiorKey))
            {
                throw NoSuchObject(Operation, superiorKey, newSuperior);
            }

            if (DistinguishedName.IsUnder(superiorKey, key))
            {
                throw Failure(Operation, ResultCode.UnwillingToPerform, "cannot move an entry below itself");
            }
        }

        var newDn = superior.Length == 0 ? newRdn : $"{newRdn},{superior}";
        var newKey = KeyOf(Operation, newDn);
        if (newKey != key && _state.Entries.ContainsKey(newKey))
        {
            throw Failure(Operation, ResultCode.EntryAlreadyExists, $"{newDn} already exists");
        }

        var editor = new EntryEditor(entry);
        var oldRdn = FirstRdn(entry.Dn);
        if (deleteOldRdn && oldRdn is var (oldAttribute, oldValue))
        {
            editor.RemoveValue(oldAttribute, Encoding.UTF8.GetBytes(oldValue));
        }

        editor.AddValue(newAttribute, Encoding.UTF8.GetBytes(newValue));
        var depth = DistinguishedName.Split(key).Count;
        foreach (var (childKey, child) in Subtree(key).Where(e => e.Key != key).ToList())
        {
            var rdns = DistinguishedName.Split(child.Dn);
            var childDn = $"{string.Join(',', rdns.Take(rdns.Count - depth))},{newDn}";
            Move(childKey, DistinguishedName.Normalize(childDn)!, child with { Dn = childDn });
        }

        Move(key, newKey, editor.ToEntry(newDn));

        // This server keeps no `name`; DirSync shows the entry under its new DN.
        Touch(newKey, oldRdn is null ? [newAttribute] : [newAttribute, oldRdn.Value.Attribute]);
    }

    /// <summary>The Compare operation.</summary>
    public bool Compare(string dn, string attribute, byte[] value)
    {
        const string Operation = "compare";
        var found = _state.Entries[ExistingKeyOf(Operation, dn)].Attribute(attribute)
            ?? throw Failure(Operation, ResultCode.NoSuchAttribute, $"no attribute {attribute}");
        return found.Values.Contains(value, ValueComparer.Instance);
    }

    /// <summary>
    /// Restores a deleted object as <paramref name="dn"/> (MS-ADTS 3.1.1.5.3.7), whose parent must exist, then applies
    /// other changes to it.
    /// </summary>
    public void Undelete(string deletedDn, string dn, IReadOnlyList<Change> changes)
    {
        ArgumentNullException.ThrowIfNull(changes);
        const string Operation = "undelete";
        var key = KeyOf(Operation, deletedDn);
        var index = _state.Tombstones.FindIndex(
            t => t.Deleted is { } entry && DistinguishedName.Normalize(entry.Dn) == key);
        if (index < 0)
        {
            throw Failure(Operation, ResultCode.NoSuchObject, $"no deleted object {deletedDn}");
        }

        var tombstone = _state.Tombstones[index];
        var naming = FirstRdn(key)?.Attribute;
        var restored = Clone();
        restored.Add(
            dn,
            [.. tombstone.Deleted!.Attributes.Where(
                a => !a.Is("isDeleted") && !a.Is("lastKnownParent") && (naming is null || !a.Is(naming)))]);
        restored._state = restored._state with
        {
            Tombstones = restored._state.Tombstones.SetItem(index, tombstone with { Deleted = null }),
        };
        if (changes.Count > 0)
        {
            restored.Modify(dn, changes);
        }

        _state = restored._state;
    }

    /// <summary>
    /// A TTL refresh (RFC 2589): the dynamic object expires <paramref name="seconds"/> from now, or
    /// <see cref="MinTimeToLive"/> if that is longer. Returns the time to live granted.
    /// </summary>
    public uint RefreshTimeToLive(string dn, uint seconds)
    {
        const string Operation = "refresh";
        var key = ExistingKeyOf(Operation, dn);
        var entry = _state.Entries[key];
        if (!entry.HasClass("dynamicObject"))
        {
            throw Failure(Operation, ResultCode.ObjectClassViolation, $"{dn} is not a dynamic object");
        }

        var granted = Math.Max(seconds, MinTimeToLive);
        var editor = new EntryEditor(entry);
        SetExpiry(editor, granted);
        _state = _state with { Entries = _state.Entries.SetItem(key, editor.ToEntry(entry.Dn)) };
        return granted;
    }

    /// <summary>The entries at or below a DN; 0 when there is no such entry.</summary>
    public int CountSubtree(string dn) =>
        DistinguishedName.Normalize(dn) is { } key && ByKey(key) is not null ? Subtree(key).Count() : 0;

    /// <summary>The time a dynamic object has left, in seconds, for its <c>entryTTL</c>; null for others.</summary>
    internal static long? TimeToLive(LdapEntry entry) =>
        entry.Attribute(TimeToDieAttribute)?.FirstValue is { } value
            && Matching.TryParseInteger(value, out var expiry)
                ? Math.Max(0, expiry - DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                : null;

    internal LdapEntry? ByKey(string key) => _state.Entries.GetValueOrDefault(key);

    /// <summary>The entries at or below a normalized DN, by key.</summary>
    internal IEnumerable<KeyValuePair<string, LdapEntry>> Subtree(string key) =>
        _state.Entries.Where(entry => DistinguishedName.IsUnder(entry.Key, key));

    /// <summary>Deletes the dynamic objects that have expired, and what lies below them.</summary>
    internal void RemoveExpired()
    {
        foreach (var key in _state.Entries.Where(e => TimeToLive(e.Value) == 0).Select(e => e.Key).ToList())
        {
            DeepestFirst(key).ForEach(Remove);
        }
    }

    /// <summary>Whether a dynamic object has expired.</summary>
    internal bool HasExpired() => _state.Entries.Values.Any(entry => TimeToLive(entry) == 0);

    /// <summary>
    /// The values of a linked attribute added or removed after <paramref name="usn"/>: for each, its last change
    /// counts.
    /// </summary>
    internal (IReadOnlyList<byte[]> Added, IReadOnlyList<byte[]> Removed) ValueChanges(
        string key,
        string attribute,
        ulong usn)
    {
        var last = new Dictionary<byte[], (int Order, bool IsPresent)>(ValueComparer.Instance);
        foreach (var change in _state.LinkChanges.GetValueOrDefault(key) ?? [])
        {
            if (change.Usn > usn && change.Attribute.Equals(attribute, StringComparison.OrdinalIgnoreCase))
            {
                last.Remove(change.Value);
                last.Add(change.Value, (last.Count, change.IsPresent));
            }
        }

        return (
            [.. last.Where(c => c.Value.IsPresent).Select(c => c.Key)],
            [.. last.Where(c => !c.Value.IsPresent).Select(c => c.Key)]);
    }

    /// <summary>The USN at which an attribute (lower case) of an entry last changed.</summary>
    internal ulong ChangedAt(string key, string attribute) =>
        _state.Changes.GetValueOrDefault(key)?.GetValueOrDefault(attribute) ?? 0;

    /// <summary>The attributes of an entry that changed after <paramref name="usn"/>, in lower case.</summary>
    internal IEnumerable<string> ChangedAttributes(string key, ulong usn) =>
        _state.Changes.GetValueOrDefault(key)?.Where(c => c.Value > usn).Select(c => c.Key) ?? [];

    /// <summary>The entries that changed after <paramref name="usn"/>.</summary>
    internal IEnumerable<KeyValuePair<string, LdapEntry>> ChangedSince(ulong usn) =>
        _state.Entries.Where(entry => ChangedAttributes(entry.Key, usn).Any());

    internal IEnumerable<Tombstone> TombstonesAfter(ulong usn) => _state.Tombstones.Where(t => t.Usn > usn);

    /// <summary>The nearest referral object at a normalized DN or above it.</summary>
    internal (string Key, IReadOnlyList<string> Urls)? ReferralAbove(string? key)
    {
        for (; key is not null; key = DistinguishedName.Parent(key))
        {
            if (ByKey(key)?.ReferralUrls() is { } urls)
            {
                return (key, urls);
            }
        }

        return null;
    }

    /// <summary>
    /// Whether a password is the entry's or one of its <paramref name="length"/> - 1 previous ones: Active Directory's
    /// history counts the current one.
    /// </summary>
    internal bool IsInPasswordHistory(string dn, byte[] password, int length)
    {
        if (length <= 0 || DistinguishedName.Normalize(dn) is not { } key)
        {
            return false;
        }

        var current = ByKey(key)?.Attribute(LdapServer.PasswordAttribute)?.FirstValue;
        var previous = _state.PasswordHistory.GetValueOrDefault(key) ?? [];
        return (current is null ? [] : new[] { current })
            .Concat(previous.Reverse().Take(length - 1))
            .Take(length)
            .Any(old => old.AsSpan().SequenceEqual(password));
    }

    /// <summary>Keeps a password that a change replaced.</summary>
    internal void RememberPassword(string dn, byte[] password)
    {
        if (DistinguishedName.Normalize(dn) is { } key)
        {
            var history = _state.PasswordHistory.GetValueOrDefault(key) ?? [];
            _state = _state with { PasswordHistory = _state.PasswordHistory.SetItem(key, history.Add(password)) };
        }
    }

    /// <summary>
    /// The number of objects, live or deleted, whose <c>nTSecurityDescriptor</c> has this owner: their quota usage.
    /// </summary>
    internal int CountOwnedBy(byte[] sid) => _state.Entries.Values.Concat(Deleted).Count(
        entry => entry.Attribute("nTSecurityDescriptor")?.FirstValue is { } descriptor
            && Owner(descriptor).SequenceEqual(sid));

    internal LdapResultException NoSuchObject(string operation, string key, string dn)
    {
        var matched = "";
        for (var above = DistinguishedName.Parent(key); above is not null; above = DistinguishedName.Parent(above))
        {
            if (ByKey(above) is { } entry)
            {
                matched = entry.Dn;
                break;
            }
        }

        return new LdapResultException(
            operation,
            new LdapResult(ResultCode.NoSuchObject, $"no such object: {dn}") { MatchedDn = matched });
    }

    private static LdapResultException Failure(string operation, ResultCode code, string message) =>
        new(operation, new LdapResult(code, message));

    private static string KeyOf(string operation, string dn) => DistinguishedName.Normalize(dn)
        ?? throw Failure(operation, ResultCode.InvalidDnSyntax, $"invalid DN: {dn}");

    private static (string Attribute, string Value)? FirstRdn(string dn) =>
        DistinguishedName.Split(dn) is [var first, ..] ? DistinguishedName.ParseRdn(first) : null;

    /// <summary>The attribute of the entry's RDN when it lacks the RDN's value; null when it has it.</summary>
    private static string? MissingNamingAttribute(LdapEntry entry) =>
        FirstRdn(entry.Dn) is var (attribute, value)
            && !entry.Values(attribute).Contains(Encoding.UTF8.GetBytes(value), ValueComparer.Instance)
                ? attribute
                : null;

    private static void Apply(string operation, EntryEditor editor, Change change, bool isPermissive)
    {
        var (name, values) = (change.Modification.AttributeType, change.Modification.Values);
        switch (change.Operation)
        {
            case ModifyOperation.Add:
                foreach (var value in values)
                {
                    if (!editor.AddValue(name, value) && !isPermissive)
                    {
                        throw Failure(operation, ResultCode.AttributeOrValueExists, $"{name} already has this value");
                    }
                }

                break;
            case ModifyOperation.Delete when values.Count == 0:
                if (!editor.RemoveAttribute(name) && !isPermissive)
                {
                    throw Failure(operation, ResultCode.NoSuchAttribute, $"no attribute {name}");
                }

                break;
            case ModifyOperation.Delete:
                foreach (var value in values)
                {
                    if (!editor.RemoveValue(name, value) && !isPermissive)
                    {
                        throw Failure(operation, ResultCode.NoSuchAttribute, $"{name} has no such value");
                    }
                }

                break;
            case ModifyOperation.Replace:
                editor.RemoveAttribute(name);
                foreach (var value in values)
                {
                    editor.AddValue(name, value);
                }

                break;
            case ModifyOperation.Increment:
                if (values is not [var text] || !Matching.TryParseInteger(text, out var by))
                {
                    throw Failure(operation, ResultCode.InvalidAttributeSyntax, "increment needs one integer");
                }

                var exists = editor.Transform(name, value => Matching.TryParseInteger(value, out var current)
                    ? Text(long.CreateSaturating((Int128)current + by))
                    : throw Failure(operation, ResultCode.ConstraintViolation, $"{name} is not an integer"));
                if (!exists)
                {
                    throw Failure(operation, ResultCode.NoSuchAttribute, $"no attribute {name}");
                }

                break;
        }
    }

    private static byte[] Text(long value) => Encoding.ASCII.GetBytes(value.ToString(CultureInfo.InvariantCulture));

    private static void SetExpiry(EntryEditor editor, uint seconds)
    {
        editor.RemoveAttribute(TimeToDieAttribute);
        editor.AddValue(TimeToDieAttribute, Text(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + seconds));
    }

    /// <summary>
    /// The owner in a self-relative security descriptor (MS-DTYP 2.4.6): <c>OffsetOwner</c>, then the length of the SID
    /// from its <c>SubAuthorityCount</c>.
    /// </summary>
    private static ReadOnlySpan<byte> Owner(ReadOnlySpan<byte> descriptor)
    {
        if (descriptor.Length < 8)
        {
            return default;
        }

        var start = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[4..]);
        if (start == 0 || start > descriptor.Length - 8)
        {
            return default;
        }

        var sid = descriptor[(int)start..];
        var length = 8 + (4 * sid[1]);
        return length <= sid.Length ? sid[..length] : default;
    }

    /// <summary>
    /// Applies the <c>entryTTL</c> a client wrote, or <paramref name="defaultSeconds"/> to a dynamic object without
    /// one: the entry keeps when it expires instead.
    /// </summary>
    private void SetTimeToLive(string operation, EntryEditor editor, uint? defaultSeconds)
    {
        var isDynamic = editor.Values("objectClass")?.Exists(
            value => ValueComparer.Equals(value, "dynamicObject"u8)) == true;
        uint seconds;
        if (editor.Values("entryTTL") is [var written, ..])
        {
            if (!isDynamic)
            {
                throw Failure(
                    operation,
                    ResultCode.ObjectClassViolation,
                    "entryTTL needs the dynamicObject class");
            }

            if (!Matching.TryParseInteger(written, out var value) || value is < 0 or > uint.MaxValue)
            {
                throw Failure(operation, ResultCode.InvalidAttributeSyntax, "entryTTL is not a number");
            }

            seconds = Math.Max((uint)value, MinTimeToLive);
        }
        else if (isDynamic && defaultSeconds is { } fallback)
        {
            seconds = fallback;
        }
        else
        {
            return;
        }

        editor.RemoveAttribute("entryTTL");
        SetExpiry(editor, seconds);
    }

    private string ExistingKeyOf(string operation, string dn)
    {
        var key = KeyOf(operation, dn);
        return _state.Entries.ContainsKey(key) ? key : throw NoSuchObject(operation, key, dn);
    }

    /// <summary>The keys at or below <paramref name="key"/>, each after all below it.</summary>
    private List<string> DeepestFirst(string key) =>
        [.. Subtree(key).Select(e => e.Key).OrderByDescending(k => DistinguishedName.Split(k).Count)];

    /// <summary>Records a change of attributes of an entry, with a new USN.</summary>
    private void Touch(string key, IEnumerable<string> attributes)
    {
        var usn = _state.Usn + 1;
        var changes = _state.Changes.GetValueOrDefault(key) ?? ImmutableSortedDictionary<string, ulong>.Empty;
        _state = _state with
        {
            Usn = usn,
            Changes = _state.Changes.SetItem(
                key,
                changes.SetItems(attributes.Select(a => KeyValuePair.Create(a.ToLowerInvariant(), usn)))),
        };
    }

    /// <summary>
    /// Records, with the current USN, the values of linked attributes that one of the entries has and the other has
    /// not.
    /// </summary>
    private void TouchLinks(string key, LdapEntry? before, LdapEntry after)
    {
        foreach (var attribute in LinkedAttributes)
        {
            var old = new HashSet<byte[]>(before?.Values(attribute) ?? [], ValueComparer.Instance);
            var current = new HashSet<byte[]>(after.Values(attribute), ValueComparer.Instance);
            LinkChange[] changes =
            [
                .. current.Where(v => !old.Contains(v)).Select(v => new LinkChange(attribute, v, true, _state.Usn)),
                .. old.Where(v => !current.Contains(v)).Select(v => new LinkChange(attribute, v, false, _state.Usn)),
            ];
            if (changes.Length > 0)
            {
                var recorded = _state.LinkChanges.GetValueOrDefault(key) ?? [];
                _state = _state with { LinkChanges = _state.LinkChanges.SetItem(key, recorded.AddRange(changes)) };
            }
        }
    }

    /// <summary>Stores a new entry, all of whose attributes changed.</summary>
    private void Create(string key, LdapEntry entry)
    {
        _state = _state with
        {
            Changes = _state.Changes.Remove(key),
            LinkChanges = _state.LinkChanges.Remove(key),
            Entries = _state.Entries.SetItem(key, entry),
        };
        Touch(key, entry.Attributes.Select(a => a.AttributeType));
        TouchLinks(key, null, entry);
    }

    private void Move(string key, string newKey, LdapEntry entry)
    {
        static ImmutableDictionary<string, T> Rename<T>(ImmutableDictionary<string, T> all, string from, string to) =>
            all.TryGetValue(from, out var value) ? all.Remove(from).SetItem(to, value) : all;

        _state = _state with
        {
            Entries = _state.Entries.Remove(key).SetItem(newKey, entry),
            Changes = Rename(_state.Changes, key, newKey),
            LinkChanges = Rename(_state.LinkChanges, key, newKey),
            PasswordHistory = Rename(_state.PasswordHistory, key, newKey),
        };
    }

    /// <summary>Removes an entry, leaving a tombstone.</summary>
    private void Remove(string key)
    {
        if (ByKey(key) is not { } entry)
        {
            return;
        }

        var usn = _state.Usn + 1;
        var isDeleted = new PartialAttribute("isDeleted", "TRUE");

        // The deleted object keeps its objectGUID, or gets one that this server makes from the USN.
        if (entry.Attribute("objectGUID")?.FirstValue is not { Length: 16 } guid)
        {
            guid = new byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(guid.AsSpan(8), usn);
        }

        List<PartialAttribute> attributes =
        [
            .. entry.Attributes.Where(a => !a.Is(LdapServer.PasswordAttribute) && !a.Is("objectGUID")),
            new PartialAttribute("objectGUID", [guid]),
            isDeleted,
        ];
        if (DistinguishedName.Parent(entry.Dn) is { } parent)
        {
            attributes.Add(new PartialAttribute("lastKnownParent", parent));
        }

        var context = NamingContexts
            .Where(c => DistinguishedName.IsUnder(key, DistinguishedName.Normalize(c)!))
            .MaxBy(c => c.Length);
        var rdn = DistinguishedName.Split(entry.Dn)[0];
        var deletedDn = $"{rdn}\\0ADEL:{ActiveDirectory.GuidString(guid)},CN=Deleted Objects,{context}";
        var classes = entry.Attribute("objectClass");
        _state = _state with
        {
            Usn = usn,
            Entries = _state.Entries.Remove(key),
            Changes = _state.Changes.Remove(key),
            LinkChanges = _state.LinkChanges.Remove(key),
            PasswordHistory = _state.PasswordHistory.Remove(key),
            Tombstones = _state.Tombstones.Add(new Tombstone(
                entry with { Attributes = classes is null ? [isDeleted] : [isDeleted, classes] },
                usn,
                new LdapEntry(deletedDn, attributes))),
        };
    }

    /// <summary>
    /// What remains of a deleted entry: for DirSync, its DN and classes; for <c>LDAP_SERVER_SHOW_DELETED</c>, the
    /// deleted object as a domain controller shows it, null once restored.
    /// </summary>
    internal sealed record Tombstone(LdapEntry Entry, ulong Usn, LdapEntry? Deleted);

    /// <summary>A value added to a linked attribute, or removed from it.</summary>
    private sealed record LinkChange(string Attribute, byte[] Value, bool IsPresent, ulong Usn);

    /// <summary>All the directory holds, by normalized DN: a change makes a new one, so that a copy is free.</summary>
    private sealed record State
    {
        public ImmutableSortedDictionary<string, LdapEntry> Entries { get; init; } =
            ImmutableSortedDictionary.Create<string, LdapEntry>(StringComparer.Ordinal);

        public ImmutableList<string> NamingContexts { get; init; } = [];

        public ulong Usn { get; init; }

        /// <summary>For each entry, the USN of the last change of each attribute.</summary>
        public ImmutableDictionary<string, ImmutableSortedDictionary<string, ulong>> Changes { get; init; } =
            ImmutableDictionary<string, ImmutableSortedDictionary<string, ulong>>.Empty;

        /// <summary>In the order of the deletions.</summary>
        public ImmutableList<Tombstone> Tombstones { get; init; } = [];

        public ImmutableDictionary<string, ImmutableList<LinkChange>> LinkChanges { get; init; } =
            ImmutableDictionary<string, ImmutableList<LinkChange>>.Empty;

        /// <summary>The latest last.</summary>
        public ImmutableDictionary<string, ImmutableList<byte[]>> PasswordHistory { get; init; } =
            ImmutableDictionary<string, ImmutableList<byte[]>>.Empty;
    }
}
