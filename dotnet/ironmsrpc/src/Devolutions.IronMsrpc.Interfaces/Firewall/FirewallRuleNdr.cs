using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>
/// The structures of a rule, which are linked lists: <c>pNext</c>, then the fields of the version and those of the ones
/// before.
/// </summary>
/// <remarks>
/// <c>pNext</c> is the first pointer of a rule, so the whole next rule comes between the fields of a rule and what its
/// other pointers point to. On the wire that is the fields of all rules, then what they point to from the last rule to the
/// first: no recursion is needed, however long the list is.
/// </remarks>
internal sealed class FirewallRuleNdr
{
    private readonly FirewallRuleFormat _format;
    private readonly NdrStruct<Node> _node;

    private FirewallRuleNdr(FirewallRuleFormat format)
    {
        _format = format;
        _node = Struct<Node>()
            .Field(new NextType(), n => n.HasNext, (n, v) => n.HasNext = v);
        Add(U16, r => r.SchemaVersion, (r, v) => r.SchemaVersion = v);
        Add(Ref(WideString), r => r.Id, (r, v) => r.Id = v);
        Add(Text, r => r.Name, (r, v) => r.Name = v);
        Add(Text, r => r.Description, (r, v) => r.Description = v);
        Add(U32, r => (uint)r.Profiles, (r, v) => r.Profiles = (FirewallProfiles)v);
        Add(Enum16, r => (ushort)r.Direction, (r, v) => r.Direction = (FirewallDirection)v);
        Add(FirewallProtocol.Ndr, r => r.Protocol, (r, v) => r.Protocol = v);
        Add(FirewallAddresses.Ndr, r => r.LocalAddresses, (r, v) => r.LocalAddresses = v);
        Add(FirewallAddresses.Ndr, r => r.RemoteAddresses, (r, v) => r.RemoteAddresses = v);
        Add(List(Uuid), r => r.Interfaces, (r, v) => r.Interfaces = v);
        Add(U32, r => (uint)r.InterfaceTypes, (r, v) => r.InterfaceTypes = (FirewallInterfaceTypes)v);
        Add(Text, r => r.Application, (r, v) => r.Application = v);
        Add(Text, r => r.Service, (r, v) => r.Service = v);
        Add(Enum16, r => (ushort)r.Action, (r, v) => r.Action = (FirewallAction)v);
        Add(U16, r => (ushort)r.Flags, (r, v) => r.Flags = (FirewallRuleFlags)v);
        Add(Text, r => r.RemoteMachines, (r, v) => r.RemoteMachines = v);
        Add(Text, r => r.RemoteUsers, (r, v) => r.RemoteUsers = v);
        Add(Text, r => r.Group, (r, v) => r.Group = v);
        Add(List(FirewallPlatform.Ndr), r => r.Platforms, (r, v) => r.Platforms = v);
        Add(U32, r => r.Status.Value, (r, v) => r.Status = new(v));
        Add(Enum16, r => (ushort)r.Origin, (r, v) => r.Origin = (FirewallOrigin)v);
        Add(Text, r => r.GpoName, (r, v) => r.GpoName = v);
        Add(U32, r => r.Reserved, (r, v) => r.Reserved = v);
        if (format >= FirewallRuleFormat.V210)
        {
            Add(
                Unique(Conformant(FirewallRuleMetadata.Ndr)),
                r => r.Metadata is null ? null : [r.Metadata],
                SetMetadata);
        }

        if (format >= FirewallRuleFormat.V220)
        {
            Add(Text, r => r.LocalUsers, (r, v) => r.LocalUsers = v);
            Add(Text, r => r.PackageId, (r, v) => r.PackageId = v);
            Add(Text, r => r.LocalUserOwner, (r, v) => r.LocalUserOwner = v);
            Add(U32, r => (uint)r.TrustTuples, (r, v) => r.TrustTuples = (FirewallTrustTuples)v);
        }

        if (format >= FirewallRuleFormat.V224)
        {
            Add(Names, r => r.NetworkNames, (r, v) => r.NetworkNames = v!);
            Add(Text, r => r.SecurityRealm, (r, v) => r.SecurityRealm = v);
        }

        if (format >= FirewallRuleFormat.V225)
        {
            Add(U16, r => (ushort)r.Flags2, (r, v) => r.Flags2 = (FirewallRuleFlags2)v);
        }

        if (format >= FirewallRuleFormat.V226)
        {
            Add(Names, r => r.RemoteServerNames, (r, v) => r.RemoteServerNames = v!);
        }

        if (format >= FirewallRuleFormat.V227)
        {
            Add(Text, r => r.BinaryName, (r, v) => r.BinaryName = v);
            Add(U32, r => r.Compartment, (r, v) => r.Compartment = v);
        }

        if (format >= FirewallRuleFormat.V231)
        {
            Add(Uuid, r => r.ProviderContext, (r, v) => r.ProviderContext = v);
            Add(List(Uuid), r => r.RemoteDynamicKeywords, (r, v) => r.RemoteDynamicKeywords = v);
        }

        if (format >= FirewallRuleFormat.V233)
        {
            Add(Text, r => r.PackageFamilyName, (r, v) => r.PackageFamilyName = v);
        }
    }

    /// <summary>One rule, as a parameter.</summary>
    public static NdrType<FirewallRule> One(FirewallRuleFormat format) => new OneType(new(format));

    /// <summary>The number of rules and a pointer to the first one: two parameters.</summary>
    public static NdrType<FirewallRule[]> Counted(FirewallRuleFormat format) => new CountedType(new(format));

    /// <summary>
    /// <c>size_is((Reserved &amp; 1) ? 1 : 0)</c>; a server may leave out what it announces.
    /// </summary>
    private static void SetMetadata(FirewallRule rule, FirewallRuleMetadata[]? metadata)
    {
        if (metadata?.Length > (rule.MayHaveMetadata ? 1 : 0))
        {
            throw new WireFormatException($"{metadata.Length} metadata, for a rule with flags 0x{rule.Reserved:x}");
        }

        rule.Metadata = metadata is [var one] ? one : null;
    }

    private void Add<T>(NdrType<T> type, Func<FirewallRule, T> get, Action<FirewallRule, T> set) =>
        _node.Field(type, n => get(n.Rule), (n, v) => set(n.Rule, v));

    private void Encode(NdrEncoder encoder, FirewallRule[] rules)
    {
        foreach (var rule in rules)
        {
            ArgumentNullException.ThrowIfNull(rule);
            rule.CheckFits(_format);
        }

        var nodes = rules.Select((r, i) => new Node { Rule = r, HasNext = i + 1 < rules.Length }).ToArray();
        foreach (var node in nodes)
        {
            _node.EncodeInline(encoder, node);
        }

        for (var i = nodes.Length - 1; i >= 0; i--)
        {
            _node.EncodeDeferred(encoder, nodes[i]);
        }
    }

    /// <summary>
    /// Reads a list of <paramref name="count"/> rules, one or more. The pointers are only looked at for null: a list cannot
    /// go back to a rule, and one that goes on longer than its count is refused.
    /// </summary>
    private FirewallRule[] Decode(NdrDecoder decoder, uint count)
    {
        if (count > MaxRules)
        {
            throw new WireFormatException($"{count} rules, above {MaxRules}");
        }

        // The deferred phase goes from the last rule to the first: what the inline phase kept goes in this order too.
        var nodes = new List<(Node Node, int End)>();
        bool hasNext;
        do
        {
            var node = _node.DecodeInline(decoder);
            nodes.Add((node, decoder.DeferredCount));
            hasNext = node.HasNext;
        }
        while (hasNext && nodes.Count < count);
        if (hasNext || nodes.Count != count)
        {
            throw new WireFormatException(
                hasNext ? $"more than {count} rules" : $"{nodes.Count} rules, instead of {count}");
        }

        var kept = new ulong[decoder.DeferredCount];
        for (var i = 0; i < kept.Length; i++)
        {
            kept[i] = decoder.TakeDeferred();
        }

        for (var i = nodes.Count - 1; i >= 0; i--)
        {
            var (node, end) = nodes[i];
            for (var j = i == 0 ? 0 : nodes[i - 1].End; j < end; j++)
            {
                decoder.Defer(kept[j]);
            }

            _node.DecodeDeferred(decoder, ref node);
            node.Rule.Reading = new(_format, FirewallListFlags.None);
        }

        return [.. nodes.Select(n => n.Node.Rule)];
    }

    private sealed class Node
    {
        public FirewallRule Rule { get; init; } = new();

        public bool HasNext { get; set; }
    }

    /// <summary><c>pNext</c>, whose referent the list reads.</summary>
    private sealed class NextType : NdrType<bool>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, bool value) => encoder.WritePointer(value);

        public override bool DecodeInline(NdrDecoder decoder) => decoder.ReadPointer() != 0;
    }

    /// <summary>A parameter is alone: what it points to comes right after it, so all is in one phase.</summary>
    private sealed class OneType(FirewallRuleNdr rules) : NdrType<FirewallRule>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, FirewallRule value) => rules.Encode(encoder, [value]);

        public override FirewallRule DecodeInline(NdrDecoder decoder) => rules.Decode(decoder, 1)[0];
    }

    private sealed class CountedType(FirewallRuleNdr rules) : NdrType<FirewallRule[]>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, FirewallRule[] value)
        {
            ArgumentNullException.ThrowIfNull(value);
            encoder.WriteUInt32((uint)value.Length);
            encoder.WritePointer(value.Length > 0);
            rules.Encode(encoder, value);
        }

        public override FirewallRule[] DecodeInline(NdrDecoder decoder)
        {
            var count = decoder.ReadUInt32();
            return (decoder.ReadPointer() != 0, count) switch
            {
                (true, _) => rules.Decode(decoder, count),
                (false, 0) => [],
                _ => throw new WireFormatException($"no rules, instead of {count}"),
            };
        }
    }
}
