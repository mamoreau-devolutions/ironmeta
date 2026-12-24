using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>How far an enumeration of records goes.</summary>
public enum RecordScope
{
    /// <summary>The node alone.</summary>
    Node,

    /// <summary>
    /// The node and its children, as a console shows a folder. A child tells how many children it has.
    /// </summary>
    Children,

    /// <summary>The node and all below it.</summary>
    Subtree,
}

/// <summary>Which records to list.</summary>
/// <param name="Node">
/// Relative to the zone, or absolute with a dot at the end. Empty or <c>@</c> is the root of the zone.
/// </param>
/// <param name="Scope">How far below the node to go.</param>
public sealed record RecordQuery(DnsText Node, RecordScope Scope = RecordScope.Children)
{
    /// <summary>
    /// Only the records of a type. In a <see cref="RecordScope.Subtree"/> only the nodes that have one are listed.
    /// </summary>
    public DnsRecordType Type { get; init; } = DnsRecordType.All;

    /// <summary>
    /// The data to select: by default every record of the zone and the glue of its delegations. The cache
    /// (<c>..Cache</c>) and the root hints (<c>..RootHints</c>) need <see cref="DnsRecordSelection.CacheData"/> and
    /// <see cref="DnsRecordSelection.RootHintData"/> instead. The scope decides about the children.
    /// </summary>
    public DnsRecordSelection Selection { get; init; } =
        DnsRecordSelection.AuthorityData | DnsRecordSelection.GlueData;
}

/// <summary>A node of a zone with its records.</summary>
/// <param name="Name">
/// The name for the calls that change records: relative to the zone, <c>@</c> for its root, or absolute when the
/// query was.
/// </param>
/// <param name="Flags">What the node is.</param>
/// <param name="ChildCount">How many children the node has.</param>
/// <param name="Records">Its records.</param>
public sealed record ZoneNode(DnsText Name, DnsRecordFlags Flags, uint ChildCount, DnsList<DnsRecord> Records);

/// <summary>
/// The pages of an enumeration, one call for each. A node comes before what is below it. What is below may come
/// before the next page of the siblings of the node.
/// </summary>
internal sealed class RecordPages
{
    /// <summary>
    /// What a server can name: more than 255 bytes, since the text of a label may have escapes.
    /// </summary>
    private const int MaxName = 1024;

    private const DnsRecordSelection ChildrenMask = DnsRecordSelection.NoChildren | DnsRecordSelection.OnlyChildren;

    private readonly DnsClient _client;
    private readonly DnsText _zone;
    private readonly RecordQuery _query;

    /// <summary>The nodes to visit.</summary>
    private readonly Stack<Current> _pending = new();

    private RecordPages(DnsClient client, DnsText zone, RecordQuery query) =>
        (_client, _zone, _query) = (client, zone, query);

    private bool IsSubtree => _query.Scope == RecordScope.Subtree;

    /// <summary>The pages that have a node.</summary>
    public static async IAsyncEnumerable<IReadOnlyList<ZoneNode>> ReadAsync(
        DnsClient client,
        DnsText zone,
        RecordQuery query,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var pages = new RecordPages(client, zone, query);
        pages._pending.Push(new Current(query.Node.IsZoneRoot ? DnsText.ZoneRoot : query.Node, false));
        while (pages._pending.TryPop(out var current))
        {
            var nodes = await pages.ReadAsync(current, cancellationToken).ConfigureAwait(false);
            if (nodes.Count > 0)
            {
                yield return nodes;
            }
        }
    }

    private DnsRecordSelection Selection(bool isOnlyChildren)
    {
        var data = _query.Selection & ~ChildrenMask;
        return _query.Scope == RecordScope.Node ? data | DnsRecordSelection.NoChildren
            : isOnlyChildren ? data | DnsRecordSelection.OnlyChildren
            : data;
    }

    private async Task<IReadOnlyList<ZoneNode>> ReadAsync(Current current, CancellationToken cancellationToken)
    {
        // A server may leave out the nodes without a record of the type, and with them what is below.
        var response = await _client.EnumRecordsAsync(
            _zone,
            current.Node,
            current.Start,
            IsSubtree ? DnsRecordType.All : _query.Type,
            Selection(current.IsOnlyChildren),
            cancellationToken).ConfigureAwait(false);

        var isFirst = current.Start is null;
        if (response.Status == DnsError.MoreData)
        {
            // From a name that came before, the same would come again.
            var last = response.Nodes.Count > 0 ? response.Nodes[^1].Name : DnsText.Empty;
            if (last.IsZoneRoot || current.Names.Contains(last))
            {
                throw new WireFormatException($"the enumeration of {current.Node} in {_zone} does not advance");
            }

            current.Start = last;
            _pending.Push(current);
        }

        // The specification does not say whether a page starts with the child that it was asked to go on from.
        IReadOnlyList<DnsNode> nodes =
            [.. response.Nodes.Where(n => n.Name.IsZoneRoot ? isFirst : current.Names.Add(n.Name))];
        var found = new List<ZoneNode>(nodes.Count);
        var below = new List<Current>();
        foreach (var node in nodes)
        {
            var isChild = !node.Name.IsZoneRoot;
            var name = isChild ? node.Name.Below(current.Node) : current.Node;
            var records = node.Records;
            if (IsSubtree)
            {
                if (isChild && node.ChildCount > 0)
                {
                    if (name.Length > MaxName)
                    {
                        throw new WireFormatException($"the name of a node has {name.Length} bytes");
                    }

                    below.Add(new Current(name, true));
                }

                if (_query.Type != DnsRecordType.All)
                {
                    records = [.. records.Where(r => r.Type == _query.Type)];
                    if (records.Count == 0)
                    {
                        continue;
                    }
                }
            }

            found.Add(new ZoneNode(name, node.Flags, node.ChildCount, records));
        }

        // The first one is the next.
        for (var i = below.Count - 1; i >= 0; i--)
        {
            _pending.Push(below[i]);
        }

        return found;
    }

    /// <summary>A node whose enumeration has begun.</summary>
    /// <param name="node">The node.</param>
    /// <param name="isOnlyChildren">Whether the node itself came with its parent.</param>
    private sealed class Current(DnsText node, bool isOnlyChildren)
    {
        public DnsText Node => node;

        public bool IsOnlyChildren => isOnlyChildren;

        /// <summary>The last child of the page before.</summary>
        public DnsText? Start { get; set; }

        /// <summary>The children so far: a server that comes back to them would never end.</summary>
        public HashSet<DnsText> Names { get; } = new(DnsText.NameComparer);
    }
}
