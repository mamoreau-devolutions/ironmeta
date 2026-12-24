using System.Collections.Concurrent;
using System.Net;
using Devolutions.IronMsrpc.Interfaces.DnsServer;
using Devolutions.IronMsrpc.Server;
using Dns = Devolutions.IronMsrpc.Interfaces.DnsServer.DnsServerManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A DNS server with its zones and records in memory, as far as its management goes.</summary>
internal sealed class DnsZoneServer
{
    /// <summary>The children in a page.</summary>
    private const int PageSize = 3;

    public DnsZoneServer() => Service = new RpcService(Dns.Interface)
        .Serve(Dns.Operation2, (_, r) => Operate(r))
        .Serve(Dns.Query2, (_, r) => Respond(Query(r)))
        .Serve(Dns.ComplexOperation2, (_, r) => Respond(OperateComplex(r)))
        .Serve(Dns.EnumRecords2, (_, r) => EnumRecords(r))
        .Serve(Dns.UpdateRecord2, (_, r) => Update(r));

    /// <summary>How the enumeration of records behaves.</summary>
    public enum PagingMode
    {
        /// <summary>A page goes on after the start child.</summary>
        After,

        /// <summary>A page starts with the start child again, and with the node.</summary>
        From,

        /// <summary>Every page is the first one.</summary>
        Stuck,

        /// <summary>The pages take turns.</summary>
        Cycle,

        /// <summary>More data, and none in the page.</summary>
        Empty,

        /// <summary>The children of a page come twice, but for its last one.</summary>
        Repeat,

        /// <summary>After the last child comes the first one alone, then all again.</summary>
        Back,
    }

    public RpcService Service { get; }

    public PagingMode Paging { get; set; }

    /// <summary>The names of the operations that act, in order.</summary>
    public ConcurrentQueue<string> Calls { get; } = [];

    public SortedDictionary<string, StoredZone> Zones { get; } = new(StringComparer.Ordinal);

    private static DnsDataResponse Respond((DnsData? Data, uint Status) result) =>
        new() { Data = result.Data ?? new DnsData.Null(), Status = result.Status };

    private static string Lower(DnsText? name) => name?.ToString().ToLowerInvariant() ?? "";

    private uint Operate(DnsOperationRequest request)
    {
        var zone = Lower(request.Zone);
        var operation = request.Operation!.ToString();
        Calls.Enqueue(operation);
        if ((operation, request.Data) is ("ZoneCreate", DnsData.ZoneCreate { Value: { } info }))
        {
            Assert.Equal("", zone);
            if (info.Type != DnsZoneType.Primary && info.Masters is null)
            {
                return DnsError.ZoneRequiresMasterIP;
            }

            var created = new StoredZone(info);
            created.Nodes.Add("", [DnsRecord.Ns(3600, "dns.example.com.")]);
            return Zones.TryAdd(Lower(info.Name), created) ? DnsError.Success : DnsError.ZoneAlreadyExists;
        }

        if (!Zones.TryGetValue(zone, out var stored))
        {
            return DnsError.ZoneDoesNotExist;
        }

        switch (operation, request.Data)
        {
            case ("DeleteZone", DnsData.Null { Value: null }):
                Zones.Remove(zone);
                break;
            case ("DeleteZoneFromDs", DnsData.Null { Value: null }):
                if (!stored.Info.IsDsIntegrated)
                {
                    return DnsError.InvalidZoneType;
                }

                Zones.Remove(zone);
                break;
            case ("PauseZone" or "ResumeZone", DnsData.Null { Value: null }):
                stored.IsPaused = operation == "PauseZone";
                break;
            case ("ReloadZone", DnsData.Null { Value: null }):
                break;
            case ("DeleteNode", DnsData.NameAndParameter { Value: { } data }):
                if (StoredZone.Relative(zone, Lower(data.Name)) is not { } node)
                {
                    return DnsError.NameNotInZone;
                }

                if (data.Parameter != 0)
                {
                    foreach (var name in stored.Nodes.Keys
                        .Where(n => n == node || n.EndsWith($".{node}", StringComparison.Ordinal)).ToList())
                    {
                        stored.Nodes.Remove(name);
                    }
                }
                else if (stored.Children(node).Count == 0)
                {
                    stored.Nodes.Remove(node);
                }

                break;
            case ("DeleteRecordSet", DnsData.NameAndParameter { Value: { } data }):
                if (StoredZone.Relative(zone, Lower(data.Name)) is not { } owner)
                {
                    return DnsError.NameNotInZone;
                }

                if (stored.Nodes.TryGetValue(owner, out var records))
                {
                    records.RemoveAll(r => (uint)r.Type == data.Parameter || data.Parameter == (uint)DnsRecordType.All);
                }

                break;
            default:
                return DnsError.InvalidParameter;
        }

        return DnsError.Success;
    }

    private (DnsData?, uint) Query(DnsQueryRequest request)
    {
        var property = request.Operation!.ToString();
        if (request.Zone is null)
        {
            return property switch
            {
                "ServerInfo" => (
                    new DnsData.ServerInfo(new DnsServerInfo { ServerName = "dns.example.com", LogLevel = 7 }), 0),
                "LogLevel" => (new DnsData.Number(7), 0),
                "LogFilePath" => (new DnsData.WideText("dns.log"), 0),
                "Forwarders" => (new DnsData.Addresses(new DnsAddressArray([IPAddress.Loopback])), 0),
                _ => (null, DnsError.InvalidProperty),
            };
        }

        if (!Zones.TryGetValue(Lower(request.Zone), out var stored))
        {
            return (null, DnsError.ZoneDoesNotExist);
        }

        var info = stored.Info;
        return property switch
        {
            "DsIntegrated" => (new DnsData.Number(info.IsDsIntegrated ? 1u : 0), 0),
            "DatabaseFile" => (new DnsData.Text(info.DataFile), 0),
            "ZoneInfo" => (
                new DnsData.ZoneInfo(new DnsZoneInfo
                {
                    Name = info.Name,
                    Type = info.Type,
                    IsPaused = stored.IsPaused,
                    IsDsIntegrated = info.IsDsIntegrated,
                    DataFile = info.DataFile,
                    Masters = info.Masters,
                }),
                0),
            _ => (null, DnsError.InvalidProperty),
        };
    }

    private (DnsData?, uint) OperateComplex(DnsComplexOperationRequest request)
    {
        switch (request.Operation!.ToString(), request.Data)
        {
            case ("EnumZones2", DnsData.ZoneFilter { Value: { } filter }):
                var zones = Zones.Where(z => filter.Filters.HasFlag(z.Value.Info.Type switch
                {
                    DnsZoneType.Primary => DnsZoneFilters.Primary,
                    DnsZoneType.Secondary => DnsZoneFilters.Secondary,
                    _ => DnsZoneFilters.Stub,
                })).Select(z => new DnsZone
                {
                    Name = z.Key,
                    Flags = z.Value.Info.IsDsIntegrated ? DnsZoneFlags.DsIntegrated : DnsZoneFlags.None,
                    Type = z.Value.Info.Type,
                    Version = 0x32,
                });
                return (new DnsData.Zones(new DnsZoneList { Items = [.. zones] }), 0);
            case ("EnumerateTrustPoints", DnsData.Text { Value: var name }):
                var points = ((string[])[".", "example.com."])
                    .Where(p => name is null || name == p)
                    .Select(p => new DnsTrustPoint { Name = p, State = DnsTrustPointState.Active });
                return (new DnsData.TrustPoints(new DnsTrustPointList { Items = [.. points] }), 0);
            case ("EnumerateTrustAnchors", DnsData.Text { Value: not null }):
                var anchor = new DnsTrustAnchor
                {
                    Type = DnsRecordType.Ds,
                    State = DnsTrustAnchorState.Valid,
                    Data = [7, 0, 8, 2, 0xAA],
                };
                return (new DnsData.TrustAnchors(new DnsTrustAnchorList { Items = [anchor] }), 0);
            default:
                Calls.Enqueue(request.Operation.ToString());
                return (null, DnsError.InvalidParameter);
        }
    }

    private DnsEnumRecordsResponse EnumRecords(DnsEnumRecordsRequest request)
    {
        var zone = Lower(request.Zone);
        if (!Zones.TryGetValue(zone, out var stored))
        {
            return new DnsEnumRecordsResponse { Status = DnsError.ZoneDoesNotExist };
        }

        var node = StoredZone.Relative(zone, Lower(request.Node))!;
        var children = stored.Children(node);
        if (!stored.Nodes.ContainsKey(node) && children.Count == 0)
        {
            return new DnsEnumRecordsResponse { Status = DnsError.NameDoesNotExist };
        }

        if (Paging == PagingMode.Empty)
        {
            return new DnsEnumRecordsResponse { Status = DnsError.MoreData };
        }

        var start = Paging == PagingMode.Stuck || request.StartChild is null ? null : Lower(request.StartChild);
        var nodes = new List<DnsNode>();
        if ((start is null || Paging == PagingMode.From)
            && !request.Selection.HasFlag(DnsRecordSelection.OnlyChildren))
        {
            nodes.Add(stored.Node(node, "", request.RecordType));
        }

        if (request.Selection.HasFlag(DnsRecordSelection.NoChildren))
        {
            return new DnsEnumRecordsResponse { Nodes = nodes };
        }

        var left = children
            .Where(c => start is null || string.CompareOrdinal(c, start) is var order
                && (order > 0 || (order == 0 && Paging == PagingMode.From)))
            .ToList();
        if (left.Count == 0 && Paging is (PagingMode.Cycle or PagingMode.Back))
        {
            left = Paging == PagingMode.Back ? [children.Min!] : [.. children];
        }

        var isMore = left.Count > PageSize || Paging is PagingMode.Stuck or PagingMode.Cycle or PagingMode.Back;
        nodes.AddRange(left.Take(PageSize).Select(c => stored.Node(node, c, request.RecordType)));
        if (Paging == PagingMode.Repeat)
        {
            nodes.InsertRange(nodes.Count - 1, nodes.Where(n => !n.Name.IsZoneRoot).SkipLast(1).ToList());
        }

        return new DnsEnumRecordsResponse { Nodes = nodes, Status = isMore ? DnsError.MoreData : DnsError.Success };
    }

    private uint Update(DnsUpdateRecordRequest request)
    {
        Calls.Enqueue("R_DnssrvUpdateRecord2");
        var zone = Lower(request.Zone);
        if (!Zones.TryGetValue(zone, out var stored))
        {
            return DnsError.ZoneDoesNotExist;
        }

        if (StoredZone.Relative(zone, Lower(request.Node)) is not { } node)
        {
            return DnsError.NameNotInZone;
        }

        Assert.False(request.Add is null && request.Delete is null, "an empty node");
        if (request.Delete is { } delete)
        {
            // Unlike Windows, it tells when there is no such record.
            if (!stored.Nodes.TryGetValue(node, out var records) || !records.Remove(delete))
            {
                return DnsError.RecordDoesNotExist;
            }

            if (records.Count == 0)
            {
                stored.Nodes.Remove(node);
            }
        }

        if (request.Add is { } add)
        {
            if (!stored.Nodes.TryGetValue(node, out var records))
            {
                stored.Nodes.Add(node, records = []);
            }

            if (records.Contains(add))
            {
                return DnsError.RecordAlreadyExists;
            }

            records.Add(add);
        }

        return DnsError.Success;
    }

    internal sealed class StoredZone(DnsZoneCreateInfo info)
    {
        public DnsZoneCreateInfo Info => info;

        public bool IsPaused { get; set; }

        /// <summary>By the name relative to the zone, empty for its root.</summary>
        public Dictionary<string, List<DnsRecord>> Nodes { get; } = [];

        /// <summary>The name relative to the zone; null for one that is not in it.</summary>
        public static string? Relative(string zone, string node)
        {
            if (node is "@" or "" || node == $"{zone}.")
            {
                return "";
            }

            return !node.EndsWith('.') ? node
                : node.EndsWith($".{zone}.", StringComparison.Ordinal) ? node[..^(zone.Length + 2)]
                : null;
        }

        public SortedSet<string> Children(string node) => new(
            Nodes.Keys
                .Where(n => node.Length == 0 ? n.Length > 0 : n.EndsWith($".{node}", StringComparison.Ordinal))
                .Select(n => node.Length == 0 ? n : n[..^(node.Length + 1)])
                .Select(n => n[(n.LastIndexOf('.') + 1)..]),
            StringComparer.Ordinal);

        public DnsNode Node(string node, string label, DnsRecordType type)
        {
            var name = label.Length == 0 ? node : node.Length == 0 ? label : $"{label}.{node}";
            return new DnsNode
            {
                Name = label,
                ChildCount = (uint)Children(name).Count,
                Records = [.. Nodes.GetValueOrDefault(name, [])
                    .Where(r => type == DnsRecordType.All || r.Type == type)],
            };
        }
    }
}
