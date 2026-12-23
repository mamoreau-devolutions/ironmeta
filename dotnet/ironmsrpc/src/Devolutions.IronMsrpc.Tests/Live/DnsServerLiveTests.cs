using System.Net;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DnsServer;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP, on a server with the DNS service, by one of its administrators. The first only reads. The second needs
/// <c>IRONMSRPC_TEST_DNS_CHANGES=1</c>: it makes a zone of its own in a file, <c>ironmsrpc-(random).test</c>, changes
/// records in that zone only, and deletes it. The server keeps the file, <c>ironmsrpc-(random).test.dns</c>, in its
/// <c>dns</c> folder.
/// </summary>
public class DnsServerLiveTests
{
    /// <summary>The types whose data has the layout that is described.</summary>
    private static readonly DnsRecordType[] Usual =
    [
        DnsRecordType.A, DnsRecordType.Aaaa, DnsRecordType.Ns, DnsRecordType.Cname, DnsRecordType.Ptr,
        DnsRecordType.Soa, DnsRecordType.Srv, DnsRecordType.Mx, DnsRecordType.Txt,
    ];

    [SkippableFact]
    public async Task ReadsZonesAndRecords()
    {
        await using var rpc = await ConnectAsync();
        var dns = new DnsClient(rpc) { ServerName = LiveServer.Host };
        var server = await dns.GetServerInfoAsync();
        Assert.Equal(2u, server.StructureVersion);
        Assert.Equal(server.LogLevel, await dns.QueryNumberAsync(null, "LogLevel"));

        foreach (var zone in await dns.GetZonesAsync(new DnsZoneFilter(DnsZoneFilters.Configured)))
        {
            Assert.False(string.IsNullOrEmpty(zone.Name));
            var info = await dns.GetZoneInfoAsync(zone.Name);
            Assert.Equal(zone.Type, info.Type);
            if (info.Type != DnsZoneType.Primary)
            {
                continue;
            }

            // Some pages of a zone that may be large.
            var (pages, hasSoa) = (0, false);
            await foreach (var nodes in dns.GetRecordPagesAsync(zone.Name, new("@", RecordScope.Subtree)))
            {
                foreach (var record in nodes.SelectMany(n => n.Records))
                {
                    hasSoa |= record.Type == DnsRecordType.Soa;
                    Assert.False(
                        Usual.Contains(record.Type) && record.Data is DnsRecordData.Raw,
                        $"type {record.Type} without its layout");
                }

                if (++pages == 20)
                {
                    break;
                }
            }

            Assert.True(hasSoa, "no SOA record in a primary zone");
        }

        IReadOnlyList<DnsTrustPoint> points;
        try
        {
            points = await dns.GetTrustPointsAsync();
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            // Servers before Windows Server 2012 do not know the operation.
            return;
        }

        foreach (var point in points)
        {
            await dns.GetTrustAnchorsAsync(point.Name!);
        }
    }

    [SkippableFact]
    public async Task ChangesAZoneOfItsOwn()
    {
        Skip.If(LiveServer.Require("IRONMSRPC_TEST_DNS_CHANGES") != "1", "IRONMSRPC_TEST_DNS_CHANGES is not 1");
        await using var rpc = await ConnectAsync();
        var dns = new DnsClient(rpc) { ServerName = LiveServer.Host };
        var zone = $"ironmsrpc-{Random.Shared.NextInt64():x16}.test";
        await dns.CreateZoneAsync(NewZone.Primary(zone, new ZoneStorage.File()));
        try
        {
            await ChangeRecordsAsync(dns, zone);
        }
        finally
        {
            await dns.DeleteZoneAsync(zone);
        }

        await Assert.ThrowsAsync<RpcException>(() => dns.GetZoneInfoAsync(zone));
    }

    private static async Task ChangeRecordsAsync(DnsClient dns, string zone)
    {
        var info = await dns.GetZoneInfoAsync(zone);
        Assert.Equal((DnsZoneType.Primary, false), (info.Type, info.IsDsIntegrated));
        (DnsText Node, DnsRecord Record)[] records =
        [
            ("host1", DnsRecord.A(3600, IPAddress.Parse("192.0.2.1"))),
            ("alias", DnsRecord.Cname(60, $"host1.{zone}.")),
            ("@", DnsRecord.Mx(60, 10, $"host1.{zone}.")),
            ("text", DnsRecord.Txt(60, "one", "two words")),
            ("a.sub", DnsRecord.A(60, IPAddress.Parse("192.0.2.2"))),
            ("h\u00F4te", DnsRecord.A(60, IPAddress.Parse("192.0.2.3"))),
        ];
        foreach (var (node, record) in records)
        {
            await dns.AddRecordAsync(zone, node, record);
        }

        var all = await dns.GetRecordsAsync(zone, new("@", RecordScope.Subtree));
        foreach (var (node, record) in records)
        {
            Assert.Contains(Assert.Single(all, n => n.Name.IsSameName(node)).Records, r => r.Data == record.Data);
        }

        var host = Assert.Single(await ReadAsync("host1"));
        Assert.Equal((3600u, true), (host.Ttl, host.IsStatic));
        var changed = host with { Data = new DnsRecordData.A(IPAddress.Parse("192.0.2.4")) };
        await dns.ReplaceRecordAsync(zone, "host1", host, changed);
        var now = Assert.Single(await ReadAsync("host1"));
        Assert.Equal(changed.Data, now.Data);
        await dns.DeleteRecordAsync(zone, "host1", now);
        var left = await dns.GetRecordsAsync(zone, new("@", RecordScope.Subtree));
        Assert.DoesNotContain(left, n => n.Name.IsSameName("host1") && n.Records.Count > 0);

        // The record is gone, and the server does not say so.
        await dns.DeleteRecordAsync(zone, "host1", now);

        await dns.DeleteRecordSetAsync(zone, "text", DnsRecordType.Txt);
        await dns.DeleteNodeAsync(zone, "sub", subtree: true);
        left = await dns.GetRecordsAsync(zone, new("@", RecordScope.Subtree));
        Assert.DoesNotContain(
            left, n => n.Name.ToString().EndsWith("sub", StringComparison.Ordinal) && n.Records.Count > 0);
        Assert.DoesNotContain(left, n => n.Name.IsSameName("text") && n.Records.Count > 0);
        await dns.PauseZoneAsync(zone);
        Assert.True((await dns.GetZoneInfoAsync(zone)).IsPaused);
        await dns.ResumeZoneAsync(zone);

        async Task<DnsList<DnsRecord>> ReadAsync(DnsText node) =>
            Assert.Single(await dns.GetRecordsAsync(zone, new(node, RecordScope.Node))).Records;
    }

    private static async Task<RpcClient> ConnectAsync()
    {
        var (host, options) = (LiveServer.Host, LiveServer.Options);
        try
        {
            return await RpcConnection.ConnectAsync(host, DnsServerManagement.Interface, options);
        }
        catch (RpcException e) when (e.Error == RpcError.EndpointNotFound)
        {
            Skip.If(true, "the server has no DNS service");
            throw;
        }
    }
}
