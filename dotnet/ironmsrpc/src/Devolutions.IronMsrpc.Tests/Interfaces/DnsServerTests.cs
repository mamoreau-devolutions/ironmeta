using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DnsServer;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;
using Dns = Devolutions.IronMsrpc.Interfaces.DnsServer.DnsServerManagement;
using PagingMode = Devolutions.IronMsrpc.Tests.Interfaces.DnsZoneServer.PagingMode;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The client against a DNS server in memory, over NTLM with packet privacy in both syntaxes, and through a proxy that
/// lets clients only read.
/// </summary>
public class DnsServerTests
{
    private const string Zone = "example.com";
    private static readonly IPAddress Master = IPAddress.Parse("192.0.2.1");

    private readonly DnsZoneServer _server = new();

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ServerAndZones(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(syntax);
        var dns = new DnsClient(rpc) { ServerName = "dns.example.com" };
        var server = await dns.GetServerInfoAsync();
        Assert.Equal((7u, "dns.example.com"), (server.LogLevel, server.ServerName));
        Assert.Equal(7u, await dns.QueryNumberAsync(null, "LogLevel"));
        Assert.Equal("dns.log", await dns.QueryTextAsync(null, "LogFilePath"));
        Assert.Equal([IPAddress.Loopback], await dns.QueryAddressesAsync(null, "Forwarders"));
        await FailsAsync(DnsError.InvalidProperty, () => dns.QueryNumberAsync(null, "Nothing"));
        await Assert.ThrowsAsync<WireFormatException>(() => dns.QueryNumberAsync(null, "LogFilePath"));

        var file = NewZone.Primary(Zone, new ZoneStorage.File());
        await dns.CreateZoneAsync(file);
        await FailsAsync(DnsError.ZoneAlreadyExists, () => dns.CreateZoneAsync(file));
        await dns.CreateZoneAsync(NewZone.Primary("ad.example.com", new ZoneStorage.DomainPartition()));
        await dns.CreateZoneAsync(NewZone.Secondary("copy.example", [Master], new ZoneStorage.File()));
        await dns.CreateZoneAsync(NewZone.Stub("stub.example", [Master], new ZoneStorage.File()));
        Assert.Equal(
            [
                ("ad.example.com", DnsZoneType.Primary, true),
                ("copy.example", DnsZoneType.Secondary, false),
                (Zone, DnsZoneType.Primary, false),
                ("stub.example", DnsZoneType.Stub, false),
            ],
            (await dns.GetZonesAsync(new DnsZoneFilter(DnsZoneFilters.Configured)))
                .Select(z => (z.Name!, z.Type, z.IsDsIntegrated)));
        Assert.Equal(2, (await dns.GetZonesAsync(new DnsZoneFilter(DnsZoneFilters.Primary))).Count);

        Assert.Equal([Master], (await dns.GetZoneInfoAsync("copy.example")).Masters!.Addresses);
        Assert.Null(await dns.QueryTextAsync("ad.example.com", "DatabaseFile"));
        await dns.PauseZoneAsync(Zone);
        Assert.True((await dns.GetZoneInfoAsync(Zone)).IsPaused);
        await dns.ResumeZoneAsync(Zone);
        Assert.False((await dns.GetZoneInfoAsync(Zone)).IsPaused);
        await dns.ReloadZoneAsync(Zone);

        // Each zone with the operation that also deletes its stored copy.
        _server.Calls.Clear();
        await dns.DeleteZoneAsync("ad.example.com");
        await dns.DeleteZoneAsync("stub.example");
        Assert.Equal(["DeleteZoneFromDs", "DeleteZone"], _server.Calls);
        await FailsAsync(DnsError.ZoneDoesNotExist, () => dns.DeleteZoneAsync("stub.example"));

        Assert.Equal(2, (await dns.GetTrustPointsAsync()).Count);
        Assert.Equal(DnsTrustPointState.Active, Assert.Single(await dns.GetTrustPointsAsync(".")).State);
        var anchor = Assert.Single(await dns.GetTrustAnchorsAsync("."));
        Assert.Equal(new DnsRecordData.Ds(7, 8, 2, [0xAA]), anchor.Record);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task Records(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(syntax);
        var dns = new DnsClient(rpc);
        await FillAsync(dns);
        await FailsAsync(
            DnsError.RecordAlreadyExists, () => dns.AddRecordAsync(Zone, "host1.example.com.", Host(1)));
        var node = Assert.Single(await dns.GetRecordsAsync(Zone, new RecordQuery("host1", RecordScope.Node)));
        Assert.Equal("host1", node.Name);
        Assert.Equal([Host(1)], node.Records);

        // A record with everything set, as the server has it.
        const string Odd = "h\u00F4te";
        var odd = new DnsRecord((DnsRecordType)65280, 1, new DnsRecordData.Raw([1, 2, 3]))
        {
            Flags = DnsRecordFlags.RankZone | DnsRecordFlags.AgingOn,
            Serial = 9,
            TimeStamp = 3_700_000,
            Reserved = 4,
        };
        _server.Zones[Zone].Nodes.Add(Odd, [odd, Host(9)]);
        var query = new RecordQuery(Odd, RecordScope.Node);
        var found = Assert.Single(await dns.GetRecordsAsync(Zone, query));
        Assert.Equal([odd, Host(9)], found.Records);
        await dns.DeleteRecordAsync(Zone, found.Name, found.Records[0]);
        await dns.ReplaceRecordAsync(Zone, found.Name, found.Records[1], Host(10));
        Assert.Equal([Host(10)], Assert.Single(await dns.GetRecordsAsync(Zone, query)).Records);
        await FailsAsync(DnsError.RecordDoesNotExist, () => dns.DeleteRecordAsync(Zone, found.Name, odd));

        await dns.DeleteRecordSetAsync(Zone, "d.sub", DnsRecordType.Txt);
        Assert.Empty(Assert.Single(await dns.GetRecordsAsync(Zone, new("d.sub", RecordScope.Node))).Records);
        await dns.DeleteNodeAsync(Zone, "sub");
        Assert.Single(await dns.GetRecordsAsync(Zone, new("sub", RecordScope.Node)));
        await dns.DeleteNodeAsync(Zone, "sub", subtree: true);
        await FailsAsync(
            DnsError.NameDoesNotExist, () => dns.GetRecordsAsync(Zone, new("sub", RecordScope.Node)));
        await FailsAsync(DnsError.ZoneDoesNotExist, () => dns.GetRecordsAsync("absent", new("absent")));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task Pages(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(syntax);
        var dns = new DnsClient(rpc);
        await FillAsync(dns);
        string[] first = ["@", "host1", "host2", "host3", "host4", "sub"];
        string[] all =
            [.. first, "a.sub", "b.sub", "d.sub", "deep.sub", "e.sub", "f.sub", "c.deep.sub"];
        foreach (var paging in (PagingMode[])[PagingMode.After, PagingMode.From])
        {
            _server.Paging = paging;
            var found = await dns.GetRecordsAsync(Zone, new(""));
            Assert.Equal(first, Names(found));

            // An empty node that leads to others.
            Assert.Equal((6u, 0), (found[5].ChildCount, found[5].Records.Count));

            // What is below a node may come before the next page of its siblings.
            Assert.Equal(all.Order(), Names(await dns.GetRecordsAsync(Zone, new("@", RecordScope.Subtree))).Order());
            var below = Names(await dns.GetRecordsAsync(Zone, new("sub.example.com.", RecordScope.Subtree)));
            Assert.Equal((8, "sub.example.com."), (below.Count, below[0]));
            Assert.Contains("c.deep.sub.example.com.", below);

            // The nodes without such a record are left out, but not what is below them.
            var texts = new RecordQuery("", RecordScope.Subtree) { Type = DnsRecordType.Txt };
            Assert.Equal(["d.sub", "e.sub", "f.sub"], Names(await dns.GetRecordsAsync(Zone, texts)));
        }

        var sizes = new List<int>();
        await foreach (var page in dns.GetRecordPagesAsync(Zone, new("")))
        {
            sizes.Add(page.Count);
        }

        Assert.Equal([4, 2], sizes);
        foreach (var paging in (PagingMode[])[PagingMode.Stuck, PagingMode.Cycle, PagingMode.Empty])
        {
            _server.Paging = paging;
            await Assert.ThrowsAsync<WireFormatException>(
                () => dns.GetRecordsAsync(Zone, new("")).WaitAsync(EchoService.Limit));
        }

        // The caller may stop, or cancel.
        _server.Paging = PagingMode.After;
        using var source = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in dns.GetRecordPagesAsync(Zone, new("")).WithCancellation(source.Token))
            {
                await source.CancelAsync();
            }
        });
    }

    /// <summary>A name that comes again is not listed again, nor what is below it.</summary>
    [Fact]
    public async Task NamesThatComeAgain()
    {
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr20);
        var dns = new DnsClient(rpc);
        await FillAsync(dns);
        var expected = Names(await dns.GetRecordsAsync(Zone, new("@", RecordScope.Subtree))).Order().ToList();
        _server.Paging = PagingMode.Repeat;
        Assert.Equal(expected, Names(await dns.GetRecordsAsync(Zone, new("@", RecordScope.Subtree))).Order());

        // A page without a new name is the end, whatever name it ends with.
        _server.Paging = PagingMode.Back;
        var pages = 0;
        await Assert.ThrowsAsync<WireFormatException>(async () =>
        {
            await foreach (var _ in dns.GetRecordPagesAsync(Zone, new("")))
            {
                pages++;
            }
        });
        Assert.Equal(2, pages);
    }

    [Fact]
    public async Task ALargeZone()
    {
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr20);
        var dns = new DnsClient(rpc);
        await FillAsync(dns);
        foreach (var number in Enumerable.Range(0, 3000))
        {
            _server.Zones[Zone].Nodes.Add($"n{number}.sub", [Host(1)]);
        }

        // The 13 that were there too.
        var found = await dns.GetRecordsAsync(Zone, new("@", RecordScope.Subtree));
        Assert.Equal(3013, found.Count);
    }

    /// <summary>What the server does not have, and stubs that are malformed on either side.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task Malformed(NdrSyntax syntax)
    {
        await using (var rpc = await ConnectAsync(syntax))
        {
            foreach (var opnum in (ushort[])[0, 1, 2, 3, 4, 10])
            {
                var error = await Assert.ThrowsAsync<RpcException>(
                    () => rpc.CallAsync(Dns.Interface, opnum, new byte[16]));
                Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (error.Error, error.Status));
            }

            byte[] stub = [.. Enumerable.Repeat((byte)0xFF, 16)];
            var fault = await Assert.ThrowsAsync<RpcException>(
                () => rpc.CallAsync(Dns.Interface, Dns.Operation2.Opnum, stub));
            Assert.Equal(RpcError.Fault, fault.Error);
        }

        // Bytes that are no nodes.
        var broken = new RpcService(Dns.Interface).Serve(Dns.EnumRecords2.Opnum, (call, _, _) =>
        {
            var encoder = new NdrEncoder(call.Syntax);
            encoder.WriteValue(U32, 20u);
            encoder.WriteValue(Unique(ConformantBytes), new byte[20]);
            encoder.WriteValue(U32, 0u);
            return ValueTask.FromResult(encoder.ToArray());
        });
        await using var other = await ConnectAsync(syntax, broken);
        await Assert.ThrowsAsync<WireFormatException>(() => new DnsClient(other).GetRecordsAsync(Zone, new("")));
    }

    /// <summary>
    /// A console behind a proxy lists zones and records, and changes nothing: with the proxy that authenticates the
    /// client, and with the one that relays.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReadOnlyThroughAProxy(bool terminates)
    {
        await using (var direct = await ConnectAsync(NdrSyntax.Ndr20))
        {
            await FillAsync(new DnsClient(direct));
        }

        _server.Calls.Clear();
        await using var rpc = await ConnectThroughProxyAsync(terminates);
        var dns = new DnsClient(rpc);
        Assert.Single(await dns.GetZonesAsync(new DnsZoneFilter(DnsZoneFilters.Configured)));
        Assert.Equal(2, (await dns.GetTrustPointsAsync()).Count);
        Assert.Equal(6, (await dns.GetRecordsAsync(Zone, new(""))).Count);
        Assert.Equal(7u, (await dns.GetServerInfoAsync()).LogLevel);

        Func<Task>[] calls =
        [
            () => dns.CreateZoneAsync(NewZone.Primary("other.example", new ZoneStorage.File())),
            () => dns.DeleteZoneAsync(Zone),
            () => dns.PauseZoneAsync(Zone),
            () => dns.AddRecordAsync(Zone, "host9", Host(9)),
            () => dns.DeleteRecordAsync(Zone, "host1", Host(1)),
            () => dns.DeleteNodeAsync(Zone, "sub", subtree: true),
            () => dns.ComplexOperationAsync(Zone, "ZoneStatistics", new DnsData.Number(1)),
            () => dns.ComplexOperationAsync(Zone, "ImportZoneSigningSettings", new DnsData.Null()),
            () => dns.ComplexOperationAsync(null, "NotInTheSpecification", new DnsData.Null()),
            () => rpc.CallAsync(Dns.ComplexOperation2, new DnsComplexOperationRequest()),
            () => rpc.CallAsync(Dns.Interface, Dns.ComplexOperation2.Opnum, new byte[] { 1, 2, 3 }),
            () => rpc.CallAsync(Dns.Interface, 2, new byte[64]),
            () => rpc.CallAsync(Dns.Interface, 14, new byte[64]),
        ];
        foreach (var call in calls)
        {
            var error = await Assert.ThrowsAsync<RpcException>(call);
            Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
        }

        // The server saw none of it.
        Assert.Empty(_server.Calls);
        Assert.Equal([Zone], _server.Zones.Keys);
    }

    private static DnsRecord Host(byte last) => DnsRecord.A(3600, new IPAddress([192, 0, 2, last]));

    private static List<string> Names(IReadOnlyList<ZoneNode> nodes) => [.. nodes.Select(n => n.Name.ToString())];

    private static async Task FillAsync(DnsClient dns)
    {
        await dns.CreateZoneAsync(NewZone.Primary(Zone, new ZoneStorage.File()));
        foreach (var (node, last) in ((string, byte)[])
        [
            ("host1", 1), ("host2", 2), ("host3", 3), ("host4", 4), ("a.sub", 5), ("b.sub", 6), ("c.deep.sub", 7),
        ])
        {
            await dns.AddRecordAsync(Zone, node, Host(last));
        }

        foreach (var label in (string[])["d", "e", "f"])
        {
            await dns.AddRecordAsync(Zone, $"{label}.sub", DnsRecord.Txt(60, label));
        }
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    private static async Task<RpcClient> ConnectAsync(NdrSyntax syntax, RpcService service)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(Dns.Interface)
        {
            Ndr64 = syntax == NdrSyntax.Ndr64,
            AuthLevel = AuthLevel.PacketPrivacy,
        };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(Dns.Interface).Syntax);
        return rpc;
    }

    private Task<RpcClient> ConnectAsync(NdrSyntax syntax) => ConnectAsync(syntax, _server.Service);

    private async Task<RpcClient> ConnectThroughProxyAsync(bool terminates)
    {
        var filter = new ReadOnlyFilter();
        var server = new RpcServer([_server.Service]);
        var (client, proxy) = DuplexStream.Create();
        if (terminates)
        {
            var options = new RpcServerOptions
            {
                Accounts = [ProxyFixture.Bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            };
            Run(RpcProxy.TerminateAsync(
                new StreamTransport(proxy),
                (_, bound, _) => TestServer.ConnectAsync(
                    server, new Devolutions.IronMsrpc.Connector.Binder(new BindConfig([.. bound]) { Ndr64 = false })),
                options,
                filter));
        }
        else
        {
            var (toServer, accepted) = DuplexStream.Create();
            Run(server.ServeAsync(new StreamTransport(accepted)));
            Run(RpcProxy.RelayAsync(new StreamTransport(proxy), new StreamTransport(toServer), new Relay(filter)));
        }

        var level = terminates ? AuthLevel.PacketPrivacy : AuthLevel.None;
        return await RpcClient
            .BindAsync(new StreamTransport(client), ProxyFixture.BinderFor(ProxyFixture.Bob, level, Dns.Interface))
            .WaitAsync(EchoService.Limit);

        // They end with the connection, however it ends.
        static void Run(Task task) => task.ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    /// <summary>
    /// Allows what reads, and the complex operations whose name in the stub is that of one that reads.
    /// </summary>
    private sealed class ReadOnlyFilter : RpcFilter
    {
        public override bool WantsStub(RequestInfo request) => IsComplex(request);

        public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub) =>
            request.Interface == Dns.Interface
            && (Dns.Operations.Reading.Contains(request.Opnum) || (IsComplex(request) && IsReading(request, stub)))
                ? Verdict.Allow
                : Verdict.Deny;

        private static bool IsComplex(RequestInfo request) =>
            request.Interface == Dns.Interface && request.Opnum == Dns.ComplexOperation2.Opnum;

        /// <summary>False without the stub, which a relay does not see when the client seals it.</summary>
        private static bool IsReading(RequestInfo request, ReadOnlyMemory<byte>? stub)
        {
            try
            {
                return stub is { } bytes && request.Syntax is { } syntax
                    && Dns.IsReadingComplexOperation(Dns.ComplexOperationName(syntax, bytes));
            }
            catch (WireFormatException)
            {
                return false;
            }
        }
    }
}
