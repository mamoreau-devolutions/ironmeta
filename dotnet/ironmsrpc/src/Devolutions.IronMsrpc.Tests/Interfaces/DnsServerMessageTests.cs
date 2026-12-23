using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.DnsServer;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;
using Data = Devolutions.IronMsrpc.Interfaces.DnsServer.DnsRecordData;
using Dns = Devolutions.IronMsrpc.Interfaces.DnsServer.DnsServerManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The messages of the DNS server management, with the vectors of the Rust tests: the examples of MS-DNSP 4, and
/// layouts worked out by hand from its section 2.2.
/// </summary>
public class DnsServerMessageTests
{
    private static readonly IPAddress Address = IPAddress.Parse("192.0.2.1");
    private static readonly IPAddress AddressV6 = IPAddress.Parse("2001:db8::1");
    private static readonly DateTime Time = DateTime.FromFileTimeUtc(133_000_000_000_000_000);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Fact]
    public void Interface()
    {
        Assert.Equal(new SyntaxId("50abc2a4-574d-40b3-9d66-ee4fd5fba076", 5, 0), Dns.Interface);
        Assert.Equal(
            [5, 6, 7, 8, 9],
            [
                Dns.Operation2.Opnum, Dns.Query2.Opnum, Dns.ComplexOperation2.Opnum, Dns.EnumRecords2.Opnum,
                Dns.UpdateRecord2.Opnum,
            ]);

        // All the operations of the specification, each once.
        Assert.Equal(
            Enumerable.Range(0, 19),
            Dns.Operations.Reading.Concat(Dns.Operations.Acting).Order().Select(o => (int)o));
        Assert.Subset<ushort>(Dns.Operations.Acting.ToHashSet(), new HashSet<ushort> { 2, 7, 14 });
        Assert.True(Dns.IsReadingComplexOperation("enumzones2"));
        Assert.False(Dns.IsReadingComplexOperation("ZoneStatistics"));
        Assert.False(Dns.IsReadingComplexOperation(""));
        Assert.False(Dns.IsReadingComplexOperation(null));

        // The Kelvin sign is no K.
        Assert.False(Dns.IsReadingComplexOperation("Enumerate\u212AeyStorageProviders"));
    }

    /// <summary>The query of MS-DNSP 4.1.</summary>
    [Theory]
    [InlineData(
        NdrSyntax.Ndr20,
        "00000700 00000000 00000200 04000000 00000000 04000000 64006E0073000000 00000000"
            + "04000200 09000000 00000000 09000000 4C6F674C6576656C 00")]
    [InlineData(
        NdrSyntax.Ndr64,
        "00000700 00000000 0000020000000000 0400000000000000 0000000000000000 0400000000000000 64006E0073000000"
            + "0000000000000000"
            + "0400020000000000 0900000000000000 0000000000000000 0900000000000000 4C6F674C6576656C 00")]
    public void Query(NdrSyntax syntax, string hex)
    {
        var stub = Hex(hex);
        Assert.Equal(
            stub,
            Dns.Query2.Request.Encode(syntax, new DnsQueryRequest { ServerName = "dns", Operation = "LogLevel" }));
        var request = Dns.Query2.Request.Decode(syntax, stub);
        Assert.Equal((DnsRequest.LonghornVersion, 0u), (request.ClientVersion, request.SettingFlags));
        Assert.Equal(("dns", null, "LogLevel"), (request.ServerName, request.Zone, request.Operation));
    }

    /// <summary>
    /// A DWORD is in the union itself, which NDR64 aligns to 8, also between its discriminant and its arm.
    /// </summary>
    [Theory]
    [InlineData(NdrSyntax.Ndr20, "01000000 01000000 31F30000 00000000")]
    [InlineData(NdrSyntax.Ndr64, "01000000 00000000 01000000 00000000 31F30000 00000000")]
    public void NumberResponse(NdrSyntax syntax, string hex)
    {
        var stub = Hex(hex);
        Assert.Equal(
            stub, Dns.Query2.Response.Encode(syntax, new DnsDataResponse { Data = new DnsData.Number(0xF331) }));
        var response = Dns.Query2.Response.Decode(syntax, stub);
        Assert.Equal((new DnsData.Number(0xF331), 0u), (response.Data, response.Status));
    }

    /// <summary>The record of MS-DNSP 4.5: host1 in example.com, 1.2.3.4, one hour.</summary>
    [Theory]
    [InlineData(
        NdrSyntax.Ndr20,
        "00000700 00000000 00000000"
            + "00000200 0C000000 00000000 0C000000 6578616D706C652E636F6D00"
            + "06000000 00000000 06000000 686F73743100 0000"
            + "04000200 04000000 0400 0100 F0000000 00000000 100E0000 00000000 00000000 01020304 00000000")]
    [InlineData(
        NdrSyntax.Ndr64,
        "00000700 00000000 0000000000000000"
            + "0000020000000000 0C00000000000000 0000000000000000 0C00000000000000 6578616D706C652E636F6D00 00000000"
            + "0600000000000000 0000000000000000 0600000000000000 686F73743100 0000"
            + "0400020000000000 0400000000000000"
            + "0400 0100 F0000000 00000000 100E0000 00000000 00000000 01020304 00000000 0000000000000000")]
    public void Update(NdrSyntax syntax, string hex)
    {
        var stub = Hex(hex);
        var record = DnsRecord.A(3600, IPAddress.Parse("1.2.3.4"));
        var request = new DnsUpdateRecordRequest { Zone = "example.com", Node = "host1", Add = record };
        Assert.Equal(stub, Dns.UpdateRecord2.Request.Encode(syntax, request));
        var decoded = Dns.UpdateRecord2.Request.Decode(syntax, stub);
        Assert.Equal(("example.com", "host1"), (decoded.Zone, decoded.Node));
        Assert.Equal((record, null), (decoded.Add, decoded.Delete));
    }

    /// <summary>A zone list with one zone in the directory.</summary>
    [Fact]
    public void ZoneList()
    {
        var zone = new DnsZone
        {
            Name = "a.b",
            Flags = DnsZoneFlags.DsIntegrated,
            DynamicUpdate = DnsDynamicUpdate.Secure,
            Type = DnsZoneType.Primary,
            Version = 0x32,
            PartitionFlags = DnsPartitionFlags.DomainDefault | DnsPartitionFlags.Enlisted,
            Partition = "d.b",
        };
        Assert.True(zone is { IsDsIntegrated: true, IsPaused: false, IsReverse: false });
        var stub = Hex(
            "1B000000 1B000000 00000200 01000000 01000000 00000000 01000000 04000200"
            + "01000000 00000000 08000200 90000000 01 32 0000 14000000 0C000200"
            + "04000000 00000000 04000000 61002E0062000000 04000000 00000000 04000000 642E6200 00000000");
        var response = new DnsDataResponse { Data = new DnsData.Zones(new DnsZoneList { Items = [zone] }) };
        Assert.Equal(stub, Dns.Query2.Response.Encode(NdrSyntax.Ndr20, response));
        var decoded = Dns.Query2.Response.Decode(NdrSyntax.Ndr20, stub);
        Assert.Equal(stub, Dns.Query2.Response.Encode(NdrSyntax.Ndr20, decoded));
        zone = Assert.Single(Assert.IsType<DnsData.Zones>(decoded.Data).Value!.Items)!;
        Assert.Equal(("a.b", "d.b", DnsZoneType.Primary), (zone.Name, zone.Partition, zone.Type));
        Assert.Equal((DnsDynamicUpdate.Secure, (DnsZoneFlags)0x90), (zone.DynamicUpdate, zone.Flags));
    }

    [Fact]
    public void Addresses()
    {
        var array = new DnsAddressArray([Address, AddressV6]);
        Assert.Equal(2u, array.MaxCount);
        Assert.Equal(Hex("02000000 C0000201 0000000000000000"), array.Entries[0].SocketAddress[..16]);
        Assert.Equal(
            Hex("17000000 00000000 20010DB8000000000000000000000001"), array.Entries[1].SocketAddress[..24]);
        Assert.Equal((16u, 28u), (array.Entries[0].User[0], array.Entries[1].User[0]));
        Assert.Equal([Address, AddressV6], array.Addresses);
        Assert.Null(new DnsAddress().Address);

        byte[] old = [1, 0, 0, 0, 1, 0, 0, 0, 192, 0, 2, 1];
        var decoded = DnsIPv4Array.Ndr.Decode(NdrSyntax.Ndr20, old);
        Assert.Equal([Address], decoded.Addresses);
        Assert.Equal(old, DnsIPv4Array.Ndr.Encode(NdrSyntax.Ndr20, decoded));
        Assert.Throws<ArgumentException>(
            () => DnsIPv4Array.Ndr.Encode(NdrSyntax.Ndr20, new DnsIPv4Array { Addresses = [AddressV6] }));
    }

    /// <summary>
    /// Every arm in both directions, and cut at every length or with a wrong byte: an error or a value, never a crash.
    /// </summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void DataRoundTripsAndHostileInput(NdrSyntax syntax)
    {
        foreach (var data in AllData())
        {
            var response = new DnsDataResponse { Data = data, Status = 5 };
            var stub = Dns.Query2.Response.Encode(syntax, response);
            var decoded = Dns.Query2.Response.Decode(syntax, stub);
            Assert.Equal((data.GetType(), 5u), (decoded.Data.GetType(), decoded.Status));
            Assert.Equal(stub, Dns.Query2.Response.Encode(syntax, decoded));
            CheckHostile(Dns.Query2.Response, syntax, stub);

            var operation = new DnsOperationRequest
            {
                ServerName = "dns",
                Zone = "example.com",
                Context = 3,
                Operation = DnsOperation.ZoneCreate,
                Data = data,
            };
            stub = Dns.Operation2.Request.Encode(syntax, operation);
            operation = Dns.Operation2.Request.Decode(syntax, stub);
            Assert.Equal((3u, "ZoneCreate"), (operation.Context, operation.Operation));
            Assert.Equal(stub, Dns.Operation2.Request.Encode(syntax, operation));

            var complex = new DnsComplexOperationRequest
            {
                ServerName = "dns",
                Operation = DnsOperation.EnumZones2,
                Data = data,
            };
            stub = Dns.ComplexOperation2.Request.Encode(syntax, complex);
            Assert.Equal("EnumZones2", Dns.ComplexOperationName(syntax, stub));
            complex = Dns.ComplexOperation2.Request.Decode(syntax, stub);
            Assert.Equal(stub, Dns.ComplexOperation2.Request.Encode(syntax, complex));
        }
    }

    [Fact]
    public void InformationFields()
    {
        var info = Decode<DnsData.ServerInfo>().Value!;
        Assert.Equal(
            (2u, true, "dns.example.com", "dns.log"),
            (info.StructureVersion, info.IsDsAvailable, info.ServerName, info.LogFilePath));
        Assert.Equal([Address, AddressV6], info.ListenAddresses!.Addresses);
        Assert.Equal((5u, true, true), (info.LogLevel, info.IsReadOnlyDomainController, info.DefaultAgingState));
        Assert.Equal<DnsText?[]>([null, "x", null, null, null, null], info.Extensions);
        Assert.Equal([1u, 2, 3], info.ReservedValues);
        var zone = Decode<DnsData.ZoneInfo>().Value!;
        Assert.Equal(
            ("example.com", "DC=example.com", 9u), (zone.Name, zone.DistinguishedName, zone.LastTransferResult));
        Assert.Equal([Address, AddressV6], zone.Masters!.Addresses);
        var point = Decode<DnsData.TrustPoints>().Value!.Items[0]!;
        Assert.Equal((".", DnsTrustPointState.Active, Time), (point.Name, point.State, point.NextActiveRefresh));
        var anchor = Decode<DnsData.TrustAnchors>().Value!.Items[1]!;
        Assert.Equal((DnsTrustAnchorState.Valid, Time), (anchor.State, anchor.EnteredState));
        Assert.Equal(new Data.Ds(20326, 8, 2, [0xAA, 0xBB, 0xCC]), anchor.Record);

        // Another type is not looked at.
        anchor.Type = DnsRecordType.A;
        Assert.IsType<Data.Raw>(anchor.Record);

        static T Decode<T>()
            where T : DnsData
        {
            var response = new DnsDataResponse { Data = AllData().OfType<T>().Single() };
            var stub = Dns.Query2.Response.Encode(NdrSyntax.Ndr64, response);
            return Assert.IsType<T>(Dns.Query2.Response.Decode(NdrSyntax.Ndr64, stub).Data);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void HostileUnions(NdrSyntax syntax)
    {
        // Arms that are not described.
        foreach (var id in (uint[])[5, 45, 64, uint.MaxValue])
        {
            Refuses(e =>
            {
                foreach (var value in (uint[])[id, id, 0, 0])
                {
                    e.WriteValue(U32, value);
                }
            });
        }

        // A type ID that is not the discriminant.
        Refuses(e =>
        {
            e.WriteUInt32(2);
            e.WriteBytes(Dns.Query2.Response.Encode(
                syntax, new DnsDataResponse { Data = new DnsData.Number(0) }).AsSpan(4));
        });

        // Counts that are not those of the arrays.
        var list = new DnsDataResponse { Data = new DnsData.Zones(new DnsZoneList { Reserved = 0x7A7A7A7A }) };
        var stub = Dns.Query2.Response.Encode(syntax, list);
        var count = stub.AsSpan().IndexOf(Hex("7A7A7A7A")) + 4;
        stub[count + 2] = 8;
        var error = Assert.Throws<WireFormatException>(() => Dns.Query2.Response.Decode(syntax, stub));
        Assert.Contains("524288", error.Message);

        void Refuses(Action<NdrEncoder> write)
        {
            var encoder = new NdrEncoder(syntax);
            write(encoder);
            Assert.ThrowsAny<WireFormatException>(() => Dns.Query2.Response.Decode(syntax, encoder.ToArray()));
        }
    }

    /// <summary>
    /// The data of every type decodes to its fields and encodes to the same bytes; cut or extended anywhere, it still
    /// does.
    /// </summary>
    [Fact]
    public void RecordDataLayouts()
    {
        foreach (var (type, hex, data) in Layouts())
        {
            var bytes = Hex(hex);
            Assert.Equal(data, Data.Decode(type, DnsRecordFlags.None, bytes));
            Assert.Equal(data.GetHashCode(), Data.Decode(type, DnsRecordFlags.None, bytes).GetHashCode());
            Assert.Equal(bytes, data.Encode());
            Assert.True(data.Fits(type));
            for (var length = 0; length < bytes.Length; length++)
            {
                Assert.Equal(bytes[..length], Data.Decode(type, DnsRecordFlags.None, bytes[..length]).Encode());
            }

            byte[] longer = [.. bytes, 9];
            Assert.Equal(longer, Data.Decode(type, DnsRecordFlags.None, longer).Encode());
            Assert.Equal(new Data.Raw(bytes), Data.Decode(type, DnsRecordFlags.WireFormat, bytes));
        }
    }

    [Fact]
    public void DataThatDoesNotFitItsType()
    {
        // The name claims more than there is.
        Assert.Equal(new Data.Raw([200, 97]), Data.Decode(DnsRecordType.Cname, 0, [200, 97]));

        // Four billion WINS servers, and 65535 words of types.
        byte[] wins = [.. new byte[12], 0xFF, 0xFF, 0xFF, 0xFF];
        Assert.Equal(new Data.Raw(wins), Data.Decode(DnsRecordType.Wins, 0, wins));
        Assert.Equal(new Data.Raw([0xFF, 0xFF]), Data.Decode(DnsRecordType.Nxt, 0, [0xFF, 0xFF]));

        var record = DnsRecord.A(1, IPAddress.Loopback) with { Type = DnsRecordType.Cname };
        Assert.Throws<ArgumentException>(() => DnsNode.EncodeAll([new DnsNode { Records = [record] }]));
        Assert.Throws<ArgumentException>(() => DnsRecord.Txt(1, new string('x', 256)).Data.Encode());
        Assert.Throws<ArgumentException>(() => DnsRecord.A(1, AddressV6).Data.Encode());
        Assert.Throws<ArgumentException>(() => DnsRecord.Aaaa(1, Address).Data.Encode());
    }

    /// <summary>
    /// A node with a record, by hand: the length of the node counts its padding, that of the record does not.
    /// </summary>
    [Fact]
    public void NodeBytes()
    {
        var node = new DnsNode
        {
            Name = "host",
            Records = [DnsRecord.Cname(60, "a."), DnsRecord.A(60, IPAddress.Parse("1.2.3.4"))],
        };
        var bytes = Hex(
            "1400 0200 00000000 00000000 04 686F7374 000000"
            + "0300 0500 F0000000 00000000 3C000000 00000000 00000000 02 612E 00"
            + "0400 0100 F0000000 00000000 3C000000 00000000 00000000 01020304");
        Assert.Equal(bytes, DnsNode.EncodeAll([node]));
        Assert.Equal([node], DnsNode.DecodeAll(bytes));
    }

    [Fact]
    public void NodesRoundTripAndTruncation()
    {
        var bytes = DnsNode.EncodeAll(Nodes());
        Assert.Equal(0, bytes.Length % 4);
        Assert.Equal(Nodes(), DnsNode.DecodeAll(bytes));
        var whole = 0;
        for (var length = 0; length < bytes.Length; length++)
        {
            try
            {
                // Only the end of a node is an end, with or without the padding of its last record.
                var some = DnsNode.DecodeAll(bytes.AsSpan(0, length));
                Assert.Equal(Nodes().Take(some.Count), some);
                whole++;
            }
            catch (WireFormatException)
            {
            }
        }

        Assert.InRange(whole, 4, 16);
    }

    [Fact]
    public void HostileNodes()
    {
        var good = DnsNode.EncodeAll(Nodes());

        // Lengths of nothing, below the header, without alignment and past the end.
        foreach (var length in (ushort[])[0, 1, 12, 13, 15, 0xFFFC, 0xFFFF])
        {
            Refuses(0, (byte)length, (byte)(length >> 8));
        }

        // More records than there are bytes, a name past the end of its node, and a record past the end of the buffer.
        Refuses(2, 0xFF, 0xFF);
        Refuses(12, 200);
        Refuses(16, 0xFF, 0xFF);

        // Every byte wrong in turn: a result, whatever it is.
        for (var i = 0; i < good.Length; i++)
        {
            foreach (var value in (byte[])[0, 1, 0x7F, 0xFF])
            {
                var bytes = (byte[])good.Clone();
                bytes[i] = value;
                try
                {
                    DnsNode.DecodeAll(bytes);
                }
                catch (WireFormatException)
                {
                }
            }
        }

        void Refuses(int offset, params byte[] value)
        {
            var bytes = (byte[])good.Clone();
            value.CopyTo(bytes, offset);
            Assert.Throws<WireFormatException>(() => DnsNode.DecodeAll(bytes));
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Enumeration(NdrSyntax syntax)
    {
        var (request, response) = (Dns.EnumRecords2.Request, Dns.EnumRecords2.Response);
        var stub = response.Encode(syntax, new DnsEnumRecordsResponse { Nodes = Nodes(), Status = DnsError.MoreData });
        var decoded = response.Decode(syntax, stub);
        Assert.Equal((IEnumerable<DnsNode>)Nodes(), decoded.Nodes);
        Assert.Equal(DnsError.MoreData, decoded.Status);
        CheckHostile(response, syntax, stub);

        decoded = response.Decode(syntax, response.Encode(syntax, new DnsEnumRecordsResponse()));
        Assert.Equal((0, 0u), (decoded.Nodes.Count, decoded.Status));

        // The buffer of a call that failed is not looked at, and a wrong length is an error.
        decoded = response.Decode(syntax, Stub(3, DnsError.NameDoesNotExist));
        Assert.Equal((0, DnsError.NameDoesNotExist), (decoded.Nodes.Count, decoded.Status));
        Assert.Throws<WireFormatException>(() => response.Decode(syntax, Stub(3, 0)));
        Assert.Throws<WireFormatException>(() => response.Decode(syntax, Stub(4, 0)));

        stub = request.Encode(syntax, new DnsEnumRecordsRequest
        {
            Zone = "example.com",
            Node = "@",
            StartChild = new DnsText([0xE9, 0xFF]),
            Selection = DnsRecordSelection.AuthorityData,
        });
        var asked = request.Decode(syntax, stub);
        Assert.Equal(("example.com", "@", new DnsText([0xE9, 0xFF])), (asked.Zone, asked.Node, asked.StartChild));
        Assert.Equal(
            (DnsRecordType.All, DnsRecordSelection.AuthorityData), (asked.RecordType, asked.Selection));
        Assert.Equal(stub, request.Encode(syntax, asked));

        byte[] Stub(uint length, uint status)
        {
            var encoder = new NdrEncoder(syntax);
            encoder.WriteValue(U32, length);
            encoder.WriteValue(Unique(ConformantBytes), [1, 2, 3]);
            encoder.WriteValue(U32, status);
            return encoder.ToArray();
        }
    }

    /// <summary>A record that was read goes back to the server with the same bytes.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void DeletingSendsWhatWasRead(NdrSyntax syntax)
    {
        var parameters = Dns.UpdateRecord2.Request;
        foreach (var node in DnsNode.DecodeAll(DnsNode.EncodeAll(Nodes())))
        {
            foreach (var record in node.Records)
            {
                var request = new DnsUpdateRecordRequest { Zone = "example.com", Node = node.Name, Delete = record };
                var stub = parameters.Encode(syntax, request);
                var decoded = parameters.Decode(syntax, stub);
                Assert.Equal((node.Name, null, record), (decoded.Node, decoded.Add, decoded.Delete));
                Assert.Equal(stub, parameters.Encode(syntax, decoded));
                CheckHostile(parameters, syntax, stub);
            }
        }
    }

    [Fact]
    public void Names()
    {
        DnsText zone = "example.com";
        Assert.Equal("a.b.example.com.", Text("a.b").ToAbsolute(zone));
        Assert.Equal("example.com.", Text("@").ToAbsolute(zone));
        Assert.Equal("example.com.", Text("").ToAbsolute("example.com."));
        Assert.Equal("x.org.", Text("x.org.").ToAbsolute(zone));

        // The last dot belongs to the label.
        Assert.Equal(@"a\..example.com.", Text(@"a\.").ToAbsolute(zone));
        Assert.True(Text(@"a\\.").IsAbsolute);
        Assert.False(Text(@"\.").IsAbsolute);
        Assert.True(Text(".").IsAbsolute);
        Assert.Equal("a", Text("a").Below("@"));
        Assert.Equal("a.b", Text("a").Below("b"));
        Assert.True(Text("HOST").IsSameName("host"));
        Assert.NotEqual("HOST", Text("host"));
        Assert.False(Text("[").IsSameName("{"));

        var bytes = new DnsText([(byte)'a', 0xFF]);
        Assert.Equal("a\uFFFD", bytes.ToString());
        Assert.NotEqual("a\uFFFD", bytes);

        // A zero byte would end the string for the server, and half a surrogate pair is no text.
        Assert.Throws<ArgumentException>(() => DnsText.Ndr.Encode(NdrSyntax.Ndr20, "a\0b"));
        Assert.ThrowsAny<ArgumentException>(() => Text("\uD800"));

        static DnsText Text(string text) => text;
    }

    [Fact]
    public void NewZones()
    {
        var info = NewZone.Primary("example.test", new ZoneStorage.File()).ToCreateInfo();
        Assert.Equal("example.test.dns", info.DataFile);
        Assert.Equal((DnsZoneType.Primary, false, 2u), (info.Type, info.IsDsIntegrated, info.StructureVersion));
        Assert.Null(info.Masters);
        Assert.Equal(
            "example.test.dns", NewZone.Primary("example.test.", new ZoneStorage.File()).ToCreateInfo().DataFile);
        Assert.Equal("a", NewZone.Primary("example.test", new ZoneStorage.File("a")).ToCreateInfo().DataFile);
        foreach (var (storage, flags, name) in ((ZoneStorage, DnsPartitionFlags, DnsText?)[])
        [
            (new ZoneStorage.DomainPartition(), DnsPartitionFlags.DomainDefault, null),
            (new ZoneStorage.ForestPartition(), DnsPartitionFlags.ForestDefault, null),
            (new ZoneStorage.LegacyPartition(), DnsPartitionFlags.Legacy, null),
            (new ZoneStorage.NamedPartition("p.example.test"), DnsPartitionFlags.None, "p.example.test"),
        ])
        {
            info = NewZone.Stub("example.test", [Address], storage).ToCreateInfo();
            Assert.Equal((true, flags, name), (info.IsDsIntegrated, info.PartitionFlags, info.Partition));
            Assert.Equal((DnsZoneType.Stub, null), (info.Type, info.DataFile));
            Assert.Equal([Address], info.Masters!.Addresses);
        }
    }

    [Fact]
    public void TimeStampsAndErrors()
    {
        var record = DnsRecord.A(1, IPAddress.Loopback);
        Assert.Equal((true, null), (record.IsStatic, record.LastRefresh));
        record = record with { TimeStamp = 3_234_577 };
        Assert.Equal((false, DateTime.UnixEpoch.AddHours(1)), (record.IsStatic, record.LastRefresh));
        Assert.Null((record with { TimeStamp = uint.MaxValue }).LastRefresh);
        Assert.Equal("DNS_ERROR_ZONE_DOES_NOT_EXIST", DnsError.Name(9601));
        Assert.Equal("DNS_ERROR_RECORD_ALREADY_EXISTS", DnsError.Name(DnsError.RecordAlreadyExists));
        Assert.Null(DnsError.Name(1));
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    /// <summary>One value for each arm of the union.</summary>
    private static DnsData[] AllData()
    {
        var addresses = new DnsAddressArray([Address, AddressV6]);
        var anchor = new DnsTrustAnchor
        {
            Type = DnsRecordType.Ds,
            KeyTag = 20326,
            State = DnsTrustAnchorState.Valid,
            EnteredState = Time,
            Data = [0x66, 0x4F, 8, 2, 0xAA, 0xBB, 0xCC],
        };
        var point = new DnsTrustPoint { Name = ".", State = DnsTrustPointState.Active, NextActiveRefresh = Time };
        return
        [
            new DnsData.Null(),
            new DnsData.Number(7),
            new DnsData.Text("example.com"),
            new DnsData.WideText(@"C:\dns.log"),
            new DnsData.IPv4Addresses(new DnsIPv4Array { Addresses = [IPAddress.Loopback] }),
            new DnsData.NameAndParameter(new DnsNameAndParameter { Parameter = 1, Name = "host1.example.com." }),
            new DnsData.Zone(new DnsZone { Name = "example.com" }),
            new DnsData.Zones(new DnsZoneList { Items = [new DnsZone(), null, new DnsZone { Name = "a" }] }),
            new DnsData.ZoneFilter(new DnsZoneFilter(DnsZoneFilters.Configured, "DomainDnsZones.example.com")),
            new DnsData.Addresses(addresses),
            new DnsData.ServerInfo(new DnsServerInfo
            {
                IsDsAvailable = true,
                ServerName = "dns.example.com",
                ListenAddresses = addresses,
                LogFilePath = "dns.log",
                Extensions = [null, "x", null, null, null, null],
                LogLevel = 5,
                IsReadOnlyDomainController = true,
                ReservedValues = [1, 2, 3],
                DefaultAgingState = true,
                ReservedFlags = [.. Enumerable.Repeat((byte)9, 15)],
            }),
            new DnsData.ZoneInfo(new DnsZoneInfo
            {
                Name = "example.com",
                Masters = addresses,
                DistinguishedName = "DC=example.com",
                LastTransferResult = 9,
            }),
            new DnsData.ZoneCreate(
                NewZone.Secondary("example.com", [Address], new ZoneStorage.File()).ToCreateInfo()),
            new DnsData.Texts(new DnsTextList { Items = ["a", null] }),
            new DnsData.TrustPoints(new DnsTrustPointList { Items = [point] }),
            new DnsData.TrustAnchors(new DnsTrustAnchorList { Items = [anchor, anchor] }),
        ];
    }

    private static DnsNode[] Nodes() =>
    [
        new()
        {
            Flags = DnsRecordFlags.ZoneRoot,
            ChildCount = 3,
            Records =
            [
                DnsRecord.Ns(3600, "ns.example.com."),
                DnsRecord.A(1200, IPAddress.Parse("192.0.2.7")) with
                {
                    TimeStamp = 3_700_000,
                    Serial = 17,
                    Reserved = 3,
                    Flags = DnsRecordFlags.RankZone | DnsRecordFlags.DefaultTtl,
                },
            ],
        },
        new() { Name = "h\u00F4te", Records = [DnsRecord.Txt(1, "a", "bc")] },

        // Not UTF-8, and a dot in a label.
        new()
        {
            Name = new DnsText([0xE9, (byte)'.', 0xFF]),
            Records = [DnsRecord.Cname(1, new DnsText([0xE9, (byte)'.']))],
        },
        new() { Name = "abc" },
    ];

    /// <summary>The layouts of every type, by hand from MS-DNSP 2.2.2.2.4.</summary>
    private static IEnumerable<(DnsRecordType Type, string Bytes, Data Data)> Layouts()
    {
        yield return (DnsRecordType.A, "C0000201", new Data.A(Address));
        yield return (DnsRecordType.Aaaa, "20010DB8000000000000000000000001", new Data.Aaaa(AddressV6));
        foreach (var type in (DnsRecordType[])
        [
            DnsRecordType.Ns, DnsRecordType.Cname, DnsRecordType.Ptr, DnsRecordType.Mb, DnsRecordType.Md,
            DnsRecordType.Mf, DnsRecordType.Mg, DnsRecordType.Mr, DnsRecordType.Dname,
        ])
        {
            yield return (type, "02 612E", new Data.Name("a."));
        }

        yield return (
            DnsRecordType.Soa,
            "05000000 84030000 58020000 80510100 100E0000 02 612E 03 682E61",
            new Data.Soa(5, 900, 600, 86400, 3600, "a.", "h.a"));
        yield return (DnsRecordType.Mx, "0A00 02 612E", new Data.Preference(10, "a."));
        yield return (DnsRecordType.Afsdb, "0100 00", new Data.Preference(1, ""));
        yield return (DnsRecordType.Rt, "0100 01 61", new Data.Preference(1, "a"));
        yield return (DnsRecordType.Srv, "0100 0200 8501 02 612E", new Data.Srv(1, 2, 389, "a."));
        yield return (DnsRecordType.Txt, "03 613D62 00 01 7A", new Data.Strings(["a=b", "", "z"]));
        yield return (DnsRecordType.Hinfo, "01 63 01 6F", new Data.Strings(["c", "o"]));
        yield return (DnsRecordType.Isdn, "01 31", new Data.Strings(["1"]));
        yield return (DnsRecordType.X25, "01 31", new Data.Strings(["1"]));
        yield return (DnsRecordType.Loc, "01 31", new Data.Strings(["1"]));
        yield return (DnsRecordType.Minfo, "01 61 01 62", new Data.Mailboxes("a", "b"));
        yield return (DnsRecordType.Rp, "01 61 00", new Data.Mailboxes("a", ""));
        yield return (DnsRecordType.Wks, "C0000201 06 05 736D747000", new Data.Wks(Address, 6, "smtp\0"));
        yield return (DnsRecordType.Dnskey, "0101 03 08 AABB", new Data.Key(257, 3, 8, [0xAA, 0xBB]));
        yield return (DnsRecordType.Key, "0000 00 00", new Data.Key(0, 0, 0, []));
        yield return (
            DnsRecordType.Rrsig,
            "0100 08 02 100E0000 02000000 01000000 0700 01 61 AABB",
            new Data.Signature(DnsRecordType.A, 8, 2, 3600, 2, 1, 7, "a", [0xAA, 0xBB]));
        yield return (
            DnsRecordType.Sig,
            "0000 00 00 00000000 00000000 00000000 0000 00",
            new Data.Signature(0, 0, 0, 0, 0, 0, 0, "", []));
        yield return (DnsRecordType.Ds, "0700 08 02 AABB", new Data.Ds(7, 8, 2, [0xAA, 0xBB]));
        yield return (DnsRecordType.Nsec, "01 61 0001 40", new Data.Nsec("a", [0, 1, 0x40]));
        yield return (
            DnsRecordType.Nsec3,
            "01 00 3200 02 03 AABB 010203 000140",
            new Data.Nsec3(1, 0, 50, [0xAA, 0xBB], [1, 2, 3], [0, 1, 0x40]));
        yield return (DnsRecordType.Nsec3Param, "01 00 3200 02 AABB", new Data.Nsec3Param(1, 0, 50, [0xAA, 0xBB]));
        yield return (DnsRecordType.Dhcid, "000102", new Data.Dhcid([0, 1, 2]));
        yield return (DnsRecordType.Tlsa, "03 01 01 AABB", new Data.Tlsa(3, 1, 1, [0xAA, 0xBB]));
        yield return (
            DnsRecordType.Naptr, "0100 0200 01 55 01 73 00 01 2E", new Data.Naptr(1, 2, "U", "s", "", "."));
        yield return (DnsRecordType.Atma, "01 3132", new Data.Atma(1, [0x31, 0x32]));
        yield return (DnsRecordType.Nxt, "0200 0240 0100 01 61", new Data.Nxt([0x4002, 1], "a"));
        yield return (
            DnsRecordType.Wins,
            "00000100 02000000 84030000 02000000 C0000201 C0000202",
            new Data.Wins(WinsMappingFlags.Local, 2, 900, [Address, IPAddress.Parse("192.0.2.2")]));
        yield return (
            DnsRecordType.WinsR,
            "00000080 02000000 84030000 01 61",
            new Data.WinsR(WinsMappingFlags.Scope, 2, 900, "a"));
        yield return (DnsRecordType.Zero, "0100000000000000", new Data.Tombstone(1));
        yield return ((DnsRecordType)65280, "DEADBEEF01", new Data.Raw([0xDE, 0xAD, 0xBE, 0xEF, 1]));
    }

    /// <summary>
    /// A stub cut short fails as malformed; with a wrong byte it decodes to something, or fails the same way.
    /// </summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
