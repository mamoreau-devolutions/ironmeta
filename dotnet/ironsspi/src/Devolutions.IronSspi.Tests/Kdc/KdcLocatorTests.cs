using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Kdc;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kdc;

public sealed class KdcLocatorTests
{
    private const string Service = "_kerberos._tcp.example.com";

    private const string Configuration = """
        # A comment
        [libdefaults]
            default_realm = EXAMPLE.COM
            kdc = not-this-one

        [realms]
            EXAMPLE.COM = {
                kdc = dc1.example.com:88
                ; another one
                kdc=dc2.example.com
                v4_instance_convert = {
                    kdc = not-this-one-either
                }
                kdc = udp://dc3.example.com
                admin_server = dc1.example.com
            }
            OTHER.EXAMPLE = {
                kdc = dc.other.example
            }

        [domain_realm]
            .sub.example.net = SUB.EXAMPLE
            example.net = EXAMPLE.COM
            .example.org = OTHER.EXAMPLE
        """;

    [Fact]
    public void ReadsTheKdcsOfTheConfiguration()
    {
        var entries = Krb5Config.Parse(Configuration.Split('\n'));
        Assert.Equal(
            ["dc1.example.com:88", "dc2.example.com", "udp://dc3.example.com"],
            Krb5Config.FindKdcs(entries, "example.com"));
        Assert.Equal(["dc.other.example"], Krb5Config.FindKdcs(entries, "OTHER.EXAMPLE"));
        Assert.Empty(Krb5Config.FindKdcs(entries, "SUB.EXAMPLE"));
        Assert.Equal(
            ["tcp://dc1.example.com:88/", "tcp://dc2.example.com/", "udp://dc3.example.com/"],
            KdcLocator.Parse(Krb5Config.FindKdcs(entries, "EXAMPLE.COM")).Select(static url => url.AbsoluteUri));
    }

    [Theory]
    [InlineData("example.net", "EXAMPLE.COM")]
    [InlineData("pc.EXAMPLE.net", "EXAMPLE.COM")]
    [InlineData("pc.sub.example.net", "SUB.EXAMPLE")]
    [InlineData("sub.example.net", "EXAMPLE.COM")]
    [InlineData("notexample.net", null)]
    [InlineData("pc.example.org", "OTHER.EXAMPLE")]
    [InlineData("example.org", null)]
    [InlineData("EXAMPLE", null)]
    public void ReadsTheRealmsOfDomains(string domain, string? realm) =>
        Assert.Equal(realm, Krb5Config.FindRealm(Krb5Config.Parse(Configuration.Split('\n')), domain));

    [Theory]
    [InlineData("[")]
    [InlineData("[]")]
    [InlineData("}\n}\n[realms]\nEXAMPLE.COM = {")]
    [InlineData("= {\n=\n{\n]")]
    [InlineData("[realms]\nEXAMPLE.COM = {\nkdc =\n}")]
    public void SurvivesABrokenConfiguration(string text) =>
        Assert.Empty(Krb5Config.FindKdcs(Krb5Config.Parse(text.Split('\n')), "EXAMPLE.COM"));

    [Theory]
    [InlineData("dc.example.com", "tcp://dc.example.com/")]
    [InlineData("dc.example.com:1088", "tcp://dc.example.com:1088/")]
    [InlineData("https://proxy.example.com/KdcProxy", "https://proxy.example.com/KdcProxy")]
    [InlineData("file:///etc/passwd", null)]
    [InlineData("", null)]
    [InlineData("a b", null)]
    public void ParsesNamesAndUrls(string text, string? url) =>
        Assert.Equal(url, KdcLocator.Parse([text, text]).SingleOrDefault()?.AbsoluteUri);

    [Fact]
    public async Task TakesTheVariableFirst()
    {
        const string realm = "VARIABLE.IRONSSPI.EXAMPLE";
        Environment.SetEnvironmentVariable($"SSPI_KDC_URL_{realm}", "tcp://127.0.0.1:1088");
        try
        {
            var found = await KdcLocator.Instance.FindAsync(realm, default);
            Assert.Equal(["tcp://127.0.0.1:1088/"], found.Select(static url => url.AbsoluteUri));
        }
        finally
        {
            Environment.SetEnvironmentVariable($"SSPI_KDC_URL_{realm}", null);
        }
    }

    /// <summary>The name may come from someone else's KDC.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(@"..\EXAMPLE")]
    [InlineData("EXAMPLE COM")]
    [InlineData("EXAMPLE/COM")]
    [InlineData("EXAMPLE\0COM")]
    public async Task FindsNothingForANameThatIsNone(string realm) =>
        Assert.Empty(await KdcLocator.Instance.FindAsync(realm, default));

    /// <summary>The priorities in order, and the weights by the number that is drawn (RFC 2782).</summary>
    [Fact]
    public void OrdersTheRecords()
    {
        ServiceRecord[] records =
        [
            new(20, 65535, 88, "last"), new(10, 60, 88, "heavy"), new(10, 0, 88, "none"), new(10, 40, 88, "light"),
        ];
        Assert.Equal(["none", "light", "heavy", "last"], Order(static _ => 0));
        Assert.Equal(["heavy", "light", "none", "last"], Order(static limit => limit - 1));
        Assert.Equal(["light", "none", "heavy", "last"], Order(static limit => limit == 101 ? 40 : 0));
        var limits = new List<int>();
        _ = Order(limit =>
        {
            limits.Add(limit);
            return 0;
        });
        Assert.Equal([101, 101, 61, 65536], limits);
        var many = Enumerable.Repeat(new ServiceRecord(1, 65535, 1, "x"), 200);
        Assert.Equal(200, KdcLocator.Order(many, Random.Shared.Next).Count);

        IEnumerable<string> Order(Func<int, int> draw) => KdcLocator.Order(records, draw).Select(static record => record.Host);
    }

    [Fact]
    public void EncodesAQuery()
    {
        Assert.Equal(
            "12340100000100000000000009" + "5F6B65726265726F73" + "045F746370" + "076578616D706C65"
                + "03636F6D" + "00" + "00210001",
            Convert.ToHexString(DnsMessage.EncodeQuery(0x1234, Service)!));
        Assert.Null(DnsMessage.EncodeQuery(1, string.Empty));
        Assert.Null(DnsMessage.EncodeQuery(1, "a..b"));
        Assert.Null(DnsMessage.EncodeQuery(1, "a b"));
        Assert.Null(DnsMessage.EncodeQuery(1, new string('a', 64)));
        Assert.Null(DnsMessage.EncodeQuery(1, string.Join('.', Enumerable.Repeat("abcdefg", 40))));
    }

    [Fact]
    public void DecodesAResponse()
    {
        var response = Respond(1, new(0, 100, 88, "dc1.example.com"), new(5, 0, 1088, "dc2.example.com"));
        var records = DnsMessage.DecodeResponse(response, 1, "_KERBEROS._tcp.Example.com", out var isTruncated);
        Assert.False(isTruncated);
        Assert.Equal([new ServiceRecord(0, 100, 88, "dc1.example.com"), new(5, 0, 1088, "dc2.example.com")], records);

        // For another query, or none at all.
        Assert.Null(DnsMessage.DecodeResponse(response, 2, Service, out _));
        Assert.Null(DnsMessage.DecodeResponse(response, 1, "_kerberos._tcp.example.org", out _));
        Assert.Null(DnsMessage.DecodeResponse(DnsMessage.EncodeQuery(1, Service), 1, Service, out _));

        // The name does not exist.
        response[3] |= 3;
        Assert.Empty(DnsMessage.DecodeResponse(response, 1, Service, out _)!);
    }

    [Fact]
    public void LeavesOutRecordsWithoutAServer() => Assert.Empty(DnsMessage.DecodeResponse(
        Respond(1, new(0, 0, 0, "dc.example.com"), new(0, 0, 88, string.Empty)), 1, Service, out _)!);

    /// <summary>A name that goes on at itself, or after itself, would never end.</summary>
    [Theory]
    [InlineData("C00C", false)]
    [InlineData("C02C", false)]
    [InlineData("C0FF", false)]
    [InlineData("01", false)]
    [InlineData("4161", false)]
    [InlineData("3F61", false)]
    [InlineData("C0", false)]
    [InlineData("0161C00C", true)]
    public void SurvivesBrokenNames(string name, bool isValid)
    {
        byte[] question = [.. DnsMessage.EncodeQuery(1, Service)!];
        question[2] = 0x81;
        question[7] = 1;
        var owner = Convert.FromHexString(name);
        if (name == "C00C")
        {
            // Not of the answer but of the question.
            question = [.. question[..12], 0xC0, 0x0C, .. question[^4..]];
            owner = [];
        }

        byte[] response = [.. question, .. owner, .. new byte[10]];
        var error = Record.Exception(() => DnsMessage.DecodeResponse(response, 1, Service, out _));
        Assert.True(isValid ? error is null : error is WireFormatException, error?.ToString());
    }

    [Fact]
    public void SurvivesAlteredResponses()
    {
        var random = new Random(20261223);
        var response = Respond(1, new(0, 100, 88, "dc1.example.com"), new(5, 0, 1088, "dc2.example.com"));
        for (var round = 0; round < 5000; round++)
        {
            byte[] altered = round % 3 == 0 ? response[..random.Next(response.Length)] : [.. response];
            for (var i = 0; i < 3 && altered.Length > 12; i++)
            {
                altered[random.Next(4, altered.Length)] = (byte)random.Next(256);
            }

            var error = Record.Exception(() => DnsMessage.DecodeResponse(altered, 1, Service, out _));
            Assert.True(error is null or WireFormatException, error?.ToString());
        }
    }

    /// <summary>What is not the response is passed over, and one that is cut is asked for again over TCP.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AsksAServer(bool isTooLong)
    {
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        using var udp = Listen(tcp);
        var endpoint = (IPEndPoint)tcp.LocalEndpoint;
        var received = 0;
        await LoopbackConnections.RepeatIfLostAsync(endpoint.Port, () => received, async () =>
        {
            var records = DnsClient.QueryAsync(Service, [endpoint], TimeSpan.FromSeconds(30), default).AsTask();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var query = await udp.ReceiveAsync(timeout.Token);
            received++;
            var id = (ushort)((query.Buffer[0] << 8) | query.Buffer[1]);
            Assert.Equal(DnsMessage.EncodeQuery(id, Service), query.Buffer);
            var response = Respond(id, new ServiceRecord(1, 2, 88, "dc.example.com"));
            var wrong = Respond((ushort)(id + 1), new ServiceRecord(0, 0, 1, "wrong.example.com"));
            await udp.SendAsync(wrong, query.RemoteEndPoint, timeout.Token);
            if (isTooLong)
            {
                byte[] cut = [.. response[..query.Buffer.Length]];
                cut[2] |= 2;
                await udp.SendAsync(cut, query.RemoteEndPoint, timeout.Token);
                using var connection = await tcp.AcceptTcpClientAsync(timeout.Token);
                received++;
                var stream = connection.GetStream();
                var framed = new byte[2 + query.Buffer.Length];
                await stream.ReadExactlyAsync(framed, timeout.Token);
                Assert.Equal(query.Buffer.Length, framed[1]);
                Assert.Equal(query.Buffer, framed[2..]);
                await stream.WriteAsync((byte[])[0, (byte)response.Length, .. response], timeout.Token);
                Assert.Equal([new ServiceRecord(1, 2, 88, "dc.example.com")], await records);
                return;
            }

            await udp.SendAsync(response, query.RemoteEndPoint, timeout.Token);
            Assert.Equal([new ServiceRecord(1, 2, 88, "dc.example.com")], await records);
        });
    }

    [SkippableFact]
    public async Task AsksWindows()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows does it itself");
        Assert.Empty(await DnsClient.QueryServicesAsync("_kerberos._tcp.ironsspi.invalid", default));
    }

    /// <summary>Listens on one port of both protocols, which Windows may have reserved for one of them alone.</summary>
    internal static UdpClient Listen(TcpListener tcp)
    {
        // It reserves hundreds of ports in a row, and gives them out one after the other.
        for (var attempt = 0; ; attempt++)
        {
            tcp.Start();
            try
            {
                return new UdpClient((IPEndPoint)tcp.LocalEndpoint);
            }
            catch (SocketException) when (attempt < 1000)
            {
                tcp.Stop();
            }
        }
    }

    private static byte[] Respond(ushort id, params ServiceRecord[] records)
    {
        var response = new List<byte>(DnsMessage.EncodeQuery(id, Service)!);
        response[2] = 0x81;
        response[7] = (byte)records.Length;
        foreach (var record in records)
        {
            // The name is that of the question.
            response.AddRange([0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 60]);
            var target = record.Host.Split('.', StringSplitOptions.RemoveEmptyEntries)
                .SelectMany(static label => (byte[])[(byte)label.Length, .. System.Text.Encoding.ASCII.GetBytes(label)])
                .Append((byte)0)
                .ToArray();
            response.AddRange([0, (byte)(6 + target.Length)]);
            foreach (var number in new[] { record.Priority, record.Weight, record.Port })
            {
                response.AddRange([(byte)(number >> 8), (byte)number]);
            }

            response.AddRange(target);
        }

        return [.. response];
    }
}
