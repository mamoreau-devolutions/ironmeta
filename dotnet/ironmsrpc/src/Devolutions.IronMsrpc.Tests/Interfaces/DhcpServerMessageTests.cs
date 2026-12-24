using System.Net;
using System.Reflection;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Ndr;
using Dhcp = Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpServerManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The bytes and the values that the tests of the Rust crate <c>ironmsrpc-dhcpm</c> have, for what is not in
/// <see cref="DhcpServerVectors"/>, and answers that are damaged.
/// </summary>
public class DhcpServerMessageTests
{
    private static readonly IPAddress Scope = IPAddress.Parse("192.168.1.0");

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    /// <summary>The number of elements is a member of the structure: the padding is not in front of it.</summary>
    [Theory]
    [InlineData(NdrSyntax.Ndr20, "00000200010000000100000004000200010000000000000000000000000000000000000000000000")]
    [InlineData(
        NdrSyntax.Ndr64,
        "0000020000000000010000000100000004000200000000000100000000000000"
        + "000000000000000000000000000000000000000000000000000000000000000000000000")]
    public void MemberArray(NdrSyntax syntax, string hex)
    {
        var response = new DhcpResponse<DhcpAllOptions?> { Value = new() { Flags = 1, Classes = [new()] } };
        Assert.Equal(hex, Convert.ToHexString(Dhcp.GetAllOptionValues.Response.Encode(syntax, response)));
        var read = Dhcp.GetAllOptionValues.Response.Decode(syntax, Convert.FromHexString(hex)).Value!;
        Assert.Equal(1u, read.Flags);
        Assert.Empty(Assert.Single(read.Classes).Options);
    }

    /// <summary>All the kinds of values, in one option.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void OptionItems(NdrSyntax syntax)
    {
        var response = new DhcpResponse<DhcpOption?>
        {
            Value = new(
                1,
                new DhcpOptionItem.Byte(1),
                new DhcpOptionItem.Word(2),
                new DhcpOptionItem.Dword(3),
                new DhcpOptionItem.DwordDword(0x0000_0004_0000_0005),
                new DhcpOptionItem.Address(Scope),
                new DhcpOptionItem.Text("text"),
                new DhcpOptionItem.Binary([6]),
                new DhcpOptionItem.Encapsulated([]),
                new DhcpOptionItem.Address6(IPAddress.IPv6Loopback)),
        };
        var stub = Dhcp.GetOptionValue.Response.Encode(syntax, response);
        var items = Dhcp.GetOptionValue.Response.Decode(syntax, stub).Value!.Value;
        Assert.Equal(response.Value.Value[..6], items[..6]);
        Assert.Equal([6], Assert.IsType<DhcpOptionItem.Binary>(items[6]).Value);
        Assert.Empty(Assert.IsType<DhcpOptionItem.Encapsulated>(items[7]).Value);
        Assert.Equal(response.Value.Value[8], items[8]);
        Assert.Equal(stub, Dhcp.GetOptionValue.Response.Encode(syntax, new() { Value = new(1, items) }));
    }

    [Fact]
    public void WrongOptions()
    {
        // A type of text with a byte, then an IPv6 address that is another text.
        foreach (var element in (string[])["0500000001000000", "0800080008000200"])
        {
            var stub = "00000200" + "01000000" + "01000000" + "04000200" + "01000000" + element
                + "02000000" + "00000000" + "02000000" + "78000000" + "00000000";
            Assert.ThrowsAny<WireFormatException>(
                () => Dhcp.GetOptionValue.Response.Decode(NdrSyntax.Ndr20, Convert.FromHexString(stub)));
        }

        Assert.Equal([Scope], DhcpOption.Routers(Scope).Addresses);
        Assert.Equal(uint.MaxValue, DhcpOption.LeaseTime(null).Number);
        Assert.Equal("a", DhcpOption.BootFile("a").Text);
        Assert.Null(DhcpOption.BootFile("a").Addresses);
        Assert.Throws<ArgumentException>(() => Dhcp.GetScope.Request.Encode(
            NdrSyntax.Ndr20, new() { Value = IPAddress.IPv6Loopback }));
    }

    [Fact]
    public void WrongCounts()
    {
        static DhcpPage<IPAddress, uint> Decode(string hex) =>
            Dhcp.EnumScopes.Response.Decode(NdrSyntax.Ndr20, Convert.FromHexString(hex));

        static string Page(string count) =>
            "00000000" + "00000200" + count + "04000200" + "02000000" + "0001A8C0" + "0000000A" + "020000000000000000000000";

        Assert.Equal([Scope, IPAddress.Parse("10.0.0.0")], Decode(Page("02000000")).Elements);
        foreach (var count in (string[])["00000000", "01000000", "03000000", "FFFFFFFF"])
        {
            Assert.ThrowsAny<WireFormatException>(() => Decode(Page(count)));
        }

        // A count without an array, and an array that the stub does not have.
        Assert.ThrowsAny<WireFormatException>(() => Decode("00000000000002000100000000000000010000000000000000000000"));
        Assert.ThrowsAny<WireFormatException>(() => Decode("0000000000000200FFFFFFFF04000200FFFFFFFF0001A8C0"));

        // A length that is not that of the bytes.
        var response = new DhcpResponse<DhcpPolicy?>
        {
            Value = new() { Conditions = [new() { Value = [1, 2] }] },
        };
        var stub = Dhcp.GetPolicy.Response.Encode(NdrSyntax.Ndr20, response);
        var policy = Dhcp.GetPolicy.Response.Decode(NdrSyntax.Ndr20, stub);
        Assert.Equal(stub, Dhcp.GetPolicy.Response.Encode(NdrSyntax.Ndr20, policy));
        var index = Convert.ToHexString(stub).LastIndexOf("02000000" + "02000000" + "0102", StringComparison.Ordinal);
        stub[index / 2] = 3;
        Assert.ThrowsAny<WireFormatException>(() => Dhcp.GetPolicy.Response.Decode(NdrSyntax.Ndr20, stub));
    }

    /// <summary>Any part of an answer, and any answer with a byte changed, gives a value or the error.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void DamagedAnswers(NdrSyntax syntax)
    {
        var decoders = typeof(Dhcp).GetFields()
            .Where(f => f.FieldType.Name == "RpcOperation`2")
            .Select(f => (Action<string, byte[]>)typeof(DhcpServerMessageTests)
                .GetMethod(nameof(DecodeAs), BindingFlags.NonPublic | BindingFlags.Static)!
                .MakeGenericMethod(f.FieldType.GetGenericArguments())
                .CreateDelegate(typeof(Action<string, byte[]>), new Target(f.GetValue(null)!, syntax)))
            .ToList();
        var answers = DhcpServerVectors.Get(syntax).Where(e => e.Response.Length < 400).DistinctBy(e => e.Name);
        foreach (var (name, _, _, response) in answers)
        {
            for (var i = 0; i < response.Length; i++)
            {
                Try(name, response[..i]);
                foreach (var change in (byte[])[0x01, 0x80, 0xFF])
                {
                    byte[] damaged = [.. response];
                    damaged[i] ^= change;
                    Try(name, damaged);
                }
            }
        }

        void Try(string name, byte[] stub)
        {
            foreach (var decode in decoders)
            {
                try
                {
                    decode(name, stub);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    /// <summary>The example of MS-DHCPM 2.2.1.2.5.2 for the unique ID.</summary>
    [Fact]
    public void ClientIds()
    {
        var client = new DhcpClientId(Convert.FromHexString("001C2580A043"));
        var unique = client.ToUniqueId(Scope);
        Assert.Equal("0001A8C001001C2580A043", Convert.ToHexString(unique.Span));
        Assert.Equal("00-1C-25-80-A0-43", unique.ToString());
        Assert.Equal(client, unique.WithoutScope(Scope));
        Assert.True(unique == unique.WithoutScope(IPAddress.Parse("10.0.0.0")));
        Assert.Equal(client.GetHashCode(), unique.WithoutScope(Scope).GetHashCode());
        foreach (var (hex, isHardware) in ((string, bool)[])
        [
            ("", false),
            ("001C2580A0", false),
            ("001C2580A043", true),
            ("01001C2580A043", true),
            ("06001C2580A043", false),
            ("0001A8C006001C2580A043", false),
        ])
        {
            Assert.Equal(isHardware, new DhcpClientId(Convert.FromHexString(hex)).HardwareAddress is not null);
        }
    }

    [Fact]
    public void Times()
    {
        var time = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000).AddTicks(1_234_567);
        Assert.Equal(133_444_736_001_234_567u, DhcpTime.From(time).Ticks);
        Assert.Equal(time, DhcpTime.From(time).Value);
        Assert.True(default(DhcpTime).IsNone);
        Assert.Equal((true, null), (DhcpTime.Infinite.IsInfinite, DhcpTime.Infinite.Value));
        Assert.Equal(DateTimeOffset.MaxValue, DhcpTime.From(DateTimeOffset.MaxValue).Value);
        Assert.False(DhcpTime.From(DateTimeOffset.MinValue).IsNone);

        // Whatever a server gives has a text.
        foreach (var ticks in (ulong[])[0, 1, ulong.MaxValue, DhcpTime.Infinite.Ticks, DhcpTime.Infinite.Ticks - 1])
        {
            Assert.NotEmpty(new DhcpTime(ticks).ToString());
        }
    }

    /// <summary>The examples of RFC 3442.</summary>
    [Fact]
    public void ClasslessRoutes()
    {
        DhcpClasslessRoute[] routes =
        [
            Route("0.0.0.0", 0), Route("10.0.0.0", 8), Route("10.27.129.0", 24), Route("10.229.0.128", 25),
            Route("10.198.122.47", 32),
        ];
        var bytes = Convert.FromHexString(
            "000A000001" + "080A0A000001" + "180A1B810A000001" + "190AE500800A000001" + "200AC67A2F0A000001");
        Assert.Equal(bytes, DhcpOption.ClasslessRoutes(routes).Bytes);
        Assert.Equal(routes, DhcpClasslessRoute.Decode(bytes));
        Assert.ThrowsAny<WireFormatException>(
            () => DhcpClasslessRoute.Decode(Convert.FromHexString("210A0000010A000001")));
        Assert.Throws<ArgumentException>(() => DhcpClasslessRoute.Encode([Route("10.0.0.0", 33)]));
        int[] ends = [0, 5, 11, 19, 28, bytes.Length];
        for (var length = 0; length <= bytes.Length; length++)
        {
            var error = Record.Exception(() => DhcpClasslessRoute.Decode(bytes.AsSpan(0, length)));
            Assert.Equal(!ends.Contains(length), error is WireFormatException);
        }

        static DhcpClasslessRoute Route(string destination, int length) =>
            new(IPAddress.Parse(destination), length, IPAddress.Parse("10.0.0.1"));
    }

    [Fact]
    public void Superscopes()
    {
        var superscopes = DhcpSuperscope.FromTable([Entry(1, 2, "b"), Entry(2, 0, null), Entry(3, 1, "a"), Entry(4, 2, "b")]);
        Assert.Equal(["b", "a"], superscopes.Select(s => s.Name));
        Assert.Equal([new([10, 0, 1, 0]), new([10, 0, 4, 0])], superscopes[0].Scopes);

        static DhcpSuperscopeEntry Entry(byte scope, uint number, string? name) =>
            new() { Scope = new([10, 0, scope, 0]), Number = number, Name = name };
    }

    [Fact]
    public void Patterns()
    {
        var pattern = new DhcpHardwarePattern([0, 0x15, 0x5D], isPrefix: true);
        Assert.Equal("00-15-5D-*", pattern.ToString());
        Assert.True(pattern == new DhcpHardwarePattern([0, 0x15, 0x5D], isPrefix: true));
        Assert.False(pattern == new DhcpHardwarePattern([0, 0x15, 0x5D]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DhcpHardwarePattern(new byte[256]));
    }

    [Fact]
    public void ErrorNames()
    {
        Assert.Equal("ERROR_DHCP_SUBNET_NOT_PRESENT", DhcpError.Name(DhcpError.SubnetNotPresent));
        Assert.Null(DhcpError.Name(12345));
    }

    /// <summary>Decodes the answers of the method with that name.</summary>
    private static void DecodeAs<TRequest, TResponse>(Target target, string name, byte[] stub)
    {
        var operation = (Devolutions.IronMsrpc.Connector.RpcOperation<TRequest, TResponse>)target.Operation;
        if (operation.Name == name)
        {
            operation.Response.Decode(target.Syntax, stub);
        }
    }

    private sealed record Target(object Operation, NdrSyntax Syntax);
}
