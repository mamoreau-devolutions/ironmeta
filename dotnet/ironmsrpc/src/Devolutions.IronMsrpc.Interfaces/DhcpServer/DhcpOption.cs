using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>
/// The options that most scopes have (RFC 2132, RFC 3397 and RFC 3442), with the type that the server defines them with.
/// </summary>
public static class DhcpOptionId
{
    /// <summary>Addresses.</summary>
    public const uint Routers = 3;

    /// <summary>Addresses.</summary>
    public const uint DnsServers = 6;

    /// <summary>Text.</summary>
    public const uint HostName = 12;

    /// <summary>Text.</summary>
    public const uint DomainName = 15;

    /// <summary>Addresses.</summary>
    public const uint NtpServers = 42;

    /// <summary>Encapsulated or binary.</summary>
    public const uint VendorSpecific = 43;

    /// <summary>Addresses.</summary>
    public const uint WinsServers = 44;

    /// <summary>A byte: 1 B-node, 2 P-node, 4 M-node, 8 H-node.</summary>
    public const uint WinsNodeType = 46;

    /// <summary>Seconds in a double word, 0xFFFFFFFF for no end.</summary>
    public const uint LeaseTime = 51;

    /// <summary>Text.</summary>
    public const uint BootServer = 66;

    /// <summary>Text.</summary>
    public const uint BootFile = 67;

    /// <summary>A double word of flags: how the server registers its clients in DNS (MS-DHCPM 3.3.1).</summary>
    public const uint DynamicDns = 81;

    /// <summary>Binary, see <see cref="DhcpClasslessRoute"/>.</summary>
    public const uint ClasslessRoutes = 121;

    /// <summary>DHCPv6: addresses.</summary>
    public const uint DnsServers6 = 23;

    /// <summary>DHCPv6: text.</summary>
    public const uint DomainSearchList6 = 24;
}

/// <summary>One element of the value of an option (<c>DHCP_OPTION_DATA_ELEMENT</c>).</summary>
public abstract record DhcpOptionItem
{
    internal static readonly NdrType<DhcpOptionItem> Ndr = Tagged(
        Union<DhcpOptionItem>(NdrDiscriminant.Enum)
            .Arm(0, U8, (Byte i) => i.Value, v => new Byte(v))
            .Arm(1, U16, (Word i) => i.Value, v => new Word(v))
            .Arm(2, U32, (Dword i) => i.Value, v => new Dword(v))
            .Arm(3, HighFirst(), (DwordDword i) => i.Value, v => new DwordDword(v))
            .Arm(4, DhcpNdr.Address, (Address i) => i.Value, v => new Address(v))
            .Arm(5, DhcpNdr.Text, (Text i) => i.Value, v => new Text(v))
            .Arm(6, DhcpNdr.Binary, (Binary i) => i.Value, v => new Binary(v))
            .Arm(7, DhcpNdr.Binary, (Encapsulated i) => i.Value, v => new Encapsulated(v))
            .Arm(8, Map(DhcpNdr.Text, a => a?.ToString(), Parse), (Address6 i) => i.Value, v => new Address6(v)));

    private DhcpOptionItem()
    {
    }

    private static NdrType<ulong> HighFirst() => Map(
        Struct<Halves>()
            .Field(U32, h => h.High, (h, v) => h.High = v)
            .Field(U32, h => h.Low, (h, v) => h.Low = v),
        v => new Halves { High = (uint)(v >> 32), Low = (uint)v },
        h => ((ulong)h.High << 32) | h.Low);

    private static IPAddress? Parse(string? text) =>
        text is null ? null
        : IPAddress.TryParse(text, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6 ? address
        : throw new WireFormatException("an option of IPv6 addresses has another text");

    public sealed record Byte(byte Value) : DhcpOptionItem;

    public sealed record Word(ushort Value) : DhcpOptionItem;

    public sealed record Dword(uint Value) : DhcpOptionItem;

    public sealed record DwordDword(ulong Value) : DhcpOptionItem;

    public sealed record Address(IPAddress Value) : DhcpOptionItem;

    public sealed record Text(string? Value) : DhcpOptionItem;

    public sealed record Binary(byte[] Value) : DhcpOptionItem;

    /// <summary>Bytes that are options themselves.</summary>
    public sealed record Encapsulated(byte[] Value) : DhcpOptionItem;

    /// <summary>An IPv6 address, which the protocol has as text.</summary>
    public sealed record Address6(IPAddress? Value) : DhcpOptionItem;

    private sealed class Halves
    {
        public uint High { get; set; }

        public uint Low { get; set; }
    }
}

/// <summary>The definition of an option (<c>DHCP_OPTION</c>).</summary>
public sealed class DhcpOptionDefinition
{
    internal static readonly NdrType<DhcpOptionDefinition> Ndr = Struct<DhcpOptionDefinition>()
        .Field(U32, o => o.Id, (o, v) => o.Id = v)
        .Field(Text, o => o.Name, (o, v) => o.Name = v)
        .Field(Text, o => o.Comment, (o, v) => o.Comment = v)
        .Field(Counted(DhcpOptionItem.Ndr), o => o.DefaultValue, (o, v) => o.DefaultValue = v)
        .Field(Enum16, o => o.IsArray ? (ushort)1 : (ushort)0, (o, v) => o.IsArray = v != 0);

    public uint Id { get; set; }

    public string? Name { get; set; }

    public string? Comment { get; set; }

    /// <summary>Whether a value may have more than one element.</summary>
    public bool IsArray { get; set; }

    /// <summary>
    /// The default value, which also gives the type of the elements. The server refuses a definition without one.
    /// </summary>
    public DhcpOptionItem[] DefaultValue { get; set; } = [];
}

/// <summary>An option with a value (<c>DHCP_OPTION_VALUE</c>).</summary>
public sealed class DhcpOption
{
    internal static readonly NdrType<DhcpOption> Ndr = Struct<DhcpOption>()
        .Field(U32, o => o.Id, (o, v) => o.Id = v)
        .Field(Counted(DhcpOptionItem.Ndr), o => o.Value, (o, v) => o.Value = v);

    public DhcpOption()
    {
    }

    public DhcpOption(uint id, params DhcpOptionItem[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        (Id, Value) = (id, value);
    }

    /// <summary>See <see cref="DhcpOptionId"/>.</summary>
    public uint Id { get; set; }

    public DhcpOptionItem[] Value { get; set; } = [];

    /// <summary>The addresses, IPv4 or IPv6; null when an element is something else.</summary>
    public IReadOnlyList<IPAddress>? Addresses
    {
        get
        {
            var addresses = new List<IPAddress>(Value.Length);
            foreach (var item in Value)
            {
                var address = item switch
                {
                    DhcpOptionItem.Address { Value: var value } => value,
                    DhcpOptionItem.Address6 { Value: var value } => value,
                    _ => null,
                };
                if (address is null)
                {
                    return null;
                }

                addresses.Add(address);
            }

            return addresses;
        }
    }

    /// <summary>The text; null unless there is one element and it is text.</summary>
    public string? Text => Value is [DhcpOptionItem.Text { Value: var value }] ? value : null;

    /// <summary>The number; null unless there is one element and it is a number.</summary>
    public ulong? Number => Value switch
    {
        [DhcpOptionItem.Byte { Value: var value }] => value,
        [DhcpOptionItem.Word { Value: var value }] => value,
        [DhcpOptionItem.Dword { Value: var value }] => value,
        [DhcpOptionItem.DwordDword { Value: var value }] => value,
        _ => null,
    };

    /// <summary>The bytes; null unless there is one element and it is binary.</summary>
    public byte[]? Bytes => Value switch
    {
        [DhcpOptionItem.Binary { Value: var value }] => value,
        [DhcpOptionItem.Encapsulated { Value: var value }] => value,
        _ => null,
    };

    /// <summary>The default gateways of the clients, the preferred one first.</summary>
    public static DhcpOption Routers(params IEnumerable<IPAddress> addresses) => With(DhcpOptionId.Routers, addresses);

    public static DhcpOption DnsServers(params IEnumerable<IPAddress> addresses) =>
        With(DhcpOptionId.DnsServers, addresses);

    public static DhcpOption NtpServers(params IEnumerable<IPAddress> addresses) =>
        With(DhcpOptionId.NtpServers, addresses);

    public static DhcpOption WinsServers(params IEnumerable<IPAddress> addresses) =>
        With(DhcpOptionId.WinsServers, addresses);

    public static DhcpOption DomainName(string name) => new(DhcpOptionId.DomainName, new DhcpOptionItem.Text(name));

    /// <summary>How long a lease lasts, null for no end.</summary>
    public static DhcpOption LeaseTime(TimeSpan? time) => new(
        DhcpOptionId.LeaseTime,
        new DhcpOptionItem.Dword(time is { } value ? checked((uint)value.TotalSeconds) : uint.MaxValue));

    /// <summary>The name or the address of the server that machines start from.</summary>
    public static DhcpOption BootServer(string name) => new(DhcpOptionId.BootServer, new DhcpOptionItem.Text(name));

    public static DhcpOption BootFile(string name) => new(DhcpOptionId.BootFile, new DhcpOptionItem.Text(name));

    public static DhcpOption ClasslessRoutes(params IEnumerable<DhcpClasslessRoute> routes) =>
        new(DhcpOptionId.ClasslessRoutes, new DhcpOptionItem.Binary(DhcpClasslessRoute.Encode(routes)));

    public static DhcpOption DnsServers6(params IEnumerable<IPAddress> addresses) =>
        new(DhcpOptionId.DnsServers6, [.. addresses.Select(a => new DhcpOptionItem.Address6(a))]);

    private static DhcpOption With(uint id, IEnumerable<IPAddress> addresses) =>
        new(id, [.. addresses.Select(a => new DhcpOptionItem.Address(a))]);
}

/// <summary>A route of <see cref="DhcpOptionId.ClasslessRoutes"/> (RFC 3442).</summary>
/// <param name="Destination">The prefix.</param>
/// <param name="PrefixLength">At most 32.</param>
/// <param name="Router">Where to send what is for the prefix.</param>
public sealed record DhcpClasslessRoute(IPAddress Destination, int PrefixLength, IPAddress Router)
{
    /// <summary>The value of the option.</summary>
    public static byte[] Encode(IEnumerable<DhcpClasslessRoute> routes)
    {
        ArgumentNullException.ThrowIfNull(routes);
        var bytes = new List<byte>();
        foreach (var route in routes)
        {
            if (route.PrefixLength is < 0 or > 32)
            {
                throw new ArgumentException($"a prefix of {route.PrefixLength} bits", nameof(routes));
            }

            bytes.Add((byte)route.PrefixLength);
            bytes.AddRange(FromNumber(ToNumber(route.Destination)).GetAddressBytes().Take(Octets(route.PrefixLength)));
            bytes.AddRange(FromNumber(ToNumber(route.Router)).GetAddressBytes());
        }

        return [.. bytes];
    }

    /// <exception cref="WireFormatException">The value is not one of the option.</exception>
    public static IReadOnlyList<DhcpClasslessRoute> Decode(ReadOnlySpan<byte> bytes)
    {
        var routes = new List<DhcpClasslessRoute>();
        while (!bytes.IsEmpty)
        {
            int length = bytes[0];
            var octets = Octets(length);
            if (length > 32 || bytes.Length < 1 + octets + 4)
            {
                throw new WireFormatException("the classless routes are malformed");
            }

            var destination = new byte[4];
            bytes.Slice(1, octets).CopyTo(destination);
            routes.Add(new(new IPAddress(destination), length, new IPAddress(bytes.Slice(1 + octets, 4))));
            bytes = bytes[(1 + octets + 4)..];
        }

        return routes;
    }

    /// <summary>The octets of a prefix that the option has.</summary>
    private static int Octets(int prefixLength) => Math.Min((prefixLength + 7) / 8, 4);
}

/// <summary>
/// Where the value of an option is set (<c>DHCP_OPTION_SCOPE_INFO</c>). A client gets the one closest to it.
/// </summary>
public abstract record DhcpOptionLevel
{
    internal static readonly NdrType<DhcpOptionLevel> Ndr = Tagged(
        Union<DhcpOptionLevel>(NdrDiscriminant.Enum)
            .Empty(0, () => new DefaultLevel())
            .Empty(1, () => new ServerLevel())
            .Arm(2, DhcpNdr.Address, (Scope l) => l.Address, v => new Scope(v))
            .Arm(3, Pair(DhcpNdr.Address), (Reservation l) => l, v => v)
            .Arm(4, Text, (Multicast l) => l.Name, v => new Multicast(v)));

    /// <summary>The numbers of the levels are others for DHCPv6.</summary>
    internal static readonly NdrType<DhcpOptionLevel> Ndr6 = Tagged(
        Union<DhcpOptionLevel>(NdrDiscriminant.Enum)
            .Empty(0, () => new DefaultLevel())
            .Arm(1, Address6, (Scope l) => l.Address, v => new Scope(v))
            .Arm(2, Pair(Address6), (Reservation l) => l, v => v)
            .Empty(3, () => new ServerLevel()));

    private DhcpOptionLevel()
    {
    }

    /// <summary>The default value of the definition.</summary>
    public static DhcpOptionLevel Default { get; } = new DefaultLevel();

    public static DhcpOptionLevel Server { get; } = new ServerLevel();

    private static NdrType<Reservation> Pair(NdrType<IPAddress> address) => Map(
        Struct<Wire>()
            .Field(address, w => w.Address, (w, v) => w.Address = v)
            .Field(address, w => w.Scope, (w, v) => w.Scope = v),
        l => new Wire { Address = l.Address, Scope = l.InScope },
        w => new Reservation(w.Scope, w.Address));

    /// <summary>A scope, by its address or its prefix.</summary>
    public sealed record Scope(IPAddress Address) : DhcpOptionLevel;

    public sealed record Reservation(IPAddress InScope, IPAddress Address) : DhcpOptionLevel;

    /// <summary>A multicast scope, by its name. Only for DHCPv4.</summary>
    public sealed record Multicast(string? Name) : DhcpOptionLevel;

    private sealed record DefaultLevel : DhcpOptionLevel;

    private sealed record ServerLevel : DhcpOptionLevel;

    private sealed class Wire
    {
        public IPAddress Address { get; set; } = IPAddress.Any;

        public IPAddress Scope { get; set; } = IPAddress.Any;
    }
}

/// <summary>A user class or a vendor class (<c>DHCP_CLASS_INFO</c>).</summary>
public sealed class DhcpClass
{
    internal static readonly NdrType<DhcpClass> Ndr = Checked(
        Struct<DhcpClass>()
            .Field(Text, c => c.Name, (c, v) => c.Name = v)
            .Field(Text, c => c.Comment, (c, v) => c.Comment = v)
            .Field(U32, c => c._length ?? (uint)c.Data.Length, (c, v) => c._length = v)
            .Field(Bool32, c => c.IsVendor, (c, v) => c.IsVendor = v)
            .Field(U32, c => c.Flags, (c, v) => c.Flags = v)
            .Field(Unique(ConformantBytes), c => c.Data.Length == 0 ? null : c.Data, (c, v) => c.Data = v ?? []),
        c => c.CheckLength());

    /// <summary>Only while the class is read.</summary>
    private uint? _length;

    public string? Name { get; set; }

    public string? Comment { get; set; }

    public bool IsVendor { get; set; }

    public uint Flags { get; set; }

    /// <summary>What the clients of the class send.</summary>
    public byte[] Data { get; set; } = [];

    private void CheckLength()
    {
        if (_length != Data.Length)
        {
            throw new WireFormatException($"a class with a length of {_length} for {Data.Length} bytes");
        }

        _length = null;
    }
}

/// <summary>The options of a level for a user class, a vendor class or none.</summary>
public sealed class DhcpClassOptions
{
    internal static readonly NdrType<DhcpClassOptions> Ndr = Struct<DhcpClassOptions>()
        .Field(Text, o => o.UserClass, (o, v) => o.UserClass = v)
        .Field(Text, o => o.VendorClass, (o, v) => o.VendorClass = v)
        .Field(Bool32, o => o.IsVendor, (o, v) => o.IsVendor = v)
        .Field(
            Unique(Counted(DhcpOption.Ndr)),
            o => o.Options.Length == 0 ? null : o.Options,
            (o, v) => o.Options = v ?? []);

    public string? UserClass { get; set; }

    public string? VendorClass { get; set; }

    public bool IsVendor { get; set; }

    public DhcpOption[] Options { get; set; } = [];
}

/// <summary>All the options of a level (<c>DHCP_ALL_OPTION_VALUES</c>).</summary>
public sealed class DhcpAllOptions
{
    internal static readonly NdrType<DhcpAllOptions> Ndr = Struct<DhcpAllOptions>()
        .Field(U32, o => o.Flags, (o, v) => o.Flags = v)
        .Field(CountedMembers(DhcpClassOptions.Ndr), o => o.Classes, (o, v) => o.Classes = v);

    public uint Flags { get; set; }

    public DhcpClassOptions[] Classes { get; set; } = [];
}
