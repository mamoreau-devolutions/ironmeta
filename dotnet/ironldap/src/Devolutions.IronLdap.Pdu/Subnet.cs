using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// A range of addresses, the name of a <c>subnet</c> object, such as <c>10.1.0.0/16</c> or <c>2001:db8::/32</c> (MS-ADTS
/// 6.1.1.2.2.2.1).
/// </summary>
public sealed record Subnet
{
    private readonly UInt128 _bits;

    /// <param name="address">Its first address: for IPv4, the bits after those of the subnet are zero.</param>
    /// <param name="prefixLength">How many bits its addresses have in common.</param>
    /// <exception cref="ArgumentOutOfRangeException">The length is zero, or more than the address has.</exception>
    /// <exception cref="ArgumentException">The address is not the first one, or is only the mask.</exception>
    public Subnet(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentOutOfRangeException.ThrowIfLessThan(prefixLength, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(prefixLength, 8 * address.GetAddressBytes().Length);
        _bits = Bits(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var mask = uint.MaxValue << (32 - prefixLength);
            if (((uint)_bits & ~mask) != 0 || (uint)_bits == mask)
            {
                throw new ArgumentException("the address is not the first one of the subnet", nameof(address));
            }
        }

        // Without a zone, which is not a part of it.
        Address = new IPAddress(address.GetAddressBytes());
        PrefixLength = prefixLength;
    }

    /// <summary>Its first address.</summary>
    public IPAddress Address { get; }

    /// <summary>How many bits its addresses have in common.</summary>
    public int PrefixLength { get; }

    /// <summary>
    /// Reads a name; null when it is not valid. The address has to be in the one form that Active Directory takes: no leading
    /// zero, and IPv6 as in RFC 5952.
    /// </summary>
    public static Subnet? TryParse(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var slash = name.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0
            || !IPAddress.TryParse(name.AsSpan(0, slash), out var address)
            || !Format(address).Equals(name[..slash], StringComparison.OrdinalIgnoreCase)
            || !int.TryParse(name.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var length)
            || name[slash + 1] == '0')
        {
            return null;
        }

        try
        {
            return new Subnet(address, length);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Reads a name, as <see cref="TryParse"/> does.</summary>
    /// <exception cref="FormatException">It is not valid.</exception>
    public static Subnet Parse(string name) => TryParse(name)
        ?? throw new FormatException("not a subnet in its shortest form, such as 10.1.0.0/16 or 2001:db8::/32");

    /// <summary>Whether an address is in it. An IPv4 address written as an IPv6 one counts as IPv4.</summary>
    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var size = Address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        return address.AddressFamily == Address.AddressFamily
            && (_bits ^ Bits(address)) >> (size - PrefixLength) == 0;
    }

    /// <summary>Its name.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{Format(Address)}/{PrefixLength}");

    private static UInt128 Bits(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4
            ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    /// <summary>
    /// As RFC 5952: <see cref="IPAddress.ToString()"/> also writes some IPv6 addresses with an IPv4 one at the end.
    /// </summary>
    private static string Format(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return address.ToString();
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return $"::ffff:{address.MapToIPv4()}";
        }

        var bytes = address.GetAddressBytes();
        var groups = Enumerable.Range(0, 8).Select(i => BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(2 * i))).ToArray();
        string Join(IEnumerable<ushort> part) =>
            string.Join(':', part.Select(group => group.ToString("x", CultureInfo.InvariantCulture)));

        // The first of the longest runs of at least two zeros.
        var (start, length) = (0, 1);
        for (var i = 0; i < 8; i++)
        {
            var run = groups.Skip(i).TakeWhile(group => group == 0).Count();
            if (run > length)
            {
                (start, length) = (i, run);
            }
        }

        return length < 2 ? Join(groups) : $"{Join(groups.Take(start))}::{Join(groups.Skip(start + length))}";
    }
}
