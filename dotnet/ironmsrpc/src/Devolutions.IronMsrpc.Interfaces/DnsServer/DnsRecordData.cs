using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary><c>DNS_RECORD_TYPE</c> (MS-DNSP 2.2.2.1.1). A record may have others.</summary>
public enum DnsRecordType : ushort
{
    /// <summary>The mark of a deleted node in the directory.</summary>
    Zero = 0,
    A = 1,
    Ns = 2,
    Md = 3,
    Mf = 4,
    Cname = 5,
    Soa = 6,
    Mb = 7,
    Mg = 8,
    Mr = 9,
    Null = 0x0A,
    Wks = 0x0B,
    Ptr = 0x0C,
    Hinfo = 0x0D,
    Minfo = 0x0E,
    Mx = 0x0F,
    Txt = 0x10,
    Rp = 0x11,
    Afsdb = 0x12,
    X25 = 0x13,
    Isdn = 0x14,
    Rt = 0x15,
    Sig = 0x18,
    Key = 0x19,
    Aaaa = 0x1C,
    Loc = 0x1D,
    Nxt = 0x1E,
    Srv = 0x21,
    Atma = 0x22,
    Naptr = 0x23,
    Dname = 0x27,
    Ds = 0x2B,
    Rrsig = 0x2E,
    Nsec = 0x2F,
    Dnskey = 0x30,
    Dhcid = 0x31,
    Nsec3 = 0x32,
    Nsec3Param = 0x33,
    Tlsa = 0x34,

    /// <summary>Every type, in a request.</summary>
    All = 0xFF,
    Wins = 0xFF01,
    WinsR = 0xFF02,
}

/// <summary>The mapping flags of WINS and WINSR records.</summary>
[Flags]
public enum WinsMappingFlags : uint
{
    None = 0,

    /// <summary>The server does the lookups itself.</summary>
    Local = 0x0001_0000,

    /// <summary>The server asks remote WINS servers.</summary>
    Scope = 0x8000_0000,
}

/// <summary>The data of a record, by the layout of its type (MS-DNSP 2.2.2.2.4).</summary>
/// <remarks>
/// A server finds the record to delete by its contents, so decoding and encoding data always gives the same bytes.
/// What has no layout here is <see cref="Raw"/>.
/// </remarks>
public abstract record DnsRecordData
{
    private DnsRecordData()
    {
    }

    /// <summary>
    /// Reads the data of a record of that type and flags. Data in the wire format of DNS, or with something that its
    /// type does not explain, is <see cref="Raw"/>, not an error.
    /// </summary>
    public static DnsRecordData Decode(DnsRecordType type, DnsRecordFlags flags, ReadOnlySpan<byte> data)
    {
        if (!flags.HasFlag(DnsRecordFlags.WireFormat))
        {
            var reader = new Reader(data);
            var value = Read(type, ref reader);
            if (reader.IsComplete && data.SequenceEqual(value.Encode()))
            {
                return value;
            }
        }

        return new Raw(DnsList.Create(data));
    }

    /// <summary>Whether a record of that type may have this data: raw data goes with any type.</summary>
    public bool Fits(DnsRecordType type) => this switch
    {
        A => type == DnsRecordType.A,
        Aaaa => type == DnsRecordType.Aaaa,
        Name => type is DnsRecordType.Ns or DnsRecordType.Md or DnsRecordType.Mf or DnsRecordType.Cname
            or DnsRecordType.Mb or DnsRecordType.Mg or DnsRecordType.Mr or DnsRecordType.Ptr or DnsRecordType.Dname,
        Soa => type == DnsRecordType.Soa,
        Preference => type is DnsRecordType.Mx or DnsRecordType.Afsdb or DnsRecordType.Rt,
        Mailboxes => type is DnsRecordType.Minfo or DnsRecordType.Rp,
        Strings => type is DnsRecordType.Txt or DnsRecordType.Hinfo or DnsRecordType.Isdn or DnsRecordType.X25
            or DnsRecordType.Loc,
        Wks => type == DnsRecordType.Wks,
        Srv => type == DnsRecordType.Srv,
        Naptr => type == DnsRecordType.Naptr,
        Key => type is DnsRecordType.Key or DnsRecordType.Dnskey,
        Signature => type is DnsRecordType.Sig or DnsRecordType.Rrsig,
        Ds => type == DnsRecordType.Ds,
        Nsec => type == DnsRecordType.Nsec,
        Nsec3 => type == DnsRecordType.Nsec3,
        Nsec3Param => type == DnsRecordType.Nsec3Param,
        Dhcid => type == DnsRecordType.Dhcid,
        Tlsa => type == DnsRecordType.Tlsa,
        Atma => type == DnsRecordType.Atma,
        Nxt => type == DnsRecordType.Nxt,
        Wins => type == DnsRecordType.Wins,
        WinsR => type == DnsRecordType.WinsR,
        Tombstone => type == DnsRecordType.Zero,
        _ => true,
    };

    /// <summary>
    /// The bytes of the data, without the alignment after them. An <see cref="ArgumentException"/> tells that a value
    /// does not fit, such as a string of more than 255 bytes.
    /// </summary>
    public byte[] Encode()
    {
        var writer = new WireWriter(64);
        Write(writer);
        return writer.ToArray();
    }

    private static DnsRecordData Read(DnsRecordType type, ref Reader reader)
    {
        // The arguments are read in their order, which is that of the fields.
        switch (type)
        {
            case DnsRecordType.A:
                return new A(reader.ReadAddress(4));
            case DnsRecordType.Aaaa:
                return new Aaaa(reader.ReadAddress(16));
            case DnsRecordType.Ns or DnsRecordType.Md or DnsRecordType.Mf or DnsRecordType.Cname or DnsRecordType.Mb
                or DnsRecordType.Mg or DnsRecordType.Mr or DnsRecordType.Ptr or DnsRecordType.Dname:
                return new Name(reader.ReadText());
            case DnsRecordType.Soa:
                return new Soa(
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadText(),
                    reader.ReadText());
            case DnsRecordType.Mx or DnsRecordType.Afsdb or DnsRecordType.Rt:
                return new Preference(reader.ReadUInt16(), reader.ReadText());
            case DnsRecordType.Minfo or DnsRecordType.Rp:
                return new Mailboxes(reader.ReadText(), reader.ReadText());
            case DnsRecordType.Txt or DnsRecordType.Hinfo or DnsRecordType.Isdn or DnsRecordType.X25
                or DnsRecordType.Loc:
                var strings = new List<DnsText>();
                while (reader.HasMore)
                {
                    strings.Add(reader.ReadText());
                }

                return new Strings([.. strings]);
            case DnsRecordType.Wks:
                return new Wks(reader.ReadAddress(4), reader.ReadByte(), reader.ReadText());
            case DnsRecordType.Srv:
                return new Srv(reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadText());
            case DnsRecordType.Naptr:
                return new Naptr(
                    reader.ReadUInt16(),
                    reader.ReadUInt16(),
                    reader.ReadText(),
                    reader.ReadText(),
                    reader.ReadText(),
                    reader.ReadText());
            case DnsRecordType.Key or DnsRecordType.Dnskey:
                return new Key(reader.ReadUInt16(), reader.ReadByte(), reader.ReadByte(), reader.ReadRest());
            case DnsRecordType.Sig or DnsRecordType.Rrsig:
                return new Signature(
                    (DnsRecordType)reader.ReadUInt16(),
                    reader.ReadByte(),
                    reader.ReadByte(),
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadUInt32(),
                    reader.ReadUInt16(),
                    reader.ReadText(),
                    reader.ReadRest());
            case DnsRecordType.Ds:
                return new Ds(reader.ReadUInt16(), reader.ReadByte(), reader.ReadByte(), reader.ReadRest());
            case DnsRecordType.Nsec:
                return new Nsec(reader.ReadText(), reader.ReadRest());
            case DnsRecordType.Nsec3:
                {
                    var (algorithm, flags, iterations) = (reader.ReadByte(), reader.ReadByte(), reader.ReadUInt16());
                    var (saltLength, hashLength) = (reader.ReadByte(), reader.ReadByte());
                    return new Nsec3(
                        algorithm,
                        flags,
                        iterations,
                        reader.ReadList(saltLength),
                        reader.ReadList(hashLength),
                        reader.ReadRest());
                }

            case DnsRecordType.Nsec3Param:
                return new Nsec3Param(
                    reader.ReadByte(), reader.ReadByte(), reader.ReadUInt16(), reader.ReadList(reader.ReadByte()));
            case DnsRecordType.Dhcid:
                return new Dhcid(reader.ReadRest());
            case DnsRecordType.Tlsa:
                return new Tlsa(reader.ReadByte(), reader.ReadByte(), reader.ReadByte(), reader.ReadRest());
            case DnsRecordType.Atma:
                return new Atma(reader.ReadByte(), reader.ReadRest());
            case DnsRecordType.Nxt:
                var words = new List<ushort>();
                for (var left = reader.ReadUInt16(); left > 0 && reader.HasMore; left--)
                {
                    words.Add(reader.ReadUInt16());
                }

                return new Nxt([.. words], reader.ReadText());
            case DnsRecordType.Wins:
                {
                    var flags = (WinsMappingFlags)reader.ReadUInt32();
                    var (lookup, cache) = (reader.ReadUInt32(), reader.ReadUInt32());
                    var servers = new List<IPAddress>();
                    for (var left = reader.ReadUInt32(); left > 0 && reader.HasMore; left--)
                    {
                        servers.Add(reader.ReadAddress(4));
                    }

                    return new Wins(flags, lookup, cache, [.. servers]);
                }

            case DnsRecordType.WinsR:
                return new WinsR(
                    (WinsMappingFlags)reader.ReadUInt32(), reader.ReadUInt32(), reader.ReadUInt32(), reader.ReadText());
            case DnsRecordType.Zero:
                return new Tombstone(reader.ReadUInt64());
            default:
                return new Raw(reader.ReadRest());
        }
    }

    private static void WriteText(WireWriter writer, DnsText text)
    {
        writer.WriteByte(ByteLength(text.Length, "a string"));
        writer.WriteBytes(text.Span);
    }

    private static void WriteAddress(WireWriter writer, IPAddress address, AddressFamily family)
    {
        if (address.AddressFamily != family)
        {
            throw new ArgumentException($"{address} is not an address of the family {family}");
        }

        writer.WriteBytes(address.GetAddressBytes());
    }

    private static byte ByteLength(int length, string what) => length <= byte.MaxValue
        ? (byte)length
        : throw new ArgumentException($"{what} of {length} bytes in the data of a record, which takes 255");

    private void Write(WireWriter writer)
    {
        switch (this)
        {
            case A a:
                WriteAddress(writer, a.Address, AddressFamily.InterNetwork);
                break;
            case Aaaa aaaa:
                WriteAddress(writer, aaaa.Address, AddressFamily.InterNetworkV6);
                break;
            case Name name:
                WriteText(writer, name.Target);
                break;
            case Soa soa:
                writer.WriteUInt32LittleEndian(soa.Serial);
                writer.WriteUInt32LittleEndian(soa.Refresh);
                writer.WriteUInt32LittleEndian(soa.Retry);
                writer.WriteUInt32LittleEndian(soa.Expire);
                writer.WriteUInt32LittleEndian(soa.MinimumTtl);
                WriteText(writer, soa.PrimaryServer);
                WriteText(writer, soa.Administrator);
                break;
            case Preference preference:
                writer.WriteUInt16LittleEndian(preference.Value);
                WriteText(writer, preference.Target);
                break;
            case Mailboxes mailboxes:
                WriteText(writer, mailboxes.Mailbox);
                WriteText(writer, mailboxes.Second);
                break;
            case Strings strings:
                foreach (var text in strings.Values)
                {
                    WriteText(writer, text);
                }

                break;
            case Wks wks:
                WriteAddress(writer, wks.Address, AddressFamily.InterNetwork);
                writer.WriteByte(wks.Protocol);
                WriteText(writer, wks.Services);
                break;
            case Srv srv:
                writer.WriteUInt16LittleEndian(srv.Priority);
                writer.WriteUInt16LittleEndian(srv.Weight);
                writer.WriteUInt16LittleEndian(srv.Port);
                WriteText(writer, srv.Target);
                break;
            case Naptr naptr:
                writer.WriteUInt16LittleEndian(naptr.Order);
                writer.WriteUInt16LittleEndian(naptr.Rank);
                WriteText(writer, naptr.Flags);
                WriteText(writer, naptr.Service);
                WriteText(writer, naptr.Substitution);
                WriteText(writer, naptr.Replacement);
                break;
            case Key key:
                writer.WriteUInt16LittleEndian(key.Flags);
                writer.WriteByte(key.Protocol);
                writer.WriteByte(key.Algorithm);
                writer.WriteBytes(key.PublicKey.Span);
                break;
            case Signature signature:
                writer.WriteUInt16LittleEndian((ushort)signature.TypeCovered);
                writer.WriteByte(signature.Algorithm);
                writer.WriteByte(signature.LabelCount);
                writer.WriteUInt32LittleEndian(signature.OriginalTtl);
                writer.WriteUInt32LittleEndian(signature.Expiration);
                writer.WriteUInt32LittleEndian(signature.Inception);
                writer.WriteUInt16LittleEndian(signature.KeyTag);
                WriteText(writer, signature.Signer);
                writer.WriteBytes(signature.Value.Span);
                break;
            case Ds ds:
                writer.WriteUInt16LittleEndian(ds.KeyTag);
                writer.WriteByte(ds.Algorithm);
                writer.WriteByte(ds.DigestType);
                writer.WriteBytes(ds.Digest.Span);
                break;
            case Nsec nsec:
                WriteText(writer, nsec.Next);
                writer.WriteBytes(nsec.TypeBitmap.Span);
                break;
            case Nsec3 nsec3:
                writer.WriteByte(nsec3.Algorithm);
                writer.WriteByte(nsec3.Flags);
                writer.WriteUInt16LittleEndian(nsec3.Iterations);
                writer.WriteByte(ByteLength(nsec3.Salt.Count, "a salt"));
                writer.WriteByte(ByteLength(nsec3.NextHashedOwner.Count, "a hash"));
                writer.WriteBytes(nsec3.Salt.Span);
                writer.WriteBytes(nsec3.NextHashedOwner.Span);
                writer.WriteBytes(nsec3.TypeBitmap.Span);
                break;
            case Nsec3Param parameters:
                writer.WriteByte(parameters.Algorithm);
                writer.WriteByte(parameters.Flags);
                writer.WriteUInt16LittleEndian(parameters.Iterations);
                writer.WriteByte(ByteLength(parameters.Salt.Count, "a salt"));
                writer.WriteBytes(parameters.Salt.Span);
                break;
            case Dhcid dhcid:
                writer.WriteBytes(dhcid.Data.Span);
                break;
            case Tlsa tlsa:
                writer.WriteByte(tlsa.Usage);
                writer.WriteByte(tlsa.Selector);
                writer.WriteByte(tlsa.MatchingType);
                writer.WriteBytes(tlsa.Data.Span);
                break;
            case Atma atma:
                writer.WriteByte(atma.Format);
                writer.WriteBytes(atma.Address.Span);
                break;
            case Nxt nxt:
                if (nxt.TypeWords.Count > ushort.MaxValue)
                {
                    throw new ArgumentException($"{nxt.TypeWords.Count} words of types in an NXT record");
                }

                writer.WriteUInt16LittleEndian((ushort)nxt.TypeWords.Count);
                foreach (var word in nxt.TypeWords)
                {
                    writer.WriteUInt16LittleEndian(word);
                }

                WriteText(writer, nxt.Next);
                break;
            case Wins wins:
                writer.WriteUInt32LittleEndian((uint)wins.MappingFlags);
                writer.WriteUInt32LittleEndian(wins.LookupTimeout);
                writer.WriteUInt32LittleEndian(wins.CacheTimeout);
                writer.WriteUInt32LittleEndian((uint)wins.Servers.Count);
                foreach (var server in wins.Servers)
                {
                    WriteAddress(writer, server, AddressFamily.InterNetwork);
                }

                break;
            case WinsR wins:
                writer.WriteUInt32LittleEndian((uint)wins.MappingFlags);
                writer.WriteUInt32LittleEndian(wins.LookupTimeout);
                writer.WriteUInt32LittleEndian(wins.CacheTimeout);
                WriteText(writer, wins.ResultDomain);
                break;
            case Tombstone tombstone:
                writer.WriteUInt64LittleEndian(tombstone.Time);
                break;
            case Raw raw:
                writer.WriteBytes(raw.Data.Span);
                break;
        }
    }

    /// <summary>A: an IPv4 address.</summary>
    public sealed record A(IPAddress Address) : DnsRecordData;

    /// <summary>AAAA: an IPv6 address.</summary>
    public sealed record Aaaa(IPAddress Address) : DnsRecordData;

    /// <summary>NS, MD, MF, CNAME, MB, MG, MR, PTR and DNAME: a name.</summary>
    public sealed record Name(DnsText Target) : DnsRecordData;

    /// <summary>SOA. The intervals are in seconds.</summary>
    public sealed record Soa(
        uint Serial,
        uint Refresh,
        uint Retry,
        uint Expire,
        uint MinimumTtl,
        DnsText PrimaryServer,
        DnsText Administrator) : DnsRecordData;

    /// <summary>MX, AFSDB and RT: a name with a number that ranks it; for AFSDB, its subtype.</summary>
    public sealed record Preference(ushort Value, DnsText Target) : DnsRecordData;

    /// <summary>
    /// MINFO: the mailboxes of a list and of its errors. RP: the mailbox of a person and the name of a TXT record.
    /// </summary>
    public sealed record Mailboxes(DnsText Mailbox, DnsText Second) : DnsRecordData;

    /// <summary>TXT, HINFO, ISDN, X25 and LOC: strings of up to 255 bytes.</summary>
    public sealed record Strings(DnsList<DnsText> Values) : DnsRecordData;

    /// <summary>WKS.</summary>
    /// <param name="Address">An IPv4 address.</param>
    /// <param name="Protocol">The IP protocol number.</param>
    /// <param name="Services">
    /// Names or port numbers of services, separated by spaces. The specification counts a terminating zero byte,
    /// which is then part of this text.
    /// </param>
    public sealed record Wks(IPAddress Address, byte Protocol, DnsText Services) : DnsRecordData;

    /// <summary>SRV.</summary>
    public sealed record Srv(ushort Priority, ushort Weight, ushort Port, DnsText Target) : DnsRecordData;

    /// <summary>NAPTR. The rank is its preference among those of the same order.</summary>
    public sealed record Naptr(
        ushort Order, ushort Rank, DnsText Flags, DnsText Service, DnsText Substitution, DnsText Replacement)
        : DnsRecordData;

    /// <summary>KEY and DNSKEY.</summary>
    public sealed record Key(ushort Flags, byte Protocol, byte Algorithm, DnsList<byte> PublicKey) : DnsRecordData;

    /// <summary>SIG and RRSIG. The expiration and the inception are in seconds since 1970.</summary>
    public sealed record Signature(
        DnsRecordType TypeCovered,
        byte Algorithm,
        byte LabelCount,
        uint OriginalTtl,
        uint Expiration,
        uint Inception,
        ushort KeyTag,
        DnsText Signer,
        DnsList<byte> Value) : DnsRecordData;

    /// <summary>DS.</summary>
    public sealed record Ds(ushort KeyTag, byte Algorithm, byte DigestType, DnsList<byte> Digest) : DnsRecordData;

    /// <summary>NSEC: the next name and the bitmap of the types.</summary>
    public sealed record Nsec(DnsText Next, DnsList<byte> TypeBitmap) : DnsRecordData;

    /// <summary>NSEC3.</summary>
    public sealed record Nsec3(
        byte Algorithm,
        byte Flags,
        ushort Iterations,
        DnsList<byte> Salt,
        DnsList<byte> NextHashedOwner,
        DnsList<byte> TypeBitmap) : DnsRecordData;

    /// <summary>NSEC3PARAM.</summary>
    public sealed record Nsec3Param(byte Algorithm, byte Flags, ushort Iterations, DnsList<byte> Salt) : DnsRecordData;

    /// <summary>DHCID.</summary>
    public sealed record Dhcid(DnsList<byte> Data) : DnsRecordData;

    /// <summary>TLSA.</summary>
    public sealed record Tlsa(byte Usage, byte Selector, byte MatchingType, DnsList<byte> Data) : DnsRecordData;

    /// <summary>ATMA: the format of the address and the address.</summary>
    public sealed record Atma(byte Format, DnsList<byte> Address) : DnsRecordData;

    /// <summary>NXT: the bitmap of the types, in words, and the next name.</summary>
    public sealed record Nxt(DnsList<ushort> TypeWords, DnsText Next) : DnsRecordData;

    /// <summary>WINS: IPv4 addresses of servers. The times are in seconds.</summary>
    public sealed record Wins(
        WinsMappingFlags MappingFlags, uint LookupTimeout, uint CacheTimeout, DnsList<IPAddress> Servers)
        : DnsRecordData;

    /// <summary>WINSR. The times are in seconds.</summary>
    public sealed record WinsR(
        WinsMappingFlags MappingFlags, uint LookupTimeout, uint CacheTimeout, DnsText ResultDomain) : DnsRecordData;

    /// <summary>The mark of a deleted node: when, in units of 100 ns since 1601 (a <c>FILETIME</c>).</summary>
    public sealed record Tombstone(ulong Time) : DnsRecordData;

    /// <summary>
    /// Any other type, data in the wire format of DNS, and data that does not have the layout of its type.
    /// </summary>
    public sealed record Raw(DnsList<byte> Data) : DnsRecordData;

    /// <summary>
    /// Reads fields. One that is cut short is a default value, and the data is then not complete: data without its
    /// layout is no error, and a hostile server may send many.
    /// </summary>
    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private ReadOnlySpan<byte> _left = data;
        private bool _isCut;

        /// <summary>Whether everything was read, and nothing was missing.</summary>
        public readonly bool IsComplete => !_isCut && _left.IsEmpty;

        public readonly bool HasMore => !_isCut && !_left.IsEmpty;

        public byte ReadByte() => Take(1) is [var value] ? value : (byte)0;

        public ushort ReadUInt16()
        {
            var bytes = Take(2);
            return bytes.IsEmpty ? (ushort)0 : BinaryPrimitives.ReadUInt16LittleEndian(bytes);
        }

        public uint ReadUInt32()
        {
            var bytes = Take(4);
            return bytes.IsEmpty ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        }

        public ulong ReadUInt64()
        {
            var bytes = Take(8);
            return bytes.IsEmpty ? 0 : BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        }

        public IPAddress ReadAddress(int length)
        {
            var bytes = Take(length);
            return bytes.IsEmpty ? length == 4 ? IPAddress.Any : IPAddress.IPv6Any : new IPAddress(bytes);
        }

        /// <summary><c>DNS_RPC_NAME</c>: a length and the bytes.</summary>
        public DnsText ReadText() => new(Take(ReadByte()));

        public DnsList<byte> ReadList(int length) => DnsList.Create(Take(length));

        public DnsList<byte> ReadRest() => ReadList(_left.Length);

        /// <summary>The next bytes, or none if they are not all there.</summary>
        private ReadOnlySpan<byte> Take(int length)
        {
            if (_isCut || length > _left.Length)
            {
                _isCut = true;
                return [];
            }

            var bytes = _left[..length];
            _left = _left[length..];
            return bytes;
        }
    }
}
