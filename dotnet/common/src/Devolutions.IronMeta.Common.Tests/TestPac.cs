using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>A PAC as a domain controller makes it (MS-PAC), with invented names and SIDs.</summary>
internal sealed class TestPac
{
    internal const int LogonInfo = 1;
    internal const int ServerChecksum = 6;
    internal const int KdcChecksum = 7;
    internal const int ClientInfo = 10;
    internal const int UpnDnsInfo = 12;

    internal string ClientName { get; init; } = TestKdc.Client.UserName;

    /// <summary>Added to the time of the logon.</summary>
    internal TimeSpan ClientTimeShift { get; init; }

    internal string AccountName { get; init; } = TestKdc.Client.UserName;

    internal uint UserId { get; init; } = 1105;

    /// <summary>The primary group is among them.</summary>
    internal (uint Id, uint Attributes)[] Groups { get; init; } = [(513, 7), (1110, 7), (1111, 0)];

    /// <summary>That the next two lists are there.</summary>
    internal uint UserFlags { get; init; } = 0x220;

    internal (uint[] Sid, uint Attributes)[] ExtraSids { get; init; } =
        [([21, 7, 8, 9, 1200], 7), ([32, 544], 7), ([21, 7, 8, 9, 1201], 0)];

    internal (uint Id, uint Attributes)[] ResourceGroups { get; init; } = [(1300, 0x20000007)];

    /// <summary>The SID in <c>UPN_DNS_INFO</c>.</summary>
    internal uint[] UpnSid { get; init; } = [21, 1, 2, 3, 1105];

    internal string Upn { get; init; } = "alice@example.com";

    /// <summary>The type of the signature of the KDC, and its size.</summary>
    internal (uint Type, int Length) KdcSignature { get; init; } = (16, 12);

    /// <summary>The user principal name is made of the name and the domain.</summary>
    internal bool IsUpnConstructed { get; init; }

    /// <summary>
    /// Buffers of other types: the attributes and the requestor, the signature of the ticket, the extended one of the KDC, and a type
    /// that does not exist.
    /// </summary>
    internal (int Type, byte[] Data)[] Others { get; init; } =
        [(17, [2, 0, 0, 0, 1, 0, 0, 0]), (18, new byte[28]), (16, new byte[16]), (19, new byte[16]), (99, [1])];

    /// <summary>The PAC, signed with the key of the service as the KDC does. The other signatures are invented.</summary>
    internal byte[] Build(byte[] key, DateTimeOffset logon)
    {
        byte[] signature = [.. UInt32(key.Length == 32 ? 16u : 15u), .. new byte[12]];
        (int Type, byte[] Data)[] buffers =
        [
            (LogonInfo, BuildLogonInfo()),
            (ClientInfo, BuildClientInfo(logon)),
            (UpnDnsInfo, BuildUpnDnsInfo()),
            .. Others,
            (ServerChecksum, signature),
            (KdcChecksum, [.. UInt32(KdcSignature.Type), .. new byte[KdcSignature.Length]]),
        ];
        List<byte> header = [.. UInt32((uint)buffers.Length), .. UInt32(0)];
        List<byte> data = [];
        foreach (var (type, content) in buffers)
        {
            header.AddRange(UInt32((uint)type));
            header.AddRange(UInt32((uint)content.Length));
            header.AddRange(BitConverter.GetBytes((ulong)(8 + (16 * buffers.Length) + data.Count)));
            data.AddRange(content);
            Pad(data, 8);
        }

        byte[] pac = [.. header, .. data];
        var mac = HMACSHA1.HashData(KerberosSignature.DeriveKey(key, [0, 0, 0, 17, 0x99]), pac)[..12];
        mac.CopyTo(pac, Offset(pac, ServerChecksum) + 4);
        pac.AsSpan(Offset(pac, KdcChecksum) + 4, KdcSignature.Length).Fill(0xAA);
        return pac;
    }

    /// <summary>
    /// The authorization data of a ticket with this PAC, in <c>AD-IF-RELEVANT</c>. The time is in whole seconds, as in the ticket.
    /// </summary>
    internal byte[] BuildAuthorizationData(byte[] key, DateTimeOffset logon) =>
        Wrap(Build(key, DateTimeOffset.FromUnixTimeSeconds(logon.ToUnixTimeSeconds())));

    internal static byte[] Wrap(byte[] pac) => Entry(1, Entry(128, pac));

    /// <summary>Where the buffer of the type is.</summary>
    internal static int Offset(byte[] pac, int type)
    {
        for (var entry = 8; ; entry += 16)
        {
            if (BinaryPrimitives.ReadInt32LittleEndian(pac.AsSpan(entry)) == type)
            {
                return (int)BinaryPrimitives.ReadInt64LittleEndian(pac.AsSpan(entry + 8));
            }
        }
    }

    private static byte[] Entry(int type, byte[] data)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                writer.WriteInteger(type);
            }

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
            {
                writer.WriteOctetString(data);
            }
        }

        return writer.Encode();
    }

    private byte[] BuildLogonInfo()
    {
        var structure = new Ndr();
        structure.Fixed.AddRange(UInt32(1));
        structure.Fixed.AddRange(new byte[48]);
        structure.AddString(AccountName);
        structure.AddString("Full name of odd length");
        for (var i = 0; i < 4; i++)
        {
            structure.AddString(string.Empty);
        }

        structure.Fixed.AddRange(UInt32(0));
        structure.Fixed.AddRange(UInt32(UserId));
        structure.Fixed.AddRange(UInt32(513));
        structure.AddGroups(Groups);
        structure.Fixed.AddRange(UInt32(UserFlags));
        structure.Fixed.AddRange(new byte[16]);
        structure.AddString("DC1");
        structure.AddString("EXAMPLE");
        structure.AddSid([21, 1, 2, 3]);
        structure.Fixed.AddRange(new byte[40]);
        structure.Fixed.AddRange(UInt32((uint)ExtraSids.Length));
        structure.Fixed.AddRange(UInt32(ExtraSids.Length == 0 ? 0u : 1));
        if (ExtraSids.Length != 0)
        {
            Pad(structure.Pointees, 4);
            structure.Pointees.AddRange(UInt32((uint)ExtraSids.Length));
            foreach (var (_, attributes) in ExtraSids)
            {
                structure.Pointees.AddRange(UInt32(1));
                structure.Pointees.AddRange(UInt32(attributes));
            }

            foreach (var (sid, _) in ExtraSids)
            {
                structure.AddSidValue(sid);
            }
        }

        if (ResourceGroups.Length == 0)
        {
            structure.Fixed.AddRange(UInt32(0));
        }
        else
        {
            structure.AddSid([21, 4, 5, 6]);
        }

        structure.AddGroups(ResourceGroups);
        List<byte> body = [.. structure.Fixed, .. structure.Pointees];
        Pad(body, 8);
        return [1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC, .. UInt32((uint)body.Count), .. UInt32(0), .. body];
    }

    private byte[] BuildClientInfo(DateTimeOffset logon) =>
    [
        .. BitConverter.GetBytes((logon + ClientTimeShift).ToFileTime()),
        .. BitConverter.GetBytes((ushort)(ClientName.Length * 2)),
        .. Encoding.Unicode.GetBytes(ClientName),
    ];

    private byte[] BuildUpnDnsInfo()
    {
        List<byte> header = [];
        List<byte> data = [];
        Add(Encoding.Unicode.GetBytes(Upn));
        Add(Encoding.Unicode.GetBytes("EXAMPLE.COM"));
        header.AddRange(UInt32(IsUpnConstructed ? 3u : 2));
        Add(Encoding.Unicode.GetBytes(AccountName));
        Add(Sid(UpnSid));
        Pad(header, 8);
        return [.. header, .. data];

        void Add(byte[] value)
        {
            header.AddRange(BitConverter.GetBytes((ushort)value.Length));
            header.AddRange(BitConverter.GetBytes((ushort)(24 + data.Count)));
            data.AddRange(value);
            Pad(data, 8);
        }
    }

    private static byte[] Sid(uint[] subAuthorities) =>
        [1, (byte)subAuthorities.Length, 0, 0, 0, 0, 0, 5, .. subAuthorities.SelectMany(BitConverter.GetBytes)];

    private static byte[] UInt32(uint value) => BitConverter.GetBytes(value);

    private static void Pad(List<byte> bytes, int alignment) =>
        bytes.AddRange(new byte[(alignment - (bytes.Count % alignment)) % alignment]);

    /// <summary>A structure in NDR, and what its pointers refer to.</summary>
    private sealed class Ndr
    {
        internal List<byte> Fixed { get; } = [];

        internal List<byte> Pointees { get; } = [];

        /// <summary>With room for a character more, as those of a domain controller sometimes have.</summary>
        internal void AddString(string value)
        {
            var length = value.Length * 2;
            var maxLength = length == 0 ? 0 : length + 2;
            Fixed.AddRange(BitConverter.GetBytes((ushort)length));
            Fixed.AddRange(BitConverter.GetBytes((ushort)maxLength));
            Fixed.AddRange(UInt32(1));
            Pad(Pointees, 4);
            Pointees.AddRange(UInt32((uint)maxLength / 2));
            Pointees.AddRange(UInt32(0));
            Pointees.AddRange(UInt32((uint)value.Length));
            Pointees.AddRange(Encoding.Unicode.GetBytes(value));
        }

        internal void AddGroups((uint Id, uint Attributes)[] groups)
        {
            Fixed.AddRange(UInt32((uint)groups.Length));
            Fixed.AddRange(UInt32(groups.Length == 0 ? 0u : 1));
            if (groups.Length != 0)
            {
                Pad(Pointees, 4);
                Pointees.AddRange(UInt32((uint)groups.Length));
                foreach (var (id, attributes) in groups)
                {
                    Pointees.AddRange(UInt32(id));
                    Pointees.AddRange(UInt32(attributes));
                }
            }
        }

        internal void AddSid(uint[] sid)
        {
            Fixed.AddRange(UInt32(1));
            AddSidValue(sid);
        }

        internal void AddSidValue(uint[] sid)
        {
            Pad(Pointees, 4);
            Pointees.AddRange(UInt32((uint)sid.Length));
            Pointees.AddRange(Sid(sid));
        }
    }
}
