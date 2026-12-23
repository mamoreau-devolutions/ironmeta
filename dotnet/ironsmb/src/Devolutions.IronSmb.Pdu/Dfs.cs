using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>REQ_GET_DFS_REFERRAL ([MS-DFSC] 2.2.2), the input of FSCTL_DFS_GET_REFERRALS.</summary>
public sealed record DfsReferralRequest
{
    /// <summary>Highest referral version this library understands.</summary>
    public const ushort HighestReferralLevel = 4;

    public ushort MaxReferralLevel { get; init; } = HighestReferralLevel;

    /// <summary>Path to resolve, such as <c>\server\share\link\file</c> (one leading backslash).</summary>
    public string RequestFileName { get; init; } = "";

    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteUInt16LittleEndian(MaxReferralLevel);
        writer.WriteBytes(Utf16.GetBytes(RequestFileName));
        writer.WriteUInt16LittleEndian(0);
        return writer.ToArray();
    }

    public static DfsReferralRequest Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        return new DfsReferralRequest
        {
            MaxReferralLevel = reader.ReadUInt16LittleEndian(),
            RequestFileName = DfsReferralResponse.NullTerminated(reader.RemainingSpan),
        };
    }
}

/// <summary><c>ReferralHeaderFlags</c> of RESP_GET_DFS_REFERRAL.</summary>
[Flags]
public enum ReferralHeaderFlags : uint
{
    None = 0,

    /// <summary>The targets are DFS root targets, which answer referral requests.</summary>
    ReferralServers = 0x0000_0001,

    /// <summary>The targets need no further referral.</summary>
    StorageServers = 0x0000_0002,
    TargetFailback = 0x0000_0004,
}

/// <summary><c>ReferralEntryFlags</c> of a referral entry.</summary>
[Flags]
public enum ReferralEntryFlags : ushort
{
    None = 0,
    NameListReferral = 0x0002,
    TargetSetBoundary = 0x0004,
}

/// <summary>One referral entry (any version).</summary>
public sealed record DfsReferral
{
    /// <summary><c>ServerType</c> of a root target.</summary>
    public const ushort ServerTypeRoot = 0x0001;

    public ushort Version { get; init; }

    public ushort ServerType { get; init; }

    public ReferralEntryFlags Flags { get; init; }

    /// <summary>Seconds.</summary>
    public uint TimeToLive { get; init; }

    /// <summary>
    /// The DFS root or link the entry resolves (for name list referrals: the domain name).
    /// </summary>
    public string DfsPath { get; init; } = "";

    public string DfsAlternatePath { get; init; } = "";

    /// <summary>The target, such as <c>\server\share\dir</c> (V1: the share name).</summary>
    public string NetworkAddress { get; init; } = "";

    /// <summary>Domain controllers of a DC referral (name list referrals only).</summary>
    public IReadOnlyList<string> ExpandedNames { get; init; } = [];

    /// <summary>
    /// <see langword="true"/> when the target is a DFS root, which answers further referral requests.
    /// </summary>
    public bool IsRoot => ServerType == ServerTypeRoot;
}

/// <summary>RESP_GET_DFS_REFERRAL ([MS-DFSC] 2.2.4).</summary>
public sealed record DfsReferralResponse
{
    /// <summary>Size of a V3 or V4 entry.</summary>
    private const int V3EntrySize = 34;

    /// <summary>
    /// The most text of a reply, in characters: a thousand targets of a long path take less. Entries may share strings,
    /// so that the size of the reply alone is no bound.
    /// </summary>
    private const int MaxText = 2 << 20;

    /// <summary>Bytes (UTF-16) of the request path matched by the referrals.</summary>
    public ushort PathConsumed { get; init; }

    public ReferralHeaderFlags HeaderFlags { get; init; }

    public IReadOnlyList<DfsReferral> Referrals { get; init; } = [];

    /// <summary>
    /// Encodes V3 or V4 entries (by their version). A name list referral (domain or DC referral, [MS-DFSC] 2.2.5.3.2)
    /// carries its domain in <see cref="DfsReferral.DfsPath"/> and its DCs in <see cref="DfsReferral.ExpandedNames"/>.
    /// </summary>
    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteUInt16LittleEndian(PathConsumed);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(DfsReferralResponse), Referrals.Count));
        writer.WriteUInt32LittleEndian((uint)HeaderFlags);

        var stringsStart = writer.Length + (Referrals.Count * V3EntrySize);
        var strings = new WireWriter();
        ushort AddString(string value, int entry)
        {
            var offset = Body.UInt16(nameof(DfsReferralResponse), stringsStart + strings.Length - entry);
            strings.WriteBytes(Utf16.GetBytes(value));
            strings.WriteUInt16LittleEndian(0);
            return offset;
        }

        foreach (var referral in Referrals)
        {
            var entry = writer.Length;
            writer.WriteUInt16LittleEndian(referral.Version);
            writer.WriteUInt16LittleEndian(V3EntrySize);
            writer.WriteUInt16LittleEndian(referral.ServerType);
            writer.WriteUInt16LittleEndian((ushort)referral.Flags);
            writer.WriteUInt32LittleEndian(referral.TimeToLive);
            writer.WriteUInt16LittleEndian(AddString(referral.DfsPath, entry));
            if ((referral.Flags & ReferralEntryFlags.NameListReferral) != 0)
            {
                writer.WriteUInt16LittleEndian(
                    Body.UInt16(nameof(DfsReferralResponse), referral.ExpandedNames.Count));
                ushort first = 0;
                for (var i = 0; i < referral.ExpandedNames.Count; i++)
                {
                    var offset = AddString(referral.ExpandedNames[i], entry);
                    first = i == 0 ? offset : first;
                }

                writer.WriteUInt16LittleEndian(first);
            }
            else
            {
                writer.WriteUInt16LittleEndian(AddString(referral.DfsAlternatePath, entry));
                writer.WriteUInt16LittleEndian(AddString(referral.NetworkAddress, entry));
            }

            writer.WriteZeros(16);
        }

        writer.WriteBytes(strings.WrittenSpan);
        return writer.ToArray();
    }

    public static DfsReferralResponse Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        var consumed = reader.ReadUInt16LittleEndian();
        var count = reader.ReadUInt16LittleEndian();
        var flags = (ReferralHeaderFlags)reader.ReadUInt32LittleEndian();

        // Each entry takes 8 bytes at least: the count, from the server, cannot reserve more than the reply holds.
        var referrals = new List<DfsReferral>(Math.Min(count, bytes.Length / 8));

        // Expanded names may be shared by entries; all of them together are bounded by the size of the reply.
        var namesBudget = bytes.Length / 4;
        var text = 0L;
        var entry = 8;
        for (var i = 0; i < count; i++)
        {
            referrals.Add(DecodeEntry(bytes, entry, ref namesBudget, out var size));
            entry += size;
            text += TextOf(referrals[i]);
            if (text > MaxText)
            {
                throw Body.Invalid(nameof(DfsReferralResponse), "strings", "too much text");
            }
        }

        return new DfsReferralResponse { PathConsumed = consumed, HeaderFlags = flags, Referrals = referrals };
    }

    /// <summary>
    /// The part of <paramref name="requestPath"/> that the referrals did not consume (with its leading backslash, if
    /// any).
    /// </summary>
    public string RemainingPath(string requestPath)
    {
        ArgumentNullException.ThrowIfNull(requestPath);
        var consumed = Math.Min((PathConsumed + 1) / 2, requestPath.Length);
        return requestPath[consumed..];
    }

    private static DfsReferral DecodeEntry(ReadOnlySpan<byte> message, int entry, ref int namesBudget, out int size)
    {
        const string context = nameof(DfsReferral);
        if (entry > message.Length)
        {
            throw new WireFormatException($"[{context}] not enough bytes: received 0, expected 8");
        }

        var reader = new WireReader(message[entry..]);
        var version = reader.ReadUInt16LittleEndian();
        size = reader.ReadUInt16LittleEndian();
        var referral = new DfsReferral
        {
            Version = version,
            ServerType = reader.ReadUInt16LittleEndian(),
            Flags = (ReferralEntryFlags)reader.ReadUInt16LittleEndian(),
        };
        if (size < 8)
        {
            throw Body.Invalid(context, "Size", "smaller than the entry header");
        }

        switch (version)
        {
            case 1:
                referral = referral with { NetworkAddress = NullTerminated(reader.ReadBytes(size - 8)) };
                break;
            case 2:
                reader.Skip(4); // Proximity
                referral = referral with { TimeToLive = reader.ReadUInt32LittleEndian() };
                referral = ReadPaths(message, entry, ref reader, referral);
                break;
            case 3 or 4:
                referral = referral with { TimeToLive = reader.ReadUInt32LittleEndian() };
                referral = (referral.Flags & ReferralEntryFlags.NameListReferral) != 0
                    ? ReadNames(message, entry, ref reader, referral, ref namesBudget)
                    : ReadPaths(message, entry, ref reader, referral);
                break;
            default:
                throw Body.Unsupported(context, $"referral version {version}");
        }

        // An entry's Size covers its fixed part at least: entries cannot overlap.
        return size >= reader.Position ? referral : throw Body.Invalid(context, "Size", "smaller than the entry");
    }

    private static DfsReferral ReadPaths(
        ReadOnlySpan<byte> message, int entry, ref WireReader reader, DfsReferral referral) => referral with
        {
            DfsPath = StringAt(message, entry + reader.ReadUInt16LittleEndian()),
            DfsAlternatePath = StringAt(message, entry + reader.ReadUInt16LittleEndian()),
            NetworkAddress = StringAt(message, entry + reader.ReadUInt16LittleEndian()),
        };

    private static DfsReferral ReadNames(
        ReadOnlySpan<byte> message, int entry, ref WireReader reader, DfsReferral referral, ref int namesBudget)
    {
        var domain = StringAt(message, entry + reader.ReadUInt16LittleEndian());
        var count = reader.ReadUInt16LittleEndian();
        int offset = reader.ReadUInt16LittleEndian();
        var names = new List<string>();
        for (var i = 0; i < count; i++)
        {
            if (--namesBudget < 0)
            {
                throw Body.Invalid(nameof(DfsReferral), "NumberOfExpandedNames", "more than the reply holds");
            }

            if (offset > ushort.MaxValue)
            {
                throw Body.Invalid(nameof(DfsReferral), "ExpandedNameOffset", "out of range");
            }

            var name = StringAt(message, entry + offset);
            offset += (name.Length + 1) * 2;
            names.Add(name);
        }

        return referral with { DfsPath = domain, ExpandedNames = names };
    }

    private static long TextOf(DfsReferral referral) =>
        referral.DfsPath.Length + referral.DfsAlternatePath.Length + referral.NetworkAddress.Length
        + referral.ExpandedNames.Sum(name => (long)name.Length);

    private static string StringAt(ReadOnlySpan<byte> message, int offset) =>
        offset <= message.Length
            ? NullTerminated(message[offset..])
            : throw Body.Invalid(nameof(DfsReferral), "offset", "past the end of the response");

    /// <summary>Decodes a UTF-16LE string up to its terminator (or the end of the bytes).</summary>
    internal static string NullTerminated(ReadOnlySpan<byte> bytes)
    {
        var length = 0;
        while (length + 2 <= bytes.Length && BinaryPrimitives.ReadUInt16LittleEndian(bytes[length..]) != 0)
        {
            length += 2;
        }

        return Utf16.GetString(bytes[..length]);
    }
}
