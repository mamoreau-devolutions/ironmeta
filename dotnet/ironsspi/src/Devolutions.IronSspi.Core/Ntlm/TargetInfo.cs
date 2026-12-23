using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>The kinds of <c>AV_PAIR</c> (MS-NLMP 2.2.2.1).</summary>
internal enum AvId : ushort
{
    EndOfList = 0,
    NetBiosComputerName = 1,
    NetBiosDomainName = 2,
    DnsComputerName = 3,
    DnsDomainName = 4,
    DnsTreeName = 5,
    Flags = 6,
    Timestamp = 7,
    SingleHost = 8,
    TargetName = 9,
    ChannelBindings = 10,
}

/// <summary>One <c>AV_PAIR</c>. Its kind may be one that MS-NLMP does not define.</summary>
internal readonly record struct AvPair(AvId Id, ReadOnlyMemory<byte> Value);

/// <summary>
/// The lists of <c>AV_PAIR</c>: that of a CHALLENGE, with what the server says of itself, and that of an AUTHENTICATE,
/// which repeats it with what the client adds.
/// </summary>
internal static class TargetInfo
{
    /// <summary>The bit of <see cref="AvId.Flags"/> that announces a MIC.</summary>
    internal const uint HasMic = 0x0000_0002;

    /// <summary>
    /// What follows is not the client's own end of the list only: Windows, too, leaves four more zeros.
    /// </summary>
    private const int EndLength = 8;

    private const int TimestampLength = sizeof(ulong);
    private const int FlagsLength = sizeof(uint);
    private const int MinSingleHostLength = 48;

    /// <summary>Reads the pairs before the end of the list. What follows that end is not part of it.</summary>
    /// <exception cref="WireFormatException">A pair is cut off, or does not have the size of its kind.</exception>
    internal static List<AvPair> Read(ReadOnlyMemory<byte> list)
    {
        var pairs = new List<AvPair>();
        var reader = new WireReader(list.Span);
        while (!reader.IsEmpty)
        {
            var id = (AvId)reader.ReadUInt16LittleEndian();
            var length = reader.ReadUInt16LittleEndian();
            if (!IsValidLength(id, length))
            {
                throw new WireFormatException("an NTLM AV pair does not have the size of its kind");
            }

            if (id == AvId.EndOfList)
            {
                break;
            }

            var start = reader.Position;
            reader.Skip(length);
            pairs.Add(new AvPair(id, list.Slice(start, length)));
        }

        return pairs;
    }

    internal static ReadOnlyMemory<byte>? Find(List<AvPair> pairs, AvId id)
    {
        foreach (var pair in pairs)
        {
            if (pair.Id == id)
            {
                return pair.Value;
            }
        }

        return null;
    }

    /// <summary>The list of a CHALLENGE. The names may be empty, but Windows wants them all to be there.</summary>
    internal static byte[] ForChallenge(NtlmServerNames names, long timestamp)
    {
        var writer = new WireWriter();
        Write(writer, AvId.NetBiosDomainName, Utf16.GetBytes(names.NetBiosDomain));
        Write(writer, AvId.NetBiosComputerName, Utf16.GetBytes(names.NetBiosComputer));
        Write(writer, AvId.DnsDomainName, Utf16.GetBytes(names.DnsDomain));
        Write(writer, AvId.DnsComputerName, Utf16.GetBytes(names.DnsComputer));
        Span<byte> time = stackalloc byte[TimestampLength];
        BinaryPrimitives.WriteInt64LittleEndian(time, timestamp);
        Write(writer, AvId.Timestamp, time);
        Write(writer, AvId.EndOfList, default);
        return writer.ToArray();
    }

    /// <summary>
    /// The list of an AUTHENTICATE (MS-NLMP 3.1.5.1.2). The names and the time are the server's to give. The others are
    /// the client's alone, and what the server puts there instead is left out.
    /// </summary>
    internal static byte[] ForAuthenticate(
        List<AvPair> serverPairs, ReadOnlySpan<byte> channelBindingHash, string targetName)
    {
        var writer = new WireWriter();
        var seen = 0;
        foreach (var (id, value) in serverPairs)
        {
            if (id is (>= AvId.NetBiosComputerName and <= AvId.DnsTreeName) or AvId.Timestamp && (seen & (1 << (int)id)) == 0)
            {
                seen |= 1 << (int)id;
                Write(writer, id, value.Span);
            }
        }

        Span<byte> flags = stackalloc byte[FlagsLength];
        BinaryPrimitives.WriteUInt32LittleEndian(flags, HasMic);
        Write(writer, AvId.Flags, flags);
        if (!channelBindingHash.IsEmpty)
        {
            Write(writer, AvId.ChannelBindings, channelBindingHash);
        }

        // Servers with Extended Protection want the name of the service.
        if (targetName.Length != 0)
        {
            Write(writer, AvId.TargetName, Utf16.GetBytes(targetName));
        }

        writer.WriteZeros(EndLength);
        return writer.ToArray();
    }

    private static void Write(WireWriter writer, AvId id, ReadOnlySpan<byte> value)
    {
        writer.WriteUInt16LittleEndian((ushort)id);
        writer.WriteUInt16LittleEndian(checked((ushort)value.Length));
        writer.WriteBytes(value);
    }

    private static bool IsValidLength(AvId id, int length) => id switch
    {
        AvId.EndOfList => length == 0,
        AvId.Flags => length == FlagsLength,
        AvId.Timestamp => length == TimestampLength,

        // What follows the identifier of the machine is to be ignored (2.2.2.2): Windows 11 sends 80 bytes.
        AvId.SingleHost => length >= MinSingleHostLength,
        AvId.ChannelBindings => length == ChannelBindingHash.Length,
        <= AvId.DnsTreeName or AvId.TargetName => length % sizeof(char) == 0,
        _ => true,
    };
}

/// <summary>What a server calls itself in its CHALLENGE, each empty when it does not tell.</summary>
internal sealed record NtlmServerNames(
    string NetBiosDomain = "", string NetBiosComputer = "", string DnsDomain = "", string DnsComputer = "");
