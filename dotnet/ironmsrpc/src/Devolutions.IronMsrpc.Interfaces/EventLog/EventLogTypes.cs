using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.EventLog;

/// <summary><c>EventType</c> (MS-EVEN 2.2.2). An event has one; a filter may combine several.</summary>
[Flags]
public enum EventType : ushort
{
    /// <summary>Means the same as <see cref="Information"/>.</summary>
    Success = 0,
    Error = 0x01,
    Warning = 0x02,
    Information = 0x04,
    AuditSuccess = 0x08,
    AuditFailure = 0x10,
}

/// <summary>
/// <c>ReadFlags</c> of <c>ElfrReadELW</c>: <see cref="Sequential"/> or <see cref="Seek"/>, with <see cref="Forwards"/>
/// or <see cref="Backwards"/>.
/// </summary>
[Flags]
public enum EventLogReadFlags : uint
{
    None = 0,

    /// <summary>From where the last read of the handle ended; the first one starts at an end of the log.</summary>
    Sequential = 0x01,

    /// <summary>From the record whose number is given.</summary>
    Seek = 0x02,

    /// <summary>From the oldest to the newest.</summary>
    Forwards = 0x04,

    /// <summary>From the newest to the oldest.</summary>
    Backwards = 0x08,
}

/// <summary>NTSTATUS values that the operations return.</summary>
public static class EventLogStatus
{
    public const uint InvalidHandle = 0xC000_0008;
    public const uint InvalidParameter = 0xC000_000D;

    /// <summary>No record is left to read.</summary>
    public const uint EndOfFile = 0xC000_0011;
    public const uint AccessDenied = 0xC000_0022;

    /// <summary>The next record does not fit the buffer.</summary>
    public const uint BufferTooSmall = 0xC000_0023;
    public const uint LogFileFull = 0xC000_0188;
}

/// <summary>An event of a log (<c>EVENTLOGRECORD</c>, MS-EVEN 2.2.3).</summary>
/// <remarks>
/// It has the strings to insert in the message, and not the message: that is in the files of the event source, on the
/// server.
/// </remarks>
public sealed record EventLogRecord
{
    private const uint Signature = 0x654C_664C;
    private const int HeaderSize = 56;

    /// <summary>The number of the record in its log, which wraps after 32 bits.</summary>
    public uint RecordNumber { get; init; }

    /// <summary>The time that the event source gives, in UTC, to the second.</summary>
    public DateTime TimeGenerated { get; init; } = DateTime.UnixEpoch;

    /// <summary>The time the event was logged, in UTC, to the second.</summary>
    public DateTime TimeWritten { get; init; } = DateTime.UnixEpoch;

    /// <summary>The whole ID, with its severity and facility: see <see cref="EventCode"/>.</summary>
    public uint EventId { get; init; }

    /// <summary>The ID that Event Viewer shows: the low 16 bits of <see cref="EventId"/>.</summary>
    public ushort EventCode => (ushort)EventId;

    public EventType EventType { get; init; }

    /// <summary>A number that the event source defines.</summary>
    public ushort Category { get; init; }

    public string SourceName { get; init; } = "";

    public string ComputerName { get; init; } = "";

    /// <summary>The user, if the event has one.</summary>
    public RpcSid? UserSid { get; init; }

    /// <summary>The strings to insert in the message.</summary>
    public IReadOnlyList<string> Strings { get; init; } = [];

    /// <summary>Binary data of the event source.</summary>
    public byte[] Data { get; init; } = [];

    /// <summary>Decodes the records of a buffer of <see cref="EventLogService.Read"/>.</summary>
    /// <param name="buffer">The bytes read, without the rest of the buffer.</param>
    public static IReadOnlyList<EventLogRecord> DecodeAll(ReadOnlySpan<byte> buffer)
    {
        var records = new List<EventLogRecord>();
        while (buffer.Length >= HeaderSize)
        {
            var length = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
            if (length < HeaderSize || length > buffer.Length)
            {
                throw new WireFormatException($"an EVENTLOGRECORD of {length} bytes, in {buffer.Length}");
            }

            records.Add(DecodeOne(buffer[..(int)length]));
            buffer = buffer[(int)length..];
        }

        return records;
    }

    /// <summary>Encodes the record, for servers and tests.</summary>
    public byte[] Encode()
    {
        var tail = new List<byte>();
        AddText(SourceName);
        AddText(ComputerName);
        Pad();
        var sidOffset = HeaderSize + tail.Count;
        if (UserSid is { } sid)
        {
            tail.Add(sid.Revision);
            tail.Add(sid.SubAuthorityCount);
            tail.AddRange(sid.IdentifierAuthority);
            foreach (var part in sid.SubAuthority)
            {
                AddUInt32(part);
            }
        }

        var stringOffset = HeaderSize + tail.Count;
        foreach (var text in Strings)
        {
            AddText(text);
        }

        var dataOffset = HeaderSize + tail.Count;
        tail.AddRange(Data);
        Pad();
        var length = HeaderSize + tail.Count + 4;
        AddUInt32((uint)length);

        var record = new byte[length];
        var header = record.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)length);
        BinaryPrimitives.WriteUInt32LittleEndian(header[4..], Signature);
        BinaryPrimitives.WriteUInt32LittleEndian(header[8..], RecordNumber);
        BinaryPrimitives.WriteUInt32LittleEndian(header[12..], ToSeconds(TimeGenerated));
        BinaryPrimitives.WriteUInt32LittleEndian(header[16..], ToSeconds(TimeWritten));
        BinaryPrimitives.WriteUInt32LittleEndian(header[20..], EventId);
        BinaryPrimitives.WriteUInt16LittleEndian(header[24..], (ushort)EventType);
        BinaryPrimitives.WriteUInt16LittleEndian(header[26..], checked((ushort)Strings.Count));
        BinaryPrimitives.WriteUInt16LittleEndian(header[28..], Category);
        BinaryPrimitives.WriteUInt32LittleEndian(header[36..], (uint)stringOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(header[40..], (uint)(stringOffset - sidOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(header[44..], (uint)sidOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(header[48..], (uint)Data.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(header[52..], (uint)dataOffset);
        tail.CopyTo(record, HeaderSize);
        return record;

        void AddText(string text) => tail.AddRange(Encoding.Unicode.GetBytes(text + "\0"));

        void AddUInt32(uint value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            tail.AddRange(bytes);
        }

        void Pad()
        {
            while ((HeaderSize + tail.Count) % 4 != 0)
            {
                tail.Add(0);
            }
        }
    }

    /// <summary>A time in seconds since 1970 in UTC, as the protocol has them.</summary>
    internal static uint ToSeconds(DateTime time)
    {
        var seconds = new DateTimeOffset(time.ToUniversalTime()).ToUnixTimeSeconds();
        return seconds is >= 0 and <= uint.MaxValue
            ? (uint)seconds
            : throw new ArgumentOutOfRangeException(nameof(time), "an event is between the years 1970 and 2106");
    }

    private static DateTime FromSeconds(uint seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;

    private static EventLogRecord DecodeOne(ReadOnlySpan<byte> record)
    {
        if (BinaryPrimitives.ReadUInt32LittleEndian(record[4..]) != Signature)
        {
            throw new WireFormatException("an EVENTLOGRECORD without its signature");
        }

        // The offset of what is not there may be anything.
        var stringCount = BinaryPrimitives.ReadUInt16LittleEndian(record[26..]);
        var stringOffset = BinaryPrimitives.ReadUInt32LittleEndian(record[36..]);
        var strings = stringCount == 0 ? [] : ReadTexts(Slice(record, stringOffset, null), stringCount);
        var sid = Slice(
            record,
            BinaryPrimitives.ReadUInt32LittleEndian(record[44..]),
            BinaryPrimitives.ReadUInt32LittleEndian(record[40..]));
        var data = Slice(
            record,
            BinaryPrimitives.ReadUInt32LittleEndian(record[52..]),
            BinaryPrimitives.ReadUInt32LittleEndian(record[48..]));
        var names = ReadTexts(record[HeaderSize..], 2);
        return new EventLogRecord
        {
            RecordNumber = BinaryPrimitives.ReadUInt32LittleEndian(record[8..]),
            TimeGenerated = FromSeconds(BinaryPrimitives.ReadUInt32LittleEndian(record[12..])),
            TimeWritten = FromSeconds(BinaryPrimitives.ReadUInt32LittleEndian(record[16..])),
            EventId = BinaryPrimitives.ReadUInt32LittleEndian(record[20..]),
            EventType = (EventType)BinaryPrimitives.ReadUInt16LittleEndian(record[24..]),
            Category = BinaryPrimitives.ReadUInt16LittleEndian(record[28..]),
            SourceName = names.ElementAtOrDefault(0) ?? "",
            ComputerName = names.ElementAtOrDefault(1) ?? "",
            UserSid = ReadSid(sid),
            Strings = strings,
            Data = data.ToArray(),
        };
    }

    /// <summary>A part of a record, to its end without a length; empty when its length is 0, wherever it is.</summary>
    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> record, uint offset, uint? length)
    {
        if (length == 0)
        {
            return [];
        }

        if (offset > record.Length || length > (uint)record.Length - offset)
        {
            throw new WireFormatException(
                $"an EVENTLOGRECORD of {record.Length} bytes with a part of {length} at offset {offset}");
        }

        return length is { } count ? record.Slice((int)offset, (int)count) : record[(int)offset..];
    }

    /// <summary>Reads UTF-16 texts that each end with a NUL: as many as there are, up to a count.</summary>
    private static List<string> ReadTexts(ReadOnlySpan<byte> bytes, int count)
    {
        var texts = new List<string>();
        var start = 0;
        for (var i = 0; i + 1 < bytes.Length && texts.Count < count; i += 2)
        {
            if (bytes[i] == 0 && bytes[i + 1] == 0)
            {
                texts.Add(Encoding.Unicode.GetString(bytes[start..i]));
                start = i + 2;
            }
        }

        return texts;
    }

    /// <summary>A binary SID; null when there is none, or it is cut.</summary>
    private static RpcSid? ReadSid(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8 || bytes.Length < 8 + (4 * bytes[1]))
        {
            return null;
        }

        var parts = new uint[bytes[1]];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(8 + (4 * i))..]);
        }

        return new RpcSid
        {
            Revision = bytes[0],
            SubAuthorityCount = bytes[1],
            IdentifierAuthority = bytes[2..8].ToArray(),
            SubAuthority = parts,
        };
    }
}

/// <summary>
/// Which events <see cref="EventLogClient.ReadAsync"/> returns, and in which order. All of them by default.
/// </summary>
public sealed record EventLogQuery
{
    /// <summary>The events generated at this time or after it.</summary>
    public DateTime? From { get; init; }

    /// <summary>The events generated before this time.</summary>
    public DateTime? To { get; init; }

    /// <summary>The events of any of these types.</summary>
    public EventType? Types { get; init; }

    /// <summary>The events of this source, whatever the case.</summary>
    public string? SourceName { get; init; }

    /// <summary>The most events to return.</summary>
    public int? MaximumCount { get; init; }

    /// <summary>
    /// Starts with the oldest event, and not the newest. With <see cref="From"/>, the newest first is faster: it does
    /// not read the events logged before.
    /// </summary>
    public bool OldestFirst { get; init; }

    internal bool Matches(EventLogRecord record)
    {
        var type = record.EventType == EventType.Success ? EventType.Information : record.EventType;
        return (From is not { } from || record.TimeGenerated >= from.ToUniversalTime())
            && (To is not { } to || record.TimeGenerated < to.ToUniversalTime())
            && (Types is not { } types || (types & type) != 0)
            && (SourceName is null || record.SourceName.Equals(SourceName, StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>An event to log with <see cref="RemoteEventSource.ReportAsync"/>.</summary>
public sealed class NewEvent
{
    /// <summary>When it happened: now by default.</summary>
    public DateTime Time { get; init; } = DateTime.UtcNow;

    public EventType EventType { get; init; } = EventType.Information;

    public ushort Category { get; init; }

    public uint EventId { get; init; }

    /// <summary>The computer the event comes from.</summary>
    public required string ComputerName { get; init; }

    public RpcSid? UserSid { get; init; }

    /// <summary>The strings to insert in the message: <see cref="EventLogService.MaxStrings"/> at most.</summary>
    public IReadOnlyList<string> Strings { get; init; } = [];

    /// <summary>Binary data: <see cref="EventLogService.MaxDataSize"/> bytes at most.</summary>
    public byte[] Data { get; init; } = [];
}
