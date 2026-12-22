using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>
/// The version 1 durable handle create contexts ([MS-SMB2] 2.2.13.2.3, 2.2.13.2.4, 2.2.14.2.3).
/// </summary>
public static class DurableHandleV1
{
    /// <summary>SMB2_CREATE_DURABLE_HANDLE_REQUEST (<c>DHnQ</c>): 16 reserved bytes.</summary>
    public static byte[] EncodeRequest() => new byte[16];

    /// <summary>SMB2_CREATE_DURABLE_HANDLE_RESPONSE (<c>DHnQ</c>): 8 reserved bytes.</summary>
    public static byte[] EncodeResponse() => new byte[8];

    /// <summary>
    /// SMB2_CREATE_DURABLE_HANDLE_RECONNECT (<c>DHnC</c>): the handle of the open to reestablish.
    /// </summary>
    public static byte[] EncodeReconnect(FileId fileId)
    {
        var writer = new WireWriter(16);
        fileId.Encode(writer);
        return writer.ToArray();
    }

    /// <summary>Decodes SMB2_CREATE_DURABLE_HANDLE_RECONNECT.</summary>
    public static FileId DecodeReconnect(ReadOnlySpan<byte> data)
    {
        var reader = DurableFlags.Reader("DurableReconnect", data, 16);
        return FileId.Decode(ref reader);
    }
}

internal static class DurableFlags
{
    /// <summary><c>SMB2_DHANDLE_FLAG_PERSISTENT</c>.</summary>
    private const uint Persistent = 0x0000_0002;

    public static WireReader Reader(string context, ReadOnlySpan<byte> data, int size) =>
        data.Length == size ? new WireReader(data) : throw Body.Invalid(context, "length", $"not {size} bytes");

    public static void Write(WireWriter writer, bool persistent) =>
        writer.WriteUInt32LittleEndian(persistent ? Persistent : 0);

    public static bool Read(ref WireReader reader) => (reader.ReadUInt32LittleEndian() & Persistent) != 0;
}

/// <summary>SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 (<c>DH2Q</c>, SMB 3.x; [MS-SMB2] 2.2.13.2.11).</summary>
public sealed record DurableRequestV2
{
    public const int Size = 32;

    /// <summary>
    /// Milliseconds the server keeps the handle after a disconnection; 0 lets the server choose.
    /// </summary>
    public uint TimeoutMilliseconds { get; init; }

    public bool Persistent { get; init; }

    /// <summary>Identifies the create request.</summary>
    public Guid CreateGuid { get; init; }

    public byte[] Encode()
    {
        var writer = new WireWriter(Size);
        writer.WriteUInt32LittleEndian(TimeoutMilliseconds);
        DurableFlags.Write(writer, Persistent);
        writer.WriteUInt64LittleEndian(0);
        writer.WriteGuid(CreateGuid);
        return writer.ToArray();
    }

    public static DurableRequestV2 Decode(ReadOnlySpan<byte> data)
    {
        var reader = DurableFlags.Reader(nameof(DurableRequestV2), data, Size);
        var timeout = reader.ReadUInt32LittleEndian();
        var persistent = DurableFlags.Read(ref reader);
        reader.Skip(8);
        return new DurableRequestV2
        {
            TimeoutMilliseconds = timeout,
            Persistent = persistent,
            CreateGuid = reader.ReadGuid(),
        };
    }
}

/// <summary>SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2 (<c>DH2Q</c>; [MS-SMB2] 2.2.14.2.12).</summary>
public sealed record DurableResponseV2
{
    public const int Size = 8;

    public uint TimeoutMilliseconds { get; init; }

    public bool Persistent { get; init; }

    public byte[] Encode()
    {
        var writer = new WireWriter(Size);
        writer.WriteUInt32LittleEndian(TimeoutMilliseconds);
        DurableFlags.Write(writer, Persistent);
        return writer.ToArray();
    }

    public static DurableResponseV2 Decode(ReadOnlySpan<byte> data)
    {
        var reader = DurableFlags.Reader(nameof(DurableResponseV2), data, Size);
        return new DurableResponseV2
        {
            TimeoutMilliseconds = reader.ReadUInt32LittleEndian(),
            Persistent = DurableFlags.Read(ref reader),
        };
    }
}

/// <summary>SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 (<c>DH2C</c>; [MS-SMB2] 2.2.13.2.12).</summary>
public sealed record DurableReconnectV2
{
    public const int Size = 36;

    public FileId FileId { get; init; }

    public Guid CreateGuid { get; init; }

    public bool Persistent { get; init; }

    public byte[] Encode()
    {
        var writer = new WireWriter(Size);
        FileId.Encode(writer);
        writer.WriteGuid(CreateGuid);
        DurableFlags.Write(writer, Persistent);
        return writer.ToArray();
    }

    public static DurableReconnectV2 Decode(ReadOnlySpan<byte> data)
    {
        var reader = DurableFlags.Reader(nameof(DurableReconnectV2), data, Size);
        return new DurableReconnectV2
        {
            FileId = FileId.Decode(ref reader),
            CreateGuid = reader.ReadGuid(),
            Persistent = DurableFlags.Read(ref reader),
        };
    }
}
