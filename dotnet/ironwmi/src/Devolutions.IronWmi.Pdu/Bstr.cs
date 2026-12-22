using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// <c>BSTR</c> ([MS-OAUT] 2.2.23), a string without terminator: a unique pointer to a <c>FLAGGED_WORD_BLOB</c>.
/// </summary>
public static class Bstr
{
    /// <summary><c>cBytes</c> of a NULL string that is sent as a blob.</summary>
    private const uint NullLength = 0xFFFF_FFFF;

    private static readonly NdrType<Blob?> BlobNdr = Unique(Struct<Blob>()
        .Field(U32, b => b.ByteCount, (b, v) => b.ByteCount = v)
        .Field(U32, b => b.Size, (b, v) => b.Size = v)
        .Field(Conformant(U16), b => b.Data, (b, v) => b.Data = v));

    /// <summary>Writes the string as a parameter; null is a null pointer.</summary>
    public static void Write(NdrEncoder encoder, string? value)
    {
        ArgumentNullException.ThrowIfNull(encoder);
        encoder.WriteValue(BlobNdr, value is null ? null : new Blob
        {
            ByteCount = checked((uint)value.Length * 2),
            Size = (uint)value.Length,
            Data = [.. value.Select(c => (ushort)c)],
        });
    }

    /// <summary>
    /// Reads a parameter; a null pointer is null. The three counts of the blob must agree: a filter would otherwise read
    /// another string than the server.
    /// </summary>
    public static string? Read(NdrDecoder decoder)
    {
        ArgumentNullException.ThrowIfNull(decoder);
        if (decoder.ReadValue(BlobNdr) is not { } blob)
        {
            return null;
        }

        if (blob.Size != blob.Data.Length)
        {
            throw new WireFormatException($"BSTR: {blob.Size} units announced, {blob.Data.Length} sent");
        }

        if (blob is { ByteCount: NullLength, Size: 0 })
        {
            return null;
        }

        if (((ulong)blob.ByteCount + 1) / 2 != blob.Size)
        {
            throw new WireFormatException($"BSTR: {blob.ByteCount} bytes in {blob.Size} units");
        }

        return string.Create(blob.Data.Length, blob.Data, (chars, units) =>
        {
            for (var i = 0; i < chars.Length; i++)
            {
                chars[i] = (char)units[i];
            }
        });
    }

    /// <summary><c>FLAGGED_WORD_BLOB</c>.</summary>
    private sealed class Blob
    {
        public uint ByteCount { get; set; }

        public uint Size { get; set; }

        public ushort[] Data { get; set; } = [];
    }
}
