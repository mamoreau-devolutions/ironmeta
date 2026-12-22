using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// NDR type serialization version 1 (MS-RPCE 2.2.6): a constructed type marshaled on its own, behind a common header and a
/// private header, padded to 8 bytes. Activation properties use it.
/// </summary>
public static class TypeSerialization
{
    private const byte Version = 1;
    private const byte LittleEndian = 0x10;
    private const ushort CommonHeaderLength = 8;
    private const uint Filler = 0xCCCC_CCCC;

    /// <summary>Serializes <paramref name="value"/> (NDR20) with its headers.</summary>
    public static byte[] Serialize<T>(NdrType<T> type, T value)
    {
        var body = type.Encode(NdrSyntax.Ndr20, value);
        var padding = -body.Length & 7;
        var writer = new WireWriter(16 + body.Length + padding);
        writer.WriteByte(Version);
        writer.WriteByte(LittleEndian);
        writer.WriteUInt16LittleEndian(CommonHeaderLength);
        writer.WriteUInt32LittleEndian(Filler);
        writer.WriteUInt32LittleEndian((uint)(body.Length + padding));
        writer.WriteUInt32LittleEndian(0);
        writer.WriteBytes(body);
        writer.WriteZeros(padding);
        return writer.ToArray();
    }

    /// <summary>
    /// Deserializes a value from the start of <paramref name="bytes"/>, which may go on; <paramref name="consumed"/> is its
    /// size.
    /// </summary>
    public static T Deserialize<T>(NdrType<T> type, ReadOnlyMemory<byte> bytes, out int consumed)
    {
        var reader = new WireReader(bytes.Span);
        if (reader.ReadByte() != Version || reader.ReadByte() != LittleEndian)
        {
            throw new WireFormatException("type serialization: only version 1, little-endian, is supported");
        }

        var headerLength = reader.ReadUInt16LittleEndian();
        if (headerLength < CommonHeaderLength)
        {
            throw new WireFormatException("type serialization: the common header is too short");
        }

        reader.Skip(headerLength - 4);
        var length = reader.ReadUInt32LittleEndian();
        reader.Skip(4);
        if (length > reader.Remaining)
        {
            throw new WireFormatException("type serialization: the value is cut short");
        }

        var body = bytes.Slice(reader.Position, (int)length);
        consumed = reader.Position + body.Length;
        return new NdrDecoder(NdrSyntax.Ndr20, body).ReadValue(type);
    }
}
