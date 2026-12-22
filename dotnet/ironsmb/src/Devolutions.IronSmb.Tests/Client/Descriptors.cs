using System.Buffers.Binary;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>Security descriptors ([MS-DTYP] 2.4.6), for the tests of access control lists.</summary>
internal static class Descriptors
{
    /// <summary>
    /// One with only an access control list, protected from inheritance, whose entries all let everyone in.
    /// </summary>
    public static byte[] WithList(int entries)
    {
        byte[] entry = [0, 0, 20, 0, 0xFF, 0x01, 0x1F, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        var data = new byte[28 + (entries * entry.Length)];
        data[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(2), 0x9004);
        data[16] = 20;
        data[20] = 2;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(22), (ushort)(data.Length - 20));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(24), (ushort)entries);
        for (var i = 0; i < entries; i++)
        {
            entry.CopyTo(data, 28 + (i * entry.Length));
        }

        return data;
    }

    /// <summary>The owner and the access control list, empty when it has none.</summary>
    public static (byte[] Owner, byte[] Dacl) PartsOf(ReadOnlyMemory<byte> descriptor)
    {
        var data = descriptor.Span;
        var owner = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
        var dacl = BinaryPrimitives.ReadInt32LittleEndian(data[16..]);
        return (
            owner == 0 ? [] : data.Slice(owner, 8 + (4 * data[owner + 1])).ToArray(),
            dacl == 0 ? [] : data.Slice(dacl, BinaryPrimitives.ReadUInt16LittleEndian(data[(dacl + 2)..])).ToArray());
    }
}
