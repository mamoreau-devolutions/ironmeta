using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>The type of the values of a column. Those of another type are read as bytes.</summary>
public enum CaValueType : byte
{
    /// <summary>A <see cref="uint"/>.</summary>
    Integer = 1,

    /// <summary>A <see cref="DateTimeOffset"/>.</summary>
    Date = 2,

    /// <summary>An array of bytes.</summary>
    Binary = 3,

    /// <summary>A <see cref="string"/>.</summary>
    Text = 4,
}

/// <summary>A column of the database (<c>CERTTRANSDBCOLUMN</c>).</summary>
/// <param name="Index">Its number in a query.</param>
/// <param name="Type">The type of its values.</param>
/// <param name="IsIndexed">Whether the database finds its values without reading every row.</param>
/// <param name="MaximumLength">In bytes.</param>
/// <param name="Name">Its name, such as those of <see cref="CaColumnName"/>.</param>
/// <param name="DisplayName">Its name in the language of the server.</param>
public sealed record CaColumn(
    uint Index, CaValueType Type, bool IsIndexed, uint MaximumLength, string Name, string DisplayName)
{
    private const uint Indexed = 0x0001_0000;

    internal static List<CaColumn> ReadAll(uint count, ReadOnlySpan<byte> bytes)
    {
        var table = new TableReader("CERTTRANSDBCOLUMN", bytes);
        table.CheckEntries(count, 20);
        var columns = new List<CaColumn>((int)count);
        for (var at = 0; at < (int)count * 20; at += 20)
        {
            var type = table.Number(at);
            columns.Add(new(
                table.Number(at + 4),
                (CaValueType)(byte)type,
                (type & Indexed) != 0,
                table.Number(at + 8),
                table.Text(table.Number(at + 12)),
                table.Text(table.Number(at + 16))));
        }

        return columns;
    }

    internal static byte[] WriteAll(IReadOnlyCollection<CaColumn> columns)
    {
        var writer = new TableWriter(columns.Count * 20);
        foreach (var column in columns)
        {
            writer.Number((column.IsIndexed ? Indexed : 0) | (byte)column.Type);
            writer.Number(column.Index);
            writer.Number(column.MaximumLength);
            writer.Text(column.Name);
            writer.Text(column.DisplayName);
        }

        return writer.ToArray();
    }
}

/// <summary>A value of a row.</summary>
/// <param name="Column">The number of its column.</param>
/// <param name="Type">Its type.</param>
/// <param name="Value">
/// A <see cref="uint"/>, a <see cref="DateTimeOffset"/>, an array of bytes or a <see cref="string"/>; null when the row has
/// none.
/// </param>
public sealed record CaCell(uint Column, CaValueType Type, object? Value);

/// <summary>A row of a view (<c>CERTTRANSDBRESULTROW</c>).</summary>
/// <param name="Id">The number of the request, or of the CRL.</param>
/// <param name="Cells">In the order of the query.</param>
public sealed record CaRow(uint Id, IReadOnlyList<CaCell> Cells)
{
    /// <summary>The value at a position of the query.</summary>
    public object? this[int position] => Cells[position].Value;
}

/// <summary>Some rows of a view.</summary>
/// <param name="Rows">The rows.</param>
/// <param name="Total">How many rows the view has. A CA tells it with the last ones.</param>
public sealed record CaRowPage(IReadOnlyList<CaRow> Rows, uint? Total)
{
    private const string Structure = "CERTTRANSDBRESULTROW";
    private const int Header = 12;
    private const int CellSize = 16;

    internal static CaRowPage ReadAll(uint count, ReadOnlySpan<byte> bytes)
    {
        var rows = new List<CaRow>();
        var budget = bytes.Length * 4L;
        for (; count > 0; count--)
        {
            var table = new TableReader(Structure, bytes);
            table.CheckEntries(1, Header);
            var (id, cells, length) = (table.Number(0), table.Number(4), table.Number(8));
            if (length > bytes.Length || length < Header || cells > (length - Header) / CellSize)
            {
                throw new WireFormatException($"{Structure}: a row of a wrong length");
            }

            // The offsets of the values are from the start of the row.
            var row = new TableReader(Structure, bytes[..(int)length], budget);
            bytes = bytes[(int)length..];
            var values = new List<CaCell>((int)cells);
            for (var at = Header; values.Count < cells; at += CellSize)
            {
                var type = (CaValueType)(byte)row.Number(at);
                var size = row.Number(at + 12);
                values.Add(new(
                    row.Number(at + 4),
                    type,
                    size == 0 ? null : CaValue.Read(type, row.Slice(row.Number(at + 8), size))));
            }

            budget = row.Budget;
            rows.Add(new(id, values));
        }

        // An entry that is not counted, after the last row of the view.
        uint? total = null;
        if (bytes.Length >= Header)
        {
            var last = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
            total = BinaryPrimitives.ReadUInt32LittleEndian(bytes[4..]) == ~last ? last : null;
        }

        return new(rows, total);
    }

    internal byte[] Write()
    {
        var bytes = new List<byte>();
        foreach (var row in Rows)
        {
            var writer = new TableWriter(Header + (row.Cells.Count * CellSize));
            foreach (var cell in row.Cells)
            {
                writer.Number((byte)cell.Type);
                writer.Number(cell.Column);
                var value = cell.Value is null ? [] : CaValue.Write(cell.Value);
                writer.Number(value.Length == 0 ? 0 : writer.Add(value));
                writer.Number((uint)value.Length);
            }

            var body = writer.ToArray();
            bytes.AddRange(TableWriter.Numbers(row.Id, (uint)row.Cells.Count, (uint)(body.Length + Header)));
            bytes.AddRange(body);
        }

        if (Total is { } total)
        {
            bytes.AddRange(TableWriter.Numbers(total, ~total, 0));
        }

        return [.. bytes];
    }
}

/// <summary>An attribute of a request (<c>CERTTRANSDBATTRIBUTE</c>).</summary>
/// <param name="Name">Its name.</param>
/// <param name="Value">Its value.</param>
public sealed record CaRequestAttribute(string Name, string Value)
{
    internal static List<CaRequestAttribute> ReadAll(uint count, ReadOnlySpan<byte> bytes)
    {
        var table = new TableReader("CERTTRANSDBATTRIBUTE", bytes);
        table.CheckEntries(count, 8);
        var attributes = new List<CaRequestAttribute>((int)count);
        for (var at = 0; at < (int)count * 8; at += 8)
        {
            attributes.Add(new(table.Text(table.Number(at)), table.Text(table.Number(at + 4))));
        }

        return attributes;
    }

    internal static byte[] WriteAll(IReadOnlyCollection<CaRequestAttribute> attributes)
    {
        var writer = new TableWriter(attributes.Count * 8);
        foreach (var attribute in attributes)
        {
            writer.Text(attribute.Name);
            writer.Text(attribute.Value);
        }

        return writer.ToArray();
    }
}

/// <summary>
/// An extension of a certificate, or one that a request asks for (<c>CERTTRANSDBEXTENSION</c>).
/// </summary>
/// <param name="Oid">The object identifier.</param>
/// <param name="IsCritical">Whether it is critical.</param>
/// <param name="IsDisabled">Whether the CA leaves it out of the certificate.</param>
/// <param name="Origin">Where it comes from: the request, the policy of the CA, an administrator and others.</param>
/// <param name="Value">In DER.</param>
public sealed record CaExtension(string Oid, bool IsCritical, bool IsDisabled, ushort Origin, byte[] Value)
{
    internal static List<CaExtension> ReadAll(uint count, ReadOnlySpan<byte> bytes)
    {
        var table = new TableReader("CERTTRANSDBEXTENSION", bytes);
        table.CheckEntries(count, 16);
        var extensions = new List<CaExtension>((int)count);
        for (var at = 0; at < (int)count * 16; at += 16)
        {
            var flags = table.Number(at + 4);
            extensions.Add(new(
                table.Text(table.Number(at)),
                (flags & 1) != 0,
                (flags & 2) != 0,
                (ushort)(flags >> 16),
                table.Slice(table.Number(at + 12), table.Number(at + 8)).ToArray()));
        }

        return extensions;
    }

    internal static byte[] WriteAll(IReadOnlyCollection<CaExtension> extensions)
    {
        var writer = new TableWriter(extensions.Count * 16);
        foreach (var extension in extensions)
        {
            writer.Text(extension.Oid);
            writer.Number(
                (extension.IsCritical ? 1u : 0) | (extension.IsDisabled ? 2u : 0) | ((uint)extension.Origin << 16));
            writer.Number((uint)extension.Value.Length);
            writer.Number(writer.Add(extension.Value));
        }

        return writer.ToArray();
    }
}

/// <summary>The values of the database, in rows and in restrictions.</summary>
internal static class CaValue
{
    /// <summary>The highest <c>FILETIME</c> that a date can hold.</summary>
    private static readonly long MaximumTime = DateTime.MaxValue.ToFileTimeUtc();

    public static object Read(CaValueType type, ReadOnlySpan<byte> bytes) => (type, bytes.Length) switch
    {
        (CaValueType.Integer, 4) => BinaryPrimitives.ReadUInt32LittleEndian(bytes),
        (CaValueType.Date, 8) => ReadTime(BinaryPrimitives.ReadInt64LittleEndian(bytes)),
        (CaValueType.Text, _) => TransBlob.ToText(bytes),
        (CaValueType.Integer or CaValueType.Date, _) =>
            throw new WireFormatException("a value of another length than its type"),
        _ => bytes.ToArray(),
    };

    public static byte[] Write(object value) => value switch
    {
        uint number => TableWriter.Numbers(number),
        DateTimeOffset time => BitConverter.GetBytes(time.ToFileTime()),
        string text => TransBlob.FromText(text),
        byte[] bytes => bytes,
        _ => throw new ArgumentException("not a value of the database of a CA", nameof(value)),
    };

    public static CaValueType TypeOf(object value) => value switch
    {
        uint => CaValueType.Integer,
        DateTimeOffset => CaValueType.Date,
        string => CaValueType.Text,
        byte[] => CaValueType.Binary,
        _ => throw new ArgumentException("not a value of the database of a CA", nameof(value)),
    };

    private static DateTimeOffset ReadTime(long time) => new(DateTime.FromFileTimeUtc(Math.Clamp(time, 0, MaximumTime)));
}

/// <summary>
/// A table that a CA sends: numbers and offsets that a server chooses. All are checked. Two of them can point to the same
/// bytes, so what is copied out of a table is limited to a few times its own length: a small answer does not become a large
/// one.
/// </summary>
internal ref struct TableReader(string structure, ReadOnlySpan<byte> bytes, long budget)
{
    private readonly ReadOnlySpan<byte> _bytes = bytes;

    public TableReader(string structure, ReadOnlySpan<byte> bytes)
        : this(structure, bytes, bytes.Length * 4L)
    {
    }

    /// <summary>How much may still be copied.</summary>
    public long Budget { get; private set; } = budget;

    public readonly void CheckEntries(uint count, int size)
    {
        if (count > (uint)(_bytes.Length / size))
        {
            throw Bad("more entries than there are bytes");
        }
    }

    public readonly uint Number(int at) => BinaryPrimitives.ReadUInt32LittleEndian(_bytes[at..]);

    public ReadOnlySpan<byte> Slice(uint offset, uint length)
    {
        if (offset > _bytes.Length || length > _bytes.Length - offset)
        {
            throw Bad("a value outside of the table");
        }

        Spend(length);
        return _bytes.Slice((int)offset, (int)length);
    }

    /// <summary>The text at an offset, with its terminator.</summary>
    public string Text(uint offset)
    {
        if (offset > _bytes.Length)
        {
            throw Bad("a text outside of the table");
        }

        var rest = _bytes[(int)offset..];
        for (var length = 0; length + 2 <= rest.Length; length += 2)
        {
            if (rest[length] == 0 && rest[length + 1] == 0)
            {
                Spend(length + 2);
                return Encoding.Unicode.GetString(rest[..length]);
            }
        }

        throw Bad("a text without its end");
    }

    private void Spend(long length)
    {
        Budget -= length;
        if (Budget < 0)
        {
            throw Bad("values that overlap");
        }
    }

    private readonly WireFormatException Bad(string reason) => new($"{structure}: {reason}");
}

/// <summary>A table under construction, with what its entries point to after them.</summary>
/// <param name="start">Where that starts.</param>
internal sealed class TableWriter(int start)
{
    private readonly List<byte> _table = [];
    private readonly List<byte> _data = [];

    public static byte[] Numbers(params uint[] values)
    {
        var bytes = new byte[values.Length * 4];
        for (var i = 0; i < values.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4), values[i]);
        }

        return bytes;
    }

    public void Number(uint value) => _table.AddRange(Numbers(value));

    public void Text(string text) => Number(Add(TransBlob.FromText(text)));

    /// <summary>The offset of these bytes, once they are in the table.</summary>
    public uint Add(byte[] bytes)
    {
        var offset = start + _data.Count;
        _data.AddRange(bytes);
        while (_data.Count % 4 != 0)
        {
            _data.Add(0);
        }

        return (uint)offset;
    }

    public byte[] ToArray() => [.. _table, .. _data];
}
