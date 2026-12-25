using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Certificates.Tests;

/// <summary>The tables that a CA sends, and the queries that it gets.</summary>
public class CaTableTests
{
    private static readonly CaColumn[] Columns =
    [
        new(7, CaValueType.Integer, true, 64, "Number", "Number é"),
        new(8, CaValueType.Date, false, 64, "When", "When é"),
        new(9, CaValueType.Binary, false, 64, "Bytes", "Bytes é"),
        new(10, CaValueType.Text, false, 64, "Text", "Text é"),
    ];

    private static readonly CaExtension Extension = new("2.5.29.15", true, false, 3, [3, 2, 5, 0xA0]);

    private static readonly object[] Values =
        [5u, new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero), new byte[] { 1, 2, 3 }, "héllo"];

    [Fact]
    public void Tables()
    {
        Assert.Equal(Columns, CaColumn.ReadAll(4, CaColumn.WriteAll(Columns)));
        var page = CaRowPage.ReadAll(2, Page().Write());
        Assert.Equal(2u, page.Total);
        Assert.Equal([3u, 9], page.Rows.Select(row => row.Id));
        Assert.Equal(Values, page.Rows[0].Cells.Select(cell => cell.Value));
        Assert.Equal([7u, 8, 9, 10], page.Rows[0].Cells.Select(cell => cell.Column));
        Assert.All(page.Rows[1].Cells, cell => Assert.Null(cell.Value));
        CaRequestAttribute[] attributes = [new("a", "")];
        Assert.Equal(attributes, CaRequestAttribute.ReadAll(1, CaRequestAttribute.WriteAll(attributes)));
        var extension = Assert.Single(CaExtension.ReadAll(1, CaExtension.WriteAll([Extension])));
        Assert.Equal(Extension.Value, extension.Value);
        Assert.Equal(Extension, extension with { Value = Extension.Value });
        Assert.Empty(CaRowPage.ReadAll(0, []).Rows);
    }

    /// <summary>
    /// Every table cut anywhere, and with every number in it replaced, is refused or read, and never grows.
    /// </summary>
    [Fact]
    public void HostileTables()
    {
        var attribute = new CaRequestAttribute("name", "value");
        foreach (var table in new[]
        {
            CaColumn.WriteAll(Columns),
            Page().Write(),
            CaRequestAttribute.WriteAll([attribute, attribute]),
            CaExtension.WriteAll([Extension, Extension]),
        })
        {
            for (var length = 0; length < table.Length; length++)
            {
                Read(2, table[..length]);
            }

            for (var at = 0; at + 4 <= table.Length; at += 4)
            {
                foreach (var value in new uint[] { 0, 1, 11, 13, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFF0, uint.MaxValue })
                {
                    var changed = table.ToArray();
                    BinaryPrimitives.WriteUInt32LittleEndian(changed.AsSpan(at), value);
                    Read(2, changed);
                }
            }

            Read(uint.MaxValue, table);
        }

        static void Read(uint count, byte[] table)
        {
            Try(() => Assert.True(CaColumn.ReadAll(count, table).Sum(column => column.Name.Length) <= table.Length * 4));
            Try(() => Assert.True(CaRowPage.ReadAll(count, table).Rows
                .SelectMany(row => row.Cells)
                .Sum(cell => cell.Value is null ? 0 : CaValue.Write(cell.Value).Length) <= table.Length * 8));
            Try(() => CaRequestAttribute.ReadAll(count, table));
            Try(() => CaExtension.ReadAll(count, table));
        }

        static void Try(Action read)
        {
            try
            {
                read();
            }
            catch (WireFormatException)
            {
                // Refused.
            }
        }
    }

    [Fact]
    public void RefusedTables()
    {
        // More entries than bytes.
        Refused(() => CaColumn.ReadAll(2, new byte[20]));

        // A row of no length, which could be read for ever, and more columns than the row is long.
        Refused(() => CaRowPage.ReadAll(uint.MaxValue, TableWriter.Numbers(1, 0, 0, 0, 0, 0)));
        Refused(() => CaRowPage.ReadAll(1, TableWriter.Numbers(1, 0x1000_0000, 12)));

        // A value after the row, though in the table, and a number of three bytes.
        Refused(() => CaRowPage.ReadAll(1, TableWriter.Numbers(1, 1, 28, 1, 0, 28, 4, 5)));
        Refused(() => CaRowPage.ReadAll(1, TableWriter.Numbers(1, 1, 32, 1, 0, 28, 3, 5)));

        // A text without its end, and a hundred names that are the same long text.
        Refused(() => CaRequestAttribute.ReadAll(1, TableWriter.Numbers(8, 8, 0x0041_0041)));
        uint[] words = [.. Enumerable.Repeat(800u, 200), .. Enumerable.Repeat(0x0041_0041u, 100), 0];
        Refused(() => CaRequestAttribute.ReadAll(100, TableWriter.Numbers(words)));

        static void Refused(Action read) => Assert.Throws<WireFormatException>(read);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Queries(bool ndr64)
    {
        var query = new CaSchema(Columns).Query("text", "Number")
            .Where("Number", CaSeekOperator.Greater, 4u)
            .Where("Text", CaSeekOperator.LessOrEqual, "m", CaSortOrder.Descending);
        Assert.Equal([10u, 7], query.Columns);
        var syntax = ndr64 ? NdrSyntax.Ndr64 : NdrSyntax.Ndr20;
        var encoder = new NdrEncoder(syntax);
        query.Write(encoder);
        var stub = encoder.ToArray();
        var read = CaViewQuery.Read(new NdrDecoder(syntax, stub));
        Assert.Equal(query.Columns, read.Columns);
        Assert.Equal(
            query.Restrictions.Select(r => (r.Column, r.Operator, r.Sort, Convert.ToHexString(r.Value))),
            read.Restrictions.Select(r => (r.Column, r.Operator, r.Sort, Convert.ToHexString(r.Value))));
        for (var length = 0; length < stub.Length; length++)
        {
            Assert.ThrowsAny<WireFormatException>(() => CaViewQuery.Read(new NdrDecoder(syntax, stub[..length])));
        }

        Assert.Throws<ArgumentException>(
            () => query.Where("Number", CaSeekOperator.Less, 9u, CaSortOrder.Ascending));
        Assert.Throws<ArgumentException>(() => query.Where("Number", CaSeekOperator.Equal, "4"));
        Assert.Throws<ArgumentException>(() => query.Where("Bytes", CaSeekOperator.Less, new byte[1]));
        Assert.Throws<ArgumentException>(() => new CaSchema(Columns).Query("No"));
    }

    private static CaRowPage Page()
    {
        CaCell[] cells = [.. Columns.Select((column, i) => new CaCell(column.Index, column.Type, Values[i]))];
        return new([new(3, cells), new(9, [.. cells.Select(cell => cell with { Value = null })])], 2);
    }
}

/// <summary>The permissions of a CA, and the limits of its officers.</summary>
public class CaPermissionTests
{
    [Fact]
    public void Permissions()
    {
        const CaRights some = CaRights.Administrator | CaRights.Officer | CaRights.Read;
        CaAce[] entries =
        [
            new(Sid(7), false, CaRights.Officer), new(Sid(7), true, some), new(Sid(8), true, CaRights.Enroll),
        ];
        var bytes = new CaPermissions(entries).Write();
        var permissions = CaPermissions.Read(bytes);
        Assert.Equal(entries, permissions.Entries);
        Assert.Equal(CaRights.Administrator | CaRights.Read, permissions.GetRights([Sid(7)]));
        Assert.Equal(CaRights.Enroll, permissions.GetRights([Sid(8)]));
        Assert.Equal(CaRights.None, permissions.GetRights([Sid(9)]));
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.Throws<WireFormatException>(() => CaPermissions.Read(bytes.AsSpan(0, length)));
        }
    }

    /// <summary>What an entry of these kinds denies, and to whom, is not known here.</summary>
    [Theory]
    [InlineData(5, false)]
    [InlineData(6, true)]
    [InlineData(9, false)]
    [InlineData(10, true)]
    [InlineData(11, false)]
    [InlineData(12, true)]
    [InlineData(2, false)]
    public void UncertainPermissions(byte kind, bool isUncertain)
    {
        CaAce[] entries = [new(Sid(7), false, CaRights.Read), new(Sid(7), true, CaRights.Administrator)];
        var bytes = new CaPermissions(entries).Write();
        bytes[28] = kind;
        var permissions = CaPermissions.Read(bytes);
        Assert.Equal(isUncertain, permissions.IsUncertain);
        Assert.Equal(entries[1..], permissions.Entries);
        Assert.Equal(isUncertain ? null : CaRights.Administrator, permissions.GetRights([Sid(7)]));

        // It is only for what is below, and there is nothing below a CA.
        bytes[29] = 8;
        Assert.Equal(CaRights.Administrator, CaPermissions.Read(bytes).GetRights([Sid(7)]));
    }

    [Fact]
    public void RightsOfOfficers()
    {
        byte[] ace = [.. SidBytes(7), 1, 0, 0, 0, .. SidBytes(8), (byte)'U', 0, 0, 0];
        var bytes = Descriptor(ace);
        var old = OfficerRights.Read(true, bytes);
        Check(old.Officers);
        Assert.Null(old.EnrollmentAgents);
        Assert.Equal(new OfficerRights(null, null), OfficerRights.Read(false, []));
        Assert.Equal(new OfficerRights(null, null), OfficerRights.Read(false, new byte[4]));

        byte[] both = [.. bytes, 1, 0, 0, 0, .. bytes];
        var read = OfficerRights.Read(true, both);
        Check(read.Officers);
        Check(read.EnrollmentAgents);
        for (var length = 0; length < both.Length; length++)
        {
            if (length != bytes.Length)
            {
                Assert.Throws<WireFormatException>(() => OfficerRights.Read(true, both.AsSpan(0, length)));
            }
        }

        // As many accounts as there are numbers.
        var hostile = Descriptor([.. SidBytes(7), 0xFF, 0xFF, 0xFF, 0xFF]);
        Assert.Throws<WireFormatException>(() => OfficerRights.Read(true, hostile));

        static void Check(IReadOnlyList<RestrictedAce>? entries)
        {
            var entry = Assert.Single(entries!);
            Assert.Equal((Sid(7), true, "U"), (entry.Sid, entry.IsAllowed, entry.Template));
            Assert.Equal([Sid(8)], entry.Subjects);
        }
    }

    internal static RpcSid Sid(uint rid)
    {
        ReadOnlySpan<byte> bytes = SidBytes(rid);
        return SecurityDescriptor.TakeSid(ref bytes);
    }

    private static byte[] SidBytes(uint rid) => [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, .. BitConverter.GetBytes(rid)];

    /// <summary>A security descriptor with one entry of an officer.</summary>
    private static byte[] Descriptor(byte[] ace) =>
    [
        1, 0, 4, 0x80, .. new byte[12], 20, 0, 0, 0,
        2, 0, (byte)(ace.Length + 16), 0, 1, 0, 0, 0,
        9, 0, (byte)(ace.Length + 8), 0, 0, 0, 1, 0, .. ace,
    ];
}
