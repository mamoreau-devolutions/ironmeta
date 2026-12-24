using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>How a value of the database compares with that of a <see cref="CaRestriction"/>.</summary>
public enum CaSeekOperator
{
    /// <summary>The only one for bytes.</summary>
    Equal = 0x1,
    Less = 0x2,
    LessOrEqual = 0x4,
    GreaterOrEqual = 0x8,
    Greater = 0x10,
}

public enum CaSortOrder
{
    None = 0,
    Ascending = 1,
    Descending = 2,
}

/// <summary>A condition on the rows of a view (<c>CERTVIEWRESTRICTION</c>).</summary>
/// <param name="Column">The number of a column.</param>
/// <param name="Operator">How to compare.</param>
/// <param name="Sort">Whether the rows are sorted by this column. Only one condition can say so.</param>
/// <param name="Value">As in the database.</param>
public sealed record CaRestriction(uint Column, CaSeekOperator Operator, CaSortOrder Sort, byte[] Value);

/// <summary>The columns of a table.</summary>
/// <param name="Columns">All of them.</param>
public sealed record CaSchema(IReadOnlyList<CaColumn> Columns)
{
    /// <summary>The column of a name such as those of <see cref="CaColumnName"/>; null if there is none.</summary>
    public CaColumn? Find(string name) =>
        Columns.FirstOrDefault(column => column.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>A query for the columns of these names.</summary>
    /// <exception cref="ArgumentException">The table has no such column.</exception>
    public CaViewQuery Query(params string[] names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return new(this, [.. names.Select(name => Get(name).Index)], []);
    }

    /// <summary>The requests that wait for an administrator.</summary>
    public CaViewQuery Waiting(params string[] names) => WithDisposition(names, CaRequestDisposition.Waiting);

    public CaViewQuery Issued(params string[] names) => WithDisposition(names, CaRequestDisposition.Issued);

    public CaViewQuery Revoked(params string[] names) => WithDisposition(names, CaRequestDisposition.Revoked);

    /// <summary>The requests that failed, and those that were denied.</summary>
    public CaViewQuery Failed(params string[] names) => Query(names).Where(
        CaColumnName.Disposition, CaSeekOperator.GreaterOrEqual, CaRequestDisposition.Failed);

    internal CaColumn Get(string name) =>
        Find(name) ?? throw new ArgumentException($"the CA has no column called {name}", nameof(name));

    private CaViewQuery WithDisposition(string[] names, uint disposition) =>
        Query(names).Where(CaColumnName.Disposition, CaSeekOperator.Equal, disposition);
}

/// <summary>The columns and the conditions of a view. <see cref="CaSchema.Query"/> makes one.</summary>
public sealed class CaViewQuery
{
    private static readonly NdrType<RawRestriction> RestrictionNdr = Struct<RawRestriction>()
        .Field(U32, r => r.Column, (r, v) => r.Column = v)
        .Field(I32, r => r.Operator, (r, v) => r.Operator = v)
        .Field(I32, r => r.Sort, (r, v) => r.Sort = v)
        .Field(Unique(ConformantBytes), r => r.Value, (r, v) => r.Value = v)
        .Field(U32, r => r.Length, (r, v) => r.Length = v);

    private readonly CaSchema? _schema;

    internal CaViewQuery(CaSchema? schema, IReadOnlyList<uint> columns, IReadOnlyList<CaRestriction> restrictions) =>
        (_schema, Columns, Restrictions) = (schema, columns, restrictions);

    /// <summary>The numbers of the columns.</summary>
    public IReadOnlyList<uint> Columns { get; }

    /// <summary>All of them hold for each row.</summary>
    public IReadOnlyList<CaRestriction> Restrictions { get; }

    /// <summary>Keeps the rows whose value in a column compares like this.</summary>
    /// <param name="name">The name of the column.</param>
    /// <param name="comparison">How to compare.</param>
    /// <param name="value">
    /// A <see cref="uint"/>, a <see cref="DateTimeOffset"/>, a <see cref="string"/> or an array of bytes, as the column has.
    /// </param>
    /// <param name="sort">Sorts the rows by the same column. By default, they come by their number.</param>
    /// <exception cref="ArgumentException">
    /// The table has no such column, the value is of another type, or something else sorts the rows already.
    /// </exception>
    public CaViewQuery Where(
        string name, CaSeekOperator comparison, object value, CaSortOrder sort = CaSortOrder.None)
    {
        ArgumentNullException.ThrowIfNull(value);
        var column = _schema!.Get(name);
        if (CaValue.TypeOf(value) != column.Type
            || (column.Type == CaValueType.Binary && comparison != CaSeekOperator.Equal))
        {
            throw new ArgumentException($"the value is not of the type of the column {name}", nameof(value));
        }

        if (sort != CaSortOrder.None && Restrictions.Any(other => other.Sort != CaSortOrder.None))
        {
            throw new ArgumentException("only one condition can sort the rows", nameof(sort));
        }

        var restriction = new CaRestriction(column.Index, comparison, sort, CaValue.Write(value));
        return new(_schema, Columns, [.. Restrictions, restriction]);
    }

    /// <summary>The parameters of <c>OpenView</c> between the name of the CA and the rows to return.</summary>
    internal void Write(NdrEncoder encoder)
    {
        encoder.WriteValue(U32, (uint)Restrictions.Count);
        encoder.WriteValue(Conformant(RestrictionNdr), [.. Restrictions.Select(restriction => new RawRestriction
        {
            Column = restriction.Column,
            Operator = (int)restriction.Operator,
            Sort = (int)restriction.Sort,
            Value = restriction.Value,
            Length = (uint)restriction.Value.Length,
        })]);
        encoder.WriteValue(U32, (uint)Columns.Count);
        encoder.WriteValue(Conformant(U32), [.. Columns]);
    }

    internal static CaViewQuery Read(NdrDecoder decoder)
    {
        var count = decoder.ReadValue(U32);
        var raw = decoder.ReadValue(Conformant(RestrictionNdr));
        CheckCount(count, raw.Length);
        var restrictions = new List<CaRestriction>(raw.Length);
        foreach (var restriction in raw)
        {
            var value = restriction.Value ?? [];
            CheckCount(restriction.Length, value.Length);
            var (comparison, sort) = ((CaSeekOperator)restriction.Operator, (CaSortOrder)restriction.Sort);
            if (!Enum.IsDefined(comparison) || !Enum.IsDefined(sort))
            {
                throw new WireFormatException("CERTVIEWRESTRICTION: an unknown operator or order");
            }

            restrictions.Add(new(restriction.Column, comparison, sort, value));
        }

        count = decoder.ReadValue(U32);
        var columns = decoder.ReadValue(Conformant(U32));
        CheckCount(count, columns.Length);
        return new(null, columns, restrictions);
    }

    private static void CheckCount(uint count, int length)
    {
        if (count != (uint)length)
        {
            throw new WireFormatException("CERTVIEWRESTRICTION: another length than the array");
        }
    }

    private sealed class RawRestriction
    {
        public uint Column { get; set; }

        public int Operator { get; set; }

        public int Sort { get; set; }

        public byte[]? Value { get; set; }

        public uint Length { get; set; }
    }
}
