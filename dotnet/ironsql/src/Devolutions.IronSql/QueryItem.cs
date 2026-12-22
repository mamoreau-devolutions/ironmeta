using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>What the response to a request is made of, in order.</summary>
public abstract record QueryItem
{
    private QueryItem()
    {
    }

    /// <summary>A result set begins.</summary>
    public sealed record ResultSet(IReadOnlyList<ColumnMetadata> Columns) : QueryItem
    {
        /// <summary>What the labels of data classification say about the columns, when that was asked for.</summary>
        public DataClassificationToken? Classification { get; init; }
    }

    public sealed record Row(SqlRow Value) : QueryItem;

    /// <summary>
    /// The tables, and the columns of them, that the columns of the result set come from. Only when they were asked for,
    /// with <c>SET NO_BROWSETABLE ON</c>.
    /// </summary>
    public sealed record Origins(IReadOnlyList<string[]> Tables, IReadOnlyList<ColumnOrigin> Columns) : QueryItem;

    /// <summary>A statement, or a procedure, ended.</summary>
    /// <param name="RowsAffected">Null when the server does not count, as after <c>SET NOCOUNT ON</c>.</param>
    public sealed record Done(DoneKind Kind, ulong? RowsAffected, ushort Command) : QueryItem;

    /// <summary>Something to tell that is not an error, as <c>PRINT</c> does.</summary>
    public sealed record Message(ServerMessage Value) : QueryItem;

    /// <summary>What a procedure returned.</summary>
    public sealed record ReturnStatus(int Value) : QueryItem;

    /// <summary>An output parameter.</summary>
    public sealed record ReturnValue(ReturnValueToken Value) : QueryItem;
}
