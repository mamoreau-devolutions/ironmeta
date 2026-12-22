using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>One part of a response.</summary>
public abstract record Reply
{
    private Reply()
    {
    }

    /// <summary>
    /// A result set, then a DONE token with its row count. <paramref name="Values"/> is read as the client takes the
    /// rows, so it may be made on the fly and be longer than memory.
    /// </summary>
    public sealed record Rows(IReadOnlyList<ColumnMetadata> Columns, IEnumerable<SqlValue[]> Values) : Reply
    {
        /// <summary>
        /// The keys of Always Encrypted columns, for a session that negotiated column encryption. Such a column has
        /// <see cref="ColumnMetadata.Crypto"/>, and its values are the ciphertexts.
        /// </summary>
        public IReadOnlyList<EncryptionKeyInfo> Keys { get; init; } = [];
    }

    /// <summary>The end of a statement that changed <paramref name="Value"/> rows.</summary>
    public sealed record Count(ulong Value) : Reply;

    /// <summary>The end of a statement without a row count.</summary>
    public sealed record Done : Reply;

    /// <summary>
    /// An error, which also marks the DONE token of its statement. Class 20 and above closes the connection.
    /// </summary>
    public sealed record Error(ServerMessage Message) : Reply
    {
        /// <summary>An error of class 16, that of a statement.</summary>
        public Error(int number, string message)
            : this(CreateMessage(number, 16, message))
        {
        }
    }

    /// <summary>An informational message (PRINT, or RAISERROR with a low severity).</summary>
    public sealed record Info(ServerMessage Message) : Reply
    {
        public Info(int number, string message)
            : this(CreateMessage(number, 0, message))
        {
        }
    }

    public sealed record ReturnStatus(int Value) : Reply;

    /// <summary>An output parameter.</summary>
    public sealed record Output(ReturnValueToken Value) : Reply;

    /// <summary>A change of the session, which the server follows too.</summary>
    public sealed record EnvChange(EnvChangeToken Value) : Reply;

    /// <summary>Sends what came before, then waits. An attention ends the wait and the response.</summary>
    public sealed record Delay(TimeSpan Duration) : Reply;

    /// <summary>Sends what came before, then closes the connection in the middle of the response.</summary>
    public sealed record Close : Reply;

    /// <summary>Tokens already encoded.</summary>
    public sealed record Raw(byte[] Tokens) : Reply;

    /// <summary>The end of a call of an RPC request, for the request loop only.</summary>
    internal sealed record EndCall(bool IsLast) : Reply;

    /// <summary>A result set whose column types are those of the first values that are not NULL.</summary>
    public static Reply Table(IReadOnlyList<string> names, params SqlValue[][] rows) => new Rows(
        names.Select((name, i) =>
        {
            var sample = rows.Select(row => row[i]).FirstOrDefault(value => !value.IsNull);
            return new ColumnMetadata(name, ValueEncoder.InferType(sample.IsNull ? SqlValue.Int(0) : sample));
        }).ToArray(),
        rows);

    /// <summary>A result set with one row and one column.</summary>
    public static Reply Scalar(string name, SqlValue value) => Table([name], [value]);

    /// <summary>A message with this number, class and text.</summary>
    public static ServerMessage CreateMessage(int number, byte severity, string message) =>
        new(number, 1, severity, message, "ironsql", Line: 1);
}
