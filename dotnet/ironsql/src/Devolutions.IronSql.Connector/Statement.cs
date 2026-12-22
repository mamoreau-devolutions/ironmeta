using System.Text;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>
/// One thing a request would run, for the policy of a proxy: the text of batches and of the system procedures that take
/// some, the stored procedures called by name, and the prepared statements run by handle.
/// </summary>
/// <remarks>
/// System procedures are recognized by number and by name (<c>sp_executesql</c>, <c>[master].[sys].[SP_EXECUTESQL]</c>), so
/// calling one by name does not hide its text. A name that may be one of them under the collation of the server is
/// <see cref="Unreadable"/>, as is <c>sp_cursor</c>, which changes rows with pieces of statements. The text is found by position, as SQL Server does: it ignores the names given to parameters.
/// What the text itself runs (<c>EXEC</c>, dynamic SQL) is for the policy to judge.
/// </remarks>
/// <param name="Via">The system procedure called; null for a batch or another procedure.</param>
public abstract record SqlStatement(ProcId? Via)
{
    private static readonly string[] SystemProcedures =
    [
        "sp_cursor", "sp_cursoropen", "sp_cursorprepare", "sp_cursorexecute", "sp_cursorprepexec", "sp_cursorunprepare",
        "sp_cursorfetch", "sp_cursoroption", "sp_cursorclose", "sp_executesql", "sp_prepare", "sp_execute",
        "sp_prepexec", "sp_prepexecrpc", "sp_unprepare",
    ];

    /// <summary>Text that runs now.</summary>
    public sealed record Sql(string Text, ProcId? Via = null) : SqlStatement(Via);

    /// <summary>
    /// Text prepared to run later by handle. Denying it keeps the handle from existing, so <see cref="ExecutePrepared"/>
    /// only runs what the policy allowed.
    /// </summary>
    public sealed record Prepare(string Text, ProcId? Via) : SqlStatement(Via);

    /// <summary>A prepared statement; <paramref name="Handle"/> is null when it is not an integer.</summary>
    public sealed record ExecutePrepared(int? Handle, ProcId? Via) : SqlStatement(Via);

    /// <summary>
    /// A stored procedure called by name, directly or through <c>sp_prepexecrpc</c>. The name is as it was sent:
    /// <see cref="ProcedureName"/> gives its last part.
    /// </summary>
    public sealed record Procedure(string Name) : SqlStatement((ProcId?)null);

    /// <summary>A system procedure that runs no statement of its own, such as one that closes a cursor.</summary>
    public sealed record Housekeeping(ProcId? Via) : SqlStatement(Via);

    /// <summary>A request whose text could not be found. A policy should deny it.</summary>
    public sealed record Unreadable(ProcId? Via = null) : SqlStatement(Via);

    /// <summary>What a request would run, in order; nothing for messages that run no statement.</summary>
    public static IReadOnlyList<SqlStatement> Of(MessageContent content) => content switch
    {
        MessageContent.Batch batch => [new Sql(batch.Value.Sql)],
        MessageContent.Rpc rpc => rpc.Value.Calls.Select(OfCall).ToArray(),
        _ => [],
    };

    /// <summary>
    /// The last part of the name of a procedure, without brackets or quotes, in lower case. A number (<c>proc;1</c>) is
    /// dropped, and so are trailing blanks, even inside brackets: SQL Server ignores them when it compares names.
    /// </summary>
    public static string ProcedureName(string name)
    {
        var position = 0;
        while (true)
        {
            while (position < name.Length && char.IsWhiteSpace(name[position]))
            {
                position++;
            }

            var part = new StringBuilder();
            char? close = position < name.Length
                ? name[position] switch { '[' => ']', '"' => '"', _ => null }
                : null;
            if (close is not null)
            {
                position++;
                while (position < name.Length)
                {
                    var c = name[position++];
                    if (c == close)
                    {
                        // A doubled closing delimiter stands for itself.
                        if (position == name.Length || name[position] != close)
                        {
                            break;
                        }

                        position++;
                    }

                    part.Append(c);
                }
            }

            // The rest of an unquoted part; nothing is expected after a quoted one.
            for (; position < name.Length && name[position] is not ('.' or ';'); position++)
            {
                if (close is null)
                {
                    part.Append(name[position]);
                }
            }

            if (position == name.Length || name[position++] != '.')
            {
                return part.ToString().TrimEnd().ToLowerInvariant();
            }
        }
    }

    private static SqlStatement OfCall(RpcCall call)
    {
        ProcId id;
        if (call.Id is { } number)
        {
            id = number;
        }
        else
        {
            switch (FindSystemProcedure(call.Name!))
            {
                case (null, _):
                    return new Procedure(call.Name!);
                case ({ } found, false):
                    return new Unreadable(found);
                case ({ } found, true):
                    id = found;
                    break;
            }
        }

        return id switch
        {
            ProcId.SpExecuteSql => Text(0) is { } text ? new Sql(text, id) : new Unreadable(id),
            ProcId.SpPrepExec => Text(2) is { } text ? new Sql(text, id) : new Unreadable(id),
            ProcId.SpCursorOpen => Text(1) is { } text ? new Sql(text, id) : new Unreadable(id),
            ProcId.SpCursorPrepExec => Text(3) is { } text ? new Sql(text, id) : new Unreadable(id),
            ProcId.SpPrepare or ProcId.SpCursorPrepare =>
                Text(2) is { } text ? new Prepare(text, id) : new Unreadable(id),
            ProcId.SpExecute or ProcId.SpCursorExecute => new ExecutePrepared(
                Value(0) is { Kind: SqlValueKind.Int } handle ? handle.AsInt() : null,
                id),
            // The text for a system procedure would be in the parameters of that one.
            ProcId.SpPrepExecRpc => Text(1) is { } name && FindSystemProcedure(name).Id is null
                ? new Procedure(name)
                : new Unreadable(id),
            ProcId.SpCursorUnprepare or ProcId.SpCursorFetch or ProcId.SpCursorOption or ProcId.SpCursorClose
                or ProcId.SpUnprepare => new Housekeeping(id),
            _ => new Unreadable(id),
        };

        SqlValue? Value(int index) =>
            index < call.Parameters.Count ? (call.Parameters[index].Value as ParamValue.Scalar)?.Value : null;

        string? Text(int index) => Value(index) is { Kind: SqlValueKind.String } text ? text.AsString() : null;
    }

    /// <summary>
    /// Recognizes a system procedure as the collations of SQL Server compare names: case and width do not count. Whether
    /// other characters count depends on the collation (<c>sp_execute\u200Dsql</c> runs with
    /// SQL_Latin1_General_CP1_CI_AS), which the filter does not know: such a name is not certain.
    /// </summary>
    private static (ProcId? Id, bool Certain) FindSystemProcedure(string fullName)
    {
        var name = string.Concat(ProcedureName(fullName).Select(c => c switch
        {
            >= '\uFF01' and <= '\uFF5E' => char.ToLowerInvariant((char)(c - 0xFEE0)),
            '\u3000' => ' ',
            _ => c,
        })).TrimEnd(' ');
        var index = Array.IndexOf(SystemProcedures, name);
        if (index < 0 && !name.All(char.IsAscii))
        {
            index = Array.FindIndex(SystemProcedures, target => MayMatch(name, target));
            return index < 0 ? (null, true) : ((ProcId)(index + 1), false);
        }

        return index < 0 ? (null, true) : ((ProcId)(index + 1), true);
    }

    /// <summary>
    /// Whether <paramref name="name"/> may equal an ASCII name under some collation: a character out of ASCII may have no
    /// weight, or that of an ASCII character, except for ideographs, kana and hangul.
    /// </summary>
    private static bool MayMatch(string name, string target)
    {
        // The lengths of the prefixes of the target that what was read of the name may equal.
        var reached = new bool[target.Length + 1];
        reached[0] = true;
        foreach (var c in name)
        {
            if (c is (>= '\u3041' and <= '\u3096') or (>= '\u30A1' and <= '\u30FA') or (>= '\u4E00' and <= '\u9FA5')
                or (>= '\uAC00' and <= '\uD7A3'))
            {
                return false;
            }

            for (var length = target.Length; length >= 0; length--)
            {
                var previous = length > 0 && reached[length - 1];
                reached[length] = char.IsAscii(c)
                    ? previous && target[length - 1] == c
                    : reached[length] || previous;
            }
        }

        return reached[target.Length];
    }
}

/// <summary>
/// A filter that gives each statement of each request to a policy, and denies the request at the first one the policy
/// denies. Everything else is forwarded.
/// </summary>
/// <param name="policy">Returns the error to deny a statement with, or null to allow it.</param>
/// <remarks>
/// A batch or a call that cannot be decoded reaches the policy as <see cref="SqlStatement.Unreadable"/>, so a policy that
/// denies what it cannot read fails closed.
/// </remarks>
public sealed class StatementFilter(Func<SqlStatement, ServerMessage?> policy) : IMessageFilter
{
    public Verdict Filter(Direction direction, TdsMessage message, MessageContent content)
    {
        if (direction != Direction.ClientToServer)
        {
            return new Verdict.Forward();
        }

        var statements = message.Type is PacketType.SqlBatch or PacketType.Rpc && content is MessageContent.Other
            ? [new SqlStatement.Unreadable()]
            : SqlStatement.Of(content);
        foreach (var statement in statements)
        {
            if (policy(statement) is { } error)
            {
                return new Verdict.Deny(error);
            }
        }

        return new Verdict.Forward();
    }
}
