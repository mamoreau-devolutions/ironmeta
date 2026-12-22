namespace Devolutions.IronSql;

/// <summary>
/// A statement that each session prepares on the server the first time it runs there (<c>sp_prepexec</c>), in the same
/// round trip; later runs only send its parameters. It is prepared again when their types change.
/// </summary>
public sealed class PreparedStatement(string sql)
{
    /// <summary>The parameter that brings the handle.</summary>
    internal const string HandleName = "@handle";

    /// <summary>The statement, with parameters named <c>@P1</c>, <c>@P2</c>...</summary>
    public string Sql { get; } = sql;
}
