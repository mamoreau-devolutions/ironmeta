namespace Devolutions.IronSql.Cli;

/// <summary>The command line.</summary>
internal sealed record Arguments(string? Connection, string? Query, bool Help)
{
    public const string Usage = """
        usage: ironsql <connection string> [-q <query>]

        The connection string can also be given with the IRONSQL_CONNECTION environment variable.
        Without -q, batches are read from standard input and run on each line containing only GO.
        """;

    /// <summary>Without the connection string, which holds a password.</summary>
    public override string ToString() => $"connection {(Connection is null ? "none" : "***")}, query {Query}, help {Help}";

    /// <exception cref="UsageException">
    /// The arguments make no sense. The message does not repeat them: a connection string holds a password.
    /// </exception>
    public static Arguments Parse(IReadOnlyList<string> args)
    {
        string? connection = null;
        string? query = null;
        for (var i = 0; i < args.Count; i++)
        {
            switch (args[i])
            {
                case "-q" or "--query":
                    query = ++i < args.Count ? args[i] : throw new UsageException("-q needs a query");
                    break;
                case "-h" or "--help":
                    return new Arguments(null, null, Help: true);
                case ['-', ..]:
                    throw new UsageException("unknown option");
                case var _ when connection is not null:
                    throw new UsageException("more than one connection string (quote it?)");
                default:
                    connection = args[i];
                    break;
            }
        }

        return new Arguments(connection, query, Help: false);
    }
}

internal sealed class UsageException(string message) : Exception(message);
