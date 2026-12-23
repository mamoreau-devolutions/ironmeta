using System.Text;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Cli;

/// <summary>What <c>ironsql</c> does: runs a query, or the batches of a script.</summary>
internal sealed class Tool
{
    public required TextReader Input { get; init; }

    public required TextWriter Output { get; init; }

    public required TextWriter Error { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>How to connect, besides the connection string.</summary>
    public ClientOptions? Options { get; init; }

    /// <summary>Runs a command line; returns the exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        try
        {
            var arguments = Arguments.Parse(args);
            if (arguments.Help)
            {
                await Output.WriteLineAsync(Arguments.Usage);
                await Output.FlushAsync(cancellationToken);
                return 0;
            }

            var connection = arguments.Connection
                ?? Variable("IRONSQL_CONNECTION")
                ?? throw new UsageException("no connection string");
            await RunAsync(connection, arguments.Query, cancellationToken);
            return 0;
        }
        catch (UsageException e)
        {
            await Error.WriteLineAsync($"error: {e.Message}\n\n{Arguments.Usage}");
            return 2;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            await WriteErrorAsync(e);
            return 1;
        }
    }

    /// <summary>
    /// Runs the batches of the input, each up to a line with <c>GO</c>. A batch that the server refuses does not stop the
    /// script, unless it is the last one without a <c>GO</c>; a connection that no longer works does.
    /// </summary>
    internal async Task RunScriptAsync(Client client, CancellationToken cancellationToken)
    {
        var batch = new StringBuilder();
        while (await Input.ReadLineAsync(cancellationToken) is { } line)
        {
            if (!line.AsSpan().Trim().Equals("GO", StringComparison.OrdinalIgnoreCase))
            {
                batch.Append(line).Append('\n');
                continue;
            }

            try
            {
                await RunBatchAsync(client, batch.ToString(), cancellationToken);
            }
            catch (SqlException e) when (!client.IsBroken)
            {
                await WriteErrorAsync(e);
            }

            batch.Clear();
        }

        var last = batch.ToString();
        if (!string.IsNullOrWhiteSpace(last))
        {
            await RunBatchAsync(client, last, cancellationToken);
        }
    }

    private async Task RunAsync(string connection, string? query, CancellationToken cancellationToken)
    {
        var config = SqlConfig.FromConnectionString(connection);
        await using var client = await Client.ConnectAsync(config, Options, cancellationToken);
        var info = client.Info;
        await Error.WriteLineAsync(
            $"connected to {info.LoginAck.ProgramName.Trim()} {info.LoginAck.ServerVersion} (TDS {info.TdsVersion}, "
            + $"encryption: {info.Encryption}, packet size: {info.PacketSize})");
        if (query is not null)
        {
            await RunBatchAsync(client, query, cancellationToken);
        }
        else
        {
            await RunScriptAsync(client, cancellationToken);
        }
    }

    private async Task RunBatchAsync(Client client, string sql, CancellationToken cancellationToken)
    {
        var response = await client.QueryAsync(sql, cancellationToken: cancellationToken);
        try
        {
            while (await response.NextAsync() is { } item)
            {
                await WriteAsync(item);
            }
        }
        finally
        {
            // What came before an error is written before it.
            await Output.FlushAsync(CancellationToken.None);
        }
    }

    private async Task WriteAsync(QueryItem item)
    {
        switch (item)
        {
            case QueryItem.ResultSet set:
                await Output.WriteLineAsync(string.Join('\t', set.Columns.Select(column => column.Name)));
                await Output.WriteLineAsync(
                    string.Join('\t', set.Columns.Select(column => new string('-', Math.Max(column.Name.Length, 4)))));
                break;
            case QueryItem.Row { Value: var row }:
                await Output.WriteLineAsync(string.Join('\t', row.Values));
                break;
            case QueryItem.Done { Kind: DoneKind.Statement, RowsAffected: { } rows }:
                await Output.WriteLineAsync($"({rows} row(s) affected)\n");
                await Output.FlushAsync();
                break;
            case QueryItem.Message { Value: var message }:
                await Output.FlushAsync();
                await Error.WriteLineAsync(message.Message);
                break;
            case QueryItem.ReturnStatus status:
                await Output.WriteLineAsync($"return status: {status.Value}");
                break;
            case QueryItem.ReturnValue { Value: var value }:
                await Output.WriteLineAsync($"{value.Name} = {value.Value}");
                break;
        }
    }

    private Task WriteErrorAsync(Exception error) => Error.WriteLineAsync($"error: {error.Message}");
}
