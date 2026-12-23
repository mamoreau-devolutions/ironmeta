using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>A statement, or a procedure, to run on a connection.</summary>
public sealed class SqlCommand : DbCommand, ICloneable
{
    private string _text = "";
    private CommandType _type = CommandType.Text;
    private int? _timeout;
    private PreparedStatement? _prepared;

    /// <summary>The session that runs the command, for <see cref="Cancel"/>, which comes from another thread.</summary>
    private volatile Client? _running;

    public SqlCommand()
    {
    }

    public SqlCommand(string? cmdText) => CommandText = cmdText;

    public SqlCommand(string? cmdText, SqlConnection? connection)
        : this(cmdText) => Connection = connection;

    public SqlCommand(string? cmdText, SqlConnection? connection, SqlTransaction? transaction)
        : this(cmdText, connection) => Transaction = transaction;

    [AllowNull]
    public override string CommandText
    {
        get => _text;
        set
        {
            _text = value ?? "";
            _prepared = null;
        }
    }

    public override CommandType CommandType
    {
        get => _type;
        set
        {
            _type = value is CommandType.Text or CommandType.StoredProcedure
                ? value
                : throw new ArgumentOutOfRangeException(nameof(value), value, "SQL Server has no such type of command");
            _prepared = null;
        }
    }

    /// <summary>
    /// In seconds: how long the server may take to answer, or to send the next part of an answer. 0 for no limit.
    /// </summary>
    public override int CommandTimeout
    {
        get => _timeout ?? Connection?.CommandTimeout ?? 30;
        set => _timeout = value >= 0
            ? value
            : throw new ArgumentException($"Invalid CommandTimeout value {value}; the value must be >= 0.", nameof(CommandTimeout));
    }

    public new SqlConnection? Connection { get; set; }

    public new SqlTransaction? Transaction { get; set; }

    public new SqlParameterCollection Parameters { get; } = new();

    public override bool DesignTimeVisible { get; set; }

    public override UpdateRowSource UpdatedRowSource { get; set; } = UpdateRowSource.Both;

    protected override DbConnection? DbConnection
    {
        get => Connection;
        set => Connection = (SqlConnection?)value;
    }

    protected override DbTransaction? DbTransaction
    {
        get => Transaction;
        set => Transaction = (SqlTransaction?)value;
    }

    protected override DbParameterCollection DbParameterCollection => Parameters;

    /// <summary>Asks the server to stop the command, from any thread: what waits for it gets a <see cref="SqlException"/>.</summary>
    public override void Cancel() => _running?.Cancel();

    public new SqlParameter CreateParameter() => new();

    /// <summary>
    /// Runs the command and returns how many rows it changed; -1 when no statement counts them, as a SELECT does not.
    /// </summary>
    public override int ExecuteNonQuery() => ExecuteNonQuery(async: false, default).GetAwaiter().GetResult();

    /// <inheritdoc cref="ExecuteNonQuery()"/>
    public override Task<int> ExecuteNonQueryAsync(CancellationToken cancellationToken) =>
        ExecuteNonQuery(async: true, cancellationToken).AsTask();

    /// <summary>Returns the first column of the first row; null when there is no row.</summary>
    public override object? ExecuteScalar() => ExecuteScalar(async: false, default).GetAwaiter().GetResult();

    /// <inheritdoc cref="ExecuteScalar()"/>
    public override Task<object?> ExecuteScalarAsync(CancellationToken cancellationToken) =>
        ExecuteScalar(async: true, cancellationToken).AsTask();

    public new SqlDataReader ExecuteReader() => ExecuteReader(CommandBehavior.Default);

    public new SqlDataReader ExecuteReader(CommandBehavior behavior) =>
        Execute(async: false, behavior, default).GetAwaiter().GetResult();

    public new Task<SqlDataReader> ExecuteReaderAsync() => ExecuteReaderAsync(CommandBehavior.Default, default);

    public new Task<SqlDataReader> ExecuteReaderAsync(CancellationToken cancellationToken) =>
        ExecuteReaderAsync(CommandBehavior.Default, cancellationToken);

    public new Task<SqlDataReader> ExecuteReaderAsync(CommandBehavior behavior) => ExecuteReaderAsync(behavior, default);

    public new Task<SqlDataReader> ExecuteReaderAsync(CommandBehavior behavior, CancellationToken cancellationToken) =>
        Execute(async: true, behavior, cancellationToken).AsTask();

    /// <summary>
    /// Has the server keep the plan of the statement for the next runs on the same connection. Nothing is sent before the
    /// first of them.
    /// </summary>
    public override void Prepare()
    {
        _ = CheckedConnection().OpenClient;
        if (CommandType == CommandType.Text)
        {
            _prepared ??= new PreparedStatement(CommandText);
        }
    }

    public override Task PrepareAsync(CancellationToken cancellationToken = default)
    {
        Prepare();
        return Task.CompletedTask;
    }

    public object Clone()
    {
        var clone = new SqlCommand(CommandText, Connection, Transaction)
        {
            CommandType = CommandType,
            _timeout = _timeout,
            UpdatedRowSource = UpdatedRowSource,
            DesignTimeVisible = DesignTimeVisible,
        };
        foreach (SqlParameter parameter in Parameters)
        {
            clone.Parameters.Add((SqlParameter)parameter.Clone());
        }

        return clone;
    }

    /// <summary>A reader is done with its session. Another one of the command may run on another session since.</summary>
    internal void Finished(Client? session) => Interlocked.CompareExchange(ref _running, null, session);

    /// <summary>What a procedure returned, or an output parameter.</summary>
    internal void SetOutput(QueryItem item)
    {
        switch (item)
        {
            case QueryItem.ReturnStatus status when CommandType == CommandType.StoredProcedure:
                if (Parameters.Cast<SqlParameter>().FirstOrDefault(IsReturnValue) is { } returned)
                {
                    returned.Value = status.Value;
                }

                break;
            case QueryItem.ReturnValue { Value: var value }:
                var output = Parameters.Cast<SqlParameter>().FirstOrDefault(parameter =>
                    parameter.Direction is ParameterDirection.Output or ParameterDirection.InputOutput
                    && parameter.NameWithAt.Equals(value.Name, StringComparison.OrdinalIgnoreCase));
                if (output is not null)
                {
                    output.Value = ClrTypes.ToObject(value.Value);
                }

                break;
        }
    }

    protected override DbParameter CreateDbParameter() => CreateParameter();

    protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => ExecuteReader(behavior);

    protected override async Task<DbDataReader> ExecuteDbDataReaderAsync(
        CommandBehavior behavior,
        CancellationToken cancellationToken) =>
        await Execute(async: true, behavior, cancellationToken).ConfigureAwait(false);

    private static bool IsReturnValue(SqlParameter parameter) => parameter.Direction == ParameterDirection.ReturnValue;

    private SqlConnection CheckedConnection([CallerMemberName] string caller = "")
    {
        var connection = Connection
            ?? throw new InvalidOperationException($"{caller}: Connection property has not been initialized.");
        return CommandText.Length != 0
            ? connection
            : throw new InvalidOperationException($"{caller}: CommandText property has not been initialized");
    }

    private async ValueTask<int> ExecuteNonQuery(bool async, CancellationToken cancellationToken)
    {
        var reader = await Start(async, CommandBehavior.Default, cancellationToken, nameof(ExecuteNonQuery)).ConfigureAwait(false);
        await reader.Complete(async, cancellationToken).ConfigureAwait(false);
        return reader.RecordsAffected;
    }

    private async ValueTask<object?> ExecuteScalar(bool async, CancellationToken cancellationToken)
    {
        var reader = await Execute(async, CommandBehavior.Default, cancellationToken, nameof(ExecuteScalar)).ConfigureAwait(false);
        object? result = null;
        try
        {
            if (await reader.Read(async, cancellationToken).ConfigureAwait(false) && reader.FieldCount > 0)
            {
                result = reader.GetValue(0);
            }
        }
        catch
        {
            await reader.Close(async).ConfigureAwait(false);
            throw;
        }

        await reader.Complete(async, cancellationToken).ConfigureAwait(false);
        return result;
    }

    private async ValueTask<SqlDataReader> Execute(
        bool async,
        CommandBehavior behavior,
        CancellationToken cancellationToken,
        string caller = nameof(ExecuteReader))
    {
        var reader = await Start(async, behavior, cancellationToken, caller).ConfigureAwait(false);
        await reader.ReadFirstResult(async, cancellationToken).ConfigureAwait(false);
        return reader;
    }

    /// <summary>Sends the command.</summary>
    private async ValueTask<SqlDataReader> Start(
        bool async,
        CommandBehavior behavior,
        CancellationToken cancellationToken,
        string caller)
    {
        var connection = CheckedConnection(caller);
        if (connection.State != ConnectionState.Open)
        {
            throw new InvalidOperationException(
                $"{caller} requires an open and available Connection. The connection's current state is closed.");
        }

        if (Transaction?.Connection is null && connection.PendingTransaction is not null)
        {
            throw new InvalidOperationException(
                $"{caller} requires the command to have a transaction when the connection assigned to the command is in a "
                + "pending local transaction.  The Transaction property of the command has not been initialized.");
        }

        if (Transaction?.Connection is { } other && !ReferenceEquals(other, connection))
        {
            throw new InvalidOperationException(
                "The transaction is either not associated with the current connection or has been completed.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        var reader = new SqlDataReader(this, connection, behavior);
        var client = await connection.Acquire(async, reader).ConfigureAwait(false);
        reader.Attach(client);
        try
        {
            client.CommandTimeout = TimeSpan.FromSeconds(CommandTimeout);
            _running = client;
            await reader.SetOptions(async, on: true, cancellationToken).ConfigureAwait(false);
            await Send(async, client, cancellationToken).ConfigureAwait(false);
            return reader;
        }
        catch
        {
            await reader.Close(async).ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask Send(bool async, Client client, CancellationToken cancellationToken)
    {
        var collation = client.Info.Collation ?? Collation.Default;
        var parameters = Parameters.Cast<SqlParameter>()
            .Where(parameter => !IsReturnValue(parameter))
            .Select(parameter => parameter.ToRpc(collation))
            .ToArray();
        if (CommandType == CommandType.StoredProcedure)
        {
            await client.SendCall(async, new RpcCall(CommandText, parameters), null, cancellationToken).ConfigureAwait(false);
        }
        else if (_prepared is not null)
        {
            await client.SendPrepared(async, _prepared, parameters, cancellationToken).ConfigureAwait(false);
        }
        else if (parameters.Length == 0)
        {
            await client.SendBatch(async, CommandText, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            var call = new RpcCall(
                ProcId.SpExecuteSql,
                [new RpcParam("", CommandText), new RpcParam("", RpcCall.Declare(parameters)), .. parameters]);
            await client.SendCall(async, call, CommandText, cancellationToken).ConfigureAwait(false);
        }
    }
}
