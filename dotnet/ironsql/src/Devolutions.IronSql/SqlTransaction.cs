using System.Data;
using System.Data.Common;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// A transaction of a connection. Disposing it rolls it back, unless it was committed, and closes the readers still open.
/// </summary>
public sealed class SqlTransaction : DbTransaction
{
    private readonly Client _client;
    private readonly ulong _descriptor;
    private SqlConnection? _connection;
    private bool _isEndedByServer;

    internal SqlTransaction(SqlConnection connection, Client client, IsolationLevel isolationLevel)
    {
        _connection = connection;
        _client = client;
        _descriptor = client.Transaction;
        IsolationLevel = isolationLevel;
    }

    /// <summary>Null once the transaction is over.</summary>
    public new SqlConnection? Connection
    {
        get
        {
            // The server may end it, after an error or because of a ROLLBACK statement, and have another one by now.
            if (_connection is not null && !(IsCurrent && _descriptor != 0 && _client.Transaction == _descriptor))
            {
                _isEndedByServer = IsCurrent && !_client.IsBroken;
                Detach();
            }

            return _connection;
        }
    }

    public override IsolationLevel IsolationLevel { get; }

    public override bool SupportsSavepoints => true;

    protected override DbConnection? DbConnection => Connection;

    private bool IsCurrent => _connection is { } connection && ReferenceEquals(connection.CurrentClient, _client);

    public override void Commit() => End(async: false, new TmRequest.Commit(""), default).GetAwaiter().GetResult();

    public override Task CommitAsync(CancellationToken cancellationToken = default) =>
        End(async: true, new TmRequest.Commit(""), cancellationToken).AsTask();

    /// <summary>
    /// Rolls the transaction back. When the server did already, after an error, this does nothing the first time, as with
    /// SqlClient: who rolls back in a <c>catch</c> would get another exception than the one that matters.
    /// </summary>
    public override void Rollback() => RollBack(async: false, default).GetAwaiter().GetResult();

    public override Task RollbackAsync(CancellationToken cancellationToken = default) =>
        RollBack(async: true, cancellationToken).AsTask();

    public override void Save(string savepointName) =>
        Run(async: false, new TmRequest.Save(Checked(savepointName)), default).GetAwaiter().GetResult();

    public override Task SaveAsync(string savepointName, CancellationToken cancellationToken = default) =>
        Run(async: true, new TmRequest.Save(Checked(savepointName)), cancellationToken).AsTask();

    public override void Rollback(string savepointName) =>
        Run(async: false, new TmRequest.Rollback(Checked(savepointName)), default).GetAwaiter().GetResult();

    public override Task RollbackAsync(string savepointName, CancellationToken cancellationToken = default) =>
        Run(async: true, new TmRequest.Rollback(Checked(savepointName)), cancellationToken).AsTask();

    public override async ValueTask DisposeAsync() => await Close(async: true).ConfigureAwait(false);

    internal void Detach() => _connection = null;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Close(async: false).GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    private static string Checked(string savepointName)
    {
        ArgumentException.ThrowIfNullOrEmpty(savepointName);
        return savepointName;
    }

    private async ValueTask Close(bool async)
    {
        if (Connection is not { } connection)
        {
            return;
        }

        if (_client.IsBroken)
        {
            // What broke it was told already, and must not be hidden behind another exception.
            Detach();
            return;
        }

        try
        {
            await connection.AbandonReaders(async).ConfigureAwait(false);
            if (Connection is null)
            {
                // One of them closed the connection with it, as it was asked to.
                return;
            }

            await End(async, new TmRequest.Rollback(""), default).ConfigureAwait(false);
        }
        catch (Exception e) when (e is SqlException || (e is InvalidOperationException && _client.IsBroken))
        {
            // The server rolls back what it lost.
            Detach();
        }
    }

    private async ValueTask RollBack(bool async, CancellationToken cancellationToken)
    {
        if (Connection is null && _isEndedByServer)
        {
            _isEndedByServer = false;
            return;
        }

        await End(async, new TmRequest.Rollback(""), cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask End(bool async, TmRequest request, CancellationToken cancellationToken)
    {
        await Run(async, request, cancellationToken).ConfigureAwait(false);
        Detach();
    }

    private async ValueTask Run(bool async, TmRequest request, CancellationToken cancellationToken)
    {
        var connection = Connection ?? throw new InvalidOperationException(
            "This SqlTransaction has completed; it is no longer usable.");
        connection.ThrowIfReading(_client);
        await _client.Manage(async, request, cancellationToken).ConfigureAwait(false);
    }
}
