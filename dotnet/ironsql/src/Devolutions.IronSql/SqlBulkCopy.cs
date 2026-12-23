using System.Collections.ObjectModel;
using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>How to insert rows with <see cref="SqlBulkCopy"/>.</summary>
[Flags]
public enum SqlBulkCopyOptions
{
    Default = 0,

    /// <summary>Uses the values of the source for the identity column, rather than new ones.</summary>
    KeepIdentity = 1,
    CheckConstraints = 2,
    TableLock = 4,

    /// <summary>Inserts NULL where the source has it, rather than the default of the column.</summary>
    KeepNulls = 8,
    FireTriggers = 16,

    /// <summary>Makes a transaction of each batch.</summary>
    UseInternalTransaction = 32,
}

/// <summary>Which column of the source goes to which column of the table: by name, or by ordinal without one.</summary>
public sealed class SqlBulkCopyColumnMapping
{
    public SqlBulkCopyColumnMapping(string sourceColumn, string destinationColumn) =>
        (SourceColumn, DestinationColumn) = (sourceColumn, destinationColumn);

    public SqlBulkCopyColumnMapping(int sourceOrdinal, string destinationColumn) =>
        (SourceOrdinal, DestinationColumn) = (sourceOrdinal, destinationColumn);

    public SqlBulkCopyColumnMapping(string sourceColumn, int destinationOrdinal) =>
        (SourceColumn, DestinationOrdinal) = (sourceColumn, destinationOrdinal);

    public SqlBulkCopyColumnMapping(int sourceOrdinal, int destinationOrdinal) =>
        (SourceOrdinal, DestinationOrdinal) = (sourceOrdinal, destinationOrdinal);

    public string? SourceColumn { get; }

    public int SourceOrdinal { get; } = -1;

    public string? DestinationColumn { get; }

    public int DestinationOrdinal { get; } = -1;
}

/// <summary>The mappings of a <see cref="SqlBulkCopy"/>.</summary>
public sealed class SqlBulkCopyColumnMappingCollection : Collection<SqlBulkCopyColumnMapping>
{
    internal SqlBulkCopyColumnMappingCollection()
    {
    }

    public SqlBulkCopyColumnMapping Add(string sourceColumn, string destinationColumn) =>
        AddMapping(new SqlBulkCopyColumnMapping(sourceColumn, destinationColumn));

    public SqlBulkCopyColumnMapping Add(int sourceOrdinal, string destinationColumn) =>
        AddMapping(new SqlBulkCopyColumnMapping(sourceOrdinal, destinationColumn));

    public SqlBulkCopyColumnMapping Add(string sourceColumn, int destinationOrdinal) =>
        AddMapping(new SqlBulkCopyColumnMapping(sourceColumn, destinationOrdinal));

    public SqlBulkCopyColumnMapping Add(int sourceOrdinal, int destinationOrdinal) =>
        AddMapping(new SqlBulkCopyColumnMapping(sourceOrdinal, destinationOrdinal));

    private SqlBulkCopyColumnMapping AddMapping(SqlBulkCopyColumnMapping mapping)
    {
        Add(mapping);
        return mapping;
    }
}

/// <summary>How many rows were sent so far.</summary>
public sealed class SqlRowsCopiedEventArgs(long rowsCopied) : EventArgs
{
    public long RowsCopied { get; } = rowsCopied;

    /// <summary>Set it to stop.</summary>
    public bool Abort { get; set; }
}

/// <summary>Inserts many rows into a table, the fast way.</summary>
public sealed class SqlBulkCopy : IDisposable
{
    private readonly SqlConnection _connection;
    private readonly bool _ownsConnection;
    private readonly SqlBulkCopyOptions _options;
    private readonly SqlTransaction? _transaction;

    public SqlBulkCopy(SqlConnection connection)
        : this(connection, SqlBulkCopyOptions.Default, null)
    {
    }

    public SqlBulkCopy(SqlConnection connection, SqlBulkCopyOptions copyOptions, SqlTransaction? externalTransaction)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (externalTransaction is not null && (copyOptions & SqlBulkCopyOptions.UseInternalTransaction) != 0)
        {
            throw new ArgumentException(
                "Must not specify SqlBulkCopyOption.UseInternalTransaction and pass an external Transaction at the same time.");
        }

        _connection = connection;
        _options = copyOptions;
        _transaction = externalTransaction;
    }

    public SqlBulkCopy(string connectionString)
        : this(connectionString, SqlBulkCopyOptions.Default)
    {
    }

    public SqlBulkCopy(string connectionString, SqlBulkCopyOptions copyOptions)
        : this(new SqlConnection(connectionString), copyOptions, null) => _ownsConnection = true;

    /// <summary>Raised each <see cref="NotifyAfter"/> rows.</summary>
    public event EventHandler<SqlRowsCopiedEventArgs>? SqlRowsCopied;

    /// <summary>The table, quoted as needed: the name goes into statements as it is.</summary>
    public string DestinationTableName { get; set; } = "";

    /// <summary>How many rows make a batch, which is inserted as a whole; 0 for all of them.</summary>
    public int BatchSize { get; set; }

    /// <summary>In seconds; 0 for no limit.</summary>
    public int BulkCopyTimeout { get; set; } = 30;

    public int NotifyAfter { get; set; }

    /// <summary>Without any, the columns go to those at the same place.</summary>
    public SqlBulkCopyColumnMappingCollection ColumnMappings { get; } = [];

    public int RowsCopied { get; private set; }

    public void WriteToServer(DataTable table) => WriteToServer(table, 0);

    /// <summary>
    /// Inserts the rows of <paramref name="table"/> in one of the states, or all of them if it is 0. Deleted rows, which have
    /// no values, are never inserted.
    /// </summary>
    public void WriteToServer(DataTable table, DataRowState rowState) =>
        Write(async: false, new RowSource(table, rowState), default).GetAwaiter().GetResult();

    public void WriteToServer(DataRow[] rows) => Write(async: false, new RowSource(rows), default).GetAwaiter().GetResult();

    public void WriteToServer(IDataReader reader) =>
        Write(async: false, new ReaderSource(reader), default).GetAwaiter().GetResult();

    public Task WriteToServerAsync(DataTable table, CancellationToken cancellationToken = default) =>
        Write(async: true, new RowSource(table, 0), cancellationToken).AsTask();

    public Task WriteToServerAsync(DataRow[] rows, CancellationToken cancellationToken = default) =>
        Write(async: true, new RowSource(rows), cancellationToken).AsTask();

    public Task WriteToServerAsync(IDataReader reader, CancellationToken cancellationToken = default) =>
        Write(async: true, new ReaderSource(reader), cancellationToken).AsTask();

    public void Close()
    {
        if (_ownsConnection)
        {
            _connection.Dispose();
        }
    }

    public void Dispose() => Close();

    private async ValueTask Write(bool async, Source source, CancellationToken cancellationToken)
    {
        if (DestinationTableName.Length == 0)
        {
            throw new InvalidOperationException("DestinationTableName must be set before calling WriteToServer.");
        }

        if (_ownsConnection && _connection.State == ConnectionState.Closed)
        {
            if (async)
            {
                await _connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                _connection.Open();
            }
        }

        if (_transaction is not null && !ReferenceEquals(_transaction.Connection, _connection))
        {
            throw new InvalidOperationException(
                "The transaction is either not associated with the current connection or has been completed.");
        }

        _ = _connection.OpenClient;
        if (_transaction is null && _connection.PendingTransaction is not null)
        {
            throw new InvalidOperationException("Unexpected existing transaction.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        RowsCopied = 0;

        // Nothing else may use the session until the end, not even what the source or the event does.
        var client = await _connection.Acquire(async, null).ConfigureAwait(false);
        var timeout = client.CommandTimeout;
        client.CommandTimeout = TimeSpan.FromSeconds(BulkCopyTimeout);
        try
        {
            // The first row is read ahead: without one, there is nothing to insert, and no empty last batch either.
            var hasRow = await source.Read(async, cancellationToken).ConfigureAwait(false);
            while (hasRow)
            {
                ThrowIfClosed(client);
                hasRow = await WriteBatch(async, client, source, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            if (_connection.IsAcquired(client))
            {
                client.CommandTimeout = timeout;
                _connection.Release(client);
            }
        }
    }

    /// <summary>The source, and the event, run code of the application, which may close the connection.</summary>
    private void ThrowIfClosed(Client client)
    {
        if (!_connection.IsAcquired(client))
        {
            throw new InvalidOperationException("The connection was closed during the bulk copy.");
        }
    }

    /// <summary>Inserts a batch, from the current row on. Returns whether there is a row after it.</summary>
    private async ValueTask<bool> WriteBatch(bool async, Client client, Source source, CancellationToken cancellationToken)
    {
        var ownsTransaction = (_options & SqlBulkCopyOptions.UseInternalTransaction) != 0;
        if (ownsTransaction)
        {
            await client.Manage(async, new TmRequest.Begin(TdsIsolationLevel.Unchanged, ""), cancellationToken).ConfigureAwait(false);
        }

        try
        {
            int[] ordinals = [];
            var bulk = await BulkInsert.Start(async, client, DestinationTableName, Choose, cancellationToken).ConfigureAwait(false);
            var types = bulk.Columns.Select(ClrTypes.ToSqlDbType).ToArray();
            var values = new SqlValue[ordinals.Length];
            var rows = 0;
            bool more;
            do
            {
                for (var i = 0; i < values.Length; i++)
                {
                    var value = source.GetValue(ordinals[i]);
                    try
                    {
                        values[i] = Convert(value, types[i], bulk.Columns[i]);
                    }
                    catch (Exception e) when (e is FormatException or OverflowException or InvalidCastException
                        or ArgumentException or EncodeException or SqlTypeException)
                    {
                        throw new InvalidOperationException(
                            $"The given value of type {value?.GetType().Name} from the data source cannot be converted to type "
                            + $"{ClrTypes.TypeName(bulk.Columns[i])} for Column {i} [{bulk.Columns[i].Name}] Row {RowsCopied + 1}.",
                            e);
                    }
                }

                try
                {
                    await bulk.WriteRow(async, values, cancellationToken).ConfigureAwait(false);
                }
                catch (EncodeException e)
                {
                    throw new InvalidOperationException(
                        $"A value of row {RowsCopied + 1} from the data source does not fit in its column of '{DestinationTableName}': {e.Message}",
                        e);
                }

                rows++;
                RowsCopied++;
                if (NotifyAfter > 0 && RowsCopied % NotifyAfter == 0)
                {
                    var copied = new SqlRowsCopiedEventArgs(RowsCopied);
                    SqlRowsCopied?.Invoke(this, copied);
                    if (copied.Abort)
                    {
                        throw new OperationCanceledException("Operation aborted by the SqlRowsCopied event.");
                    }
                }

                more = await source.Read(async, cancellationToken).ConfigureAwait(false);
                ThrowIfClosed(client);
            }
            while (more && (BatchSize <= 0 || rows < BatchSize));

            await bulk.Complete(async, cancellationToken).ConfigureAwait(false);
            if (ownsTransaction)
            {
                await client.Manage(async, new TmRequest.Commit(""), cancellationToken).ConfigureAwait(false);
            }

            return more;

            BulkOptions Choose(IReadOnlyList<ColumnMetadata> columns)
            {
                var pairs = Map(source, columns);
                ordinals = [.. pairs.Select(pair => pair.Source)];
                return new BulkOptions
                {
                    Columns = [.. pairs.Select(pair => pair.Destination.Name)],
                    KeepIdentity = (_options & SqlBulkCopyOptions.KeepIdentity) != 0,
                    KeepNulls = (_options & SqlBulkCopyOptions.KeepNulls) != 0,
                    TableLock = (_options & SqlBulkCopyOptions.TableLock) != 0,
                    CheckConstraints = (_options & SqlBulkCopyOptions.CheckConstraints) != 0,
                    FireTriggers = (_options & SqlBulkCopyOptions.FireTriggers) != 0,
                };
            }
        }
        catch when (!client.IsBroken && _connection.IsAcquired(client))
        {
            // The rows sent so far are withdrawn, for the caller to have a connection that works.
            await client.FinishResponse(async, default).ConfigureAwait(false);
            if (ownsTransaction && client.InTransaction)
            {
                await client.Manage(async, new TmRequest.Rollback(""), default).ConfigureAwait(false);
            }

            throw;
        }
    }

    private static SqlValue Convert(object? value, SqlDbType type, ColumnMetadata column)
    {
        if (value is null or DBNull)
        {
            return SqlValue.Null;
        }

        return ClrTypes.Fit(ClrTypes.ToSqlValue(value, type), column.Type);
    }

    /// <summary>
    /// The columns of the source, and where they go. An identity column that gets new values takes none, as with SqlClient.
    /// </summary>
    private List<(int Source, ColumnMetadata Destination)> Map(Source source, IReadOnlyList<ColumnMetadata> columns)
    {
        List<(int Source, ColumnMetadata Destination)> pairs = [];
        if (ColumnMappings.Count == 0)
        {
            var count = source.FieldCount;
            if (count > columns.Count)
            {
                throw new InvalidOperationException(
                    $"The source has {count} columns, and '{DestinationTableName}' has {columns.Count}: a ColumnMapping must say "
                    + "which ones to copy.");
            }

            for (var i = 0; i < count; i++)
            {
                pairs.Add((i, columns[i]));
            }
        }

        foreach (var mapping in ColumnMappings)
        {
            var from = mapping.SourceColumn is { } name ? source.GetOrdinal(name) : mapping.SourceOrdinal;
            var to = mapping.DestinationColumn is { } destination
                ? SqlRow.FindColumn(columns, Unquoted(destination))
                : mapping.DestinationOrdinal;
            if (from < 0 || from >= source.FieldCount || to < 0 || to >= columns.Count)
            {
                throw new InvalidOperationException(
                    "The given ColumnMapping does not match up with any column in the source or destination: "
                    + $"{mapping.SourceColumn ?? $"#{mapping.SourceOrdinal}"} to "
                    + $"{mapping.DestinationColumn ?? $"#{mapping.DestinationOrdinal}"}.");
            }

            pairs.Add((from, columns[to]));
        }

        var keepsIdentity = (_options & SqlBulkCopyOptions.KeepIdentity) != 0;
        pairs.RemoveAll(pair => ClrTypes.IsRowVersion(pair.Destination)
            || (pair.Destination.Flags & ColumnFlags.Computed) != 0
            || (!keepsIdentity && (pair.Destination.Flags & ColumnFlags.Identity) != 0));
        return pairs;
    }

    private static string Unquoted(string name) => name is ['[', .., ']']
        ? name[1..^1].Replace("]]", "]", StringComparison.Ordinal)
        : name;

    /// <summary>Where rows come from.</summary>
    private abstract class Source
    {
        public abstract int FieldCount { get; }

        /// <summary>-1 when there is no such column.</summary>
        public abstract int GetOrdinal(string name);

        public abstract ValueTask<bool> Read(bool async, CancellationToken cancellationToken);

        public abstract object? GetValue(int ordinal);
    }

    private sealed class ReaderSource(IDataReader reader) : Source
    {
        public override int FieldCount => reader.FieldCount;

        public override int GetOrdinal(string name)
        {
            try
            {
                return reader.GetOrdinal(name);
            }
            catch (IndexOutOfRangeException)
            {
                return -1;
            }
        }

        public override async ValueTask<bool> Read(bool async, CancellationToken cancellationToken) =>
            async && reader is DbDataReader asynchronous
                ? await asynchronous.ReadAsync(cancellationToken).ConfigureAwait(false)
                : reader.Read();

        public override object GetValue(int ordinal) => reader.GetValue(ordinal);
    }

    private sealed class RowSource : Source
    {
        private readonly DataTable? _table;
        private readonly IEnumerator<DataRow> _rows;

        public RowSource(DataTable table, DataRowState state)
        {
            ArgumentNullException.ThrowIfNull(table);
            _table = table;
            state &= ~DataRowState.Deleted;
            _rows = table.Rows.Cast<DataRow>()
                .Where(row => row.RowState != DataRowState.Deleted && (state == 0 || (row.RowState & state) != 0))
                .GetEnumerator();
        }

        public RowSource(DataRow[] rows)
        {
            ArgumentNullException.ThrowIfNull(rows);
            _table = rows.FirstOrDefault()?.Table;
            _rows = rows.Where(row => row.RowState != DataRowState.Deleted).GetEnumerator();
        }

        public override int FieldCount => _table?.Columns.Count ?? 0;

        public override int GetOrdinal(string name) => _table?.Columns.IndexOf(name) ?? -1;

        public override ValueTask<bool> Read(bool async, CancellationToken cancellationToken) => new(_rows.MoveNext());

        public override object GetValue(int ordinal) => _rows.Current[ordinal];
    }
}
