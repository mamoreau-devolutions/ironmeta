using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// Inserts rows the fast way (<c>INSERT BULK</c>). Nothing else may use the session until <see cref="CompleteAsync"/>;
/// without it, the server inserts none of the rows.
/// </summary>
public sealed class BulkInsert
{
    /// <summary>How many packets to gather before sending them.</summary>
    private const int PacketsPerWrite = 4;

    private readonly Client _client;
    private readonly BulkPlan _plan;
    private readonly WireWriter _writer = new();

    /// <summary>The row being encoded: one that fails leaves nothing behind.</summary>
    private readonly WireWriter _row = new();
    private readonly bool _isEncrypted;
    private ulong _rows;

    private BulkInsert(Client client, BulkPlan plan)
    {
        _client = client;
        _plan = plan;
        Columns = ColumnEncryption.PlaintextColumns(plan.Columns);
        _isEncrypted = plan.Columns.Any(column => column.Crypto is not null);
        BulkLoad.EncodeColumns(_writer, plan.Columns, client.HasColumnEncryption);
    }

    /// <summary>
    /// The columns to give values for, in order. Those of Always Encrypted have the type of their plaintext: the values are
    /// encrypted here.
    /// </summary>
    public IReadOnlyList<ColumnMetadata> Columns { get; }

    /// <summary>Starts to insert into <paramref name="table"/>, whose name is quoted as needed.</summary>
    public static async Task<BulkInsert> StartAsync(
        Client client,
        string table,
        BulkOptions? options = null,
        CancellationToken cancellationToken = default) =>
        await Start(async: true, client, table, _ => options ?? new(), cancellationToken).ConfigureAwait(false);

    /// <param name="choose">Decides how, once it knows the columns of the table.</param>
    internal static async ValueTask<BulkInsert> Start(
        bool async,
        Client client,
        string table,
        Func<IReadOnlyList<ColumnMetadata>, BulkOptions> choose,
        CancellationToken cancellationToken)
    {
        await client.SendBatch(async, $"SELECT TOP 0 * FROM {table}", cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ColumnMetadata>? columns = null;
        while (await client.Next(async, cancellationToken).ConfigureAwait(false) is { } item)
        {
            if (item is QueryItem.ResultSet)
            {
                // Not those of the item, which hide how columns are encrypted.
                columns = client.ReceivedColumns;
            }
        }

        columns ??= [];
        var plan = BulkPlan.Create(table, columns, choose(columns));

        // A key that cannot be had is an error of the caller, before the server waits for rows.
        client.KeyStores?.PrepareToEncrypt(plan.Columns);
        await client.StartBulk(async, plan.Statement, cancellationToken).ConfigureAwait(false);
        return new BulkInsert(client, plan);
    }

    public ValueTask WriteRowAsync(ReadOnlyMemory<SqlValue> values, CancellationToken cancellationToken = default) =>
        WriteRow(async: true, values, cancellationToken);

    /// <summary>Ends the insert, and returns how many rows the server took.</summary>
    public ValueTask<ulong> CompleteAsync(CancellationToken cancellationToken = default) =>
        Complete(async: true, cancellationToken);

    internal async ValueTask WriteRow(bool async, ReadOnlyMemory<SqlValue> values, CancellationToken cancellationToken)
    {
        if (values.Length != _plan.Columns.Count)
        {
            throw new ArgumentException($"a row has {values.Length} values for {_plan.Columns.Count} columns", nameof(values));
        }

        _row.Clear();
        if (_isEncrypted)
        {
            // Not in place: the values are the caller's.
            var row = values.ToArray();
            _client.KeyStores!.EncryptRow(_plan.Columns, row);
            values = row;
        }

        BulkLoad.EncodeRow(_row, _plan.Columns, values.Span);
        _writer.WriteBytes(_row.WrittenSpan);
        _rows++;

        // One byte at least stays: the last packet ends the message, and may not be empty.
        var packets = (_writer.Length - 1) / _client.PayloadSize;
        if (packets >= PacketsPerWrite)
        {
            var length = packets * _client.PayloadSize;
            await _client.SendBulk(async, _writer.WrittenMemory[..length], cancellationToken).ConfigureAwait(false);
            var rest = _writer.WrittenSpan[length..].ToArray();
            _writer.Clear();
            _writer.WriteBytes(rest);
        }
    }

    internal async ValueTask<ulong> Complete(bool async, CancellationToken cancellationToken)
    {
        BulkLoad.EncodeDone(_writer, _rows);
        await _client.FinishBulk(async, _writer.WrittenMemory, cancellationToken).ConfigureAwait(false);
        return await _client.Complete(async, cancellationToken).ConfigureAwait(false);
    }
}
