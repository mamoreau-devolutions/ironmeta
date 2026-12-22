using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// The response to a request, read as it comes. The errors of a statement are thrown together where it ends; reading may go
/// on after them. Whatever is not read when the next request starts is skipped.
/// </summary>
public sealed class QueryStream : IAsyncEnumerable<QueryItem>
{
    private readonly Client _client;
    private readonly CancellationToken _cancellationToken;

    internal QueryStream(Client client, CancellationToken cancellationToken)
    {
        _client = client;
        _cancellationToken = cancellationToken;
    }

    /// <summary>Reads the next part; null at the end.</summary>
    public ValueTask<QueryItem?> NextAsync() => _client.Next(async: true, _cancellationToken);

    /// <summary>Skips the rest, and returns how many rows the statements affected.</summary>
    /// <exception cref="SqlException">A statement failed: the first of them that did.</exception>
    public ValueTask<ulong> CompleteAsync() => _client.Complete(async: true, _cancellationToken);

    /// <summary>Reads every row of every result set.</summary>
    public async Task<IReadOnlyList<IReadOnlyList<SqlRow>>> ToListAsync()
    {
        var results = new List<List<SqlRow>>();
        while (await NextAsync().ConfigureAwait(false) is { } item)
        {
            switch (item)
            {
                case QueryItem.ResultSet:
                    results.Add([]);
                    break;
                case QueryItem.Row row:
                    results[^1].Add(row.Value);
                    break;
            }
        }

        return results;
    }

    public async IAsyncEnumerator<QueryItem> GetAsyncEnumerator(CancellationToken cancellationToken = default)
    {
        while (await NextAsync().ConfigureAwait(false) is { } item)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return item;
        }
    }
}
