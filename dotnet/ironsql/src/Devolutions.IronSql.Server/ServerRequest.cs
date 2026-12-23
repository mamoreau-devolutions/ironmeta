using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>A message the client sent after the login.</summary>
public abstract record ServerRequest
{
    private ServerRequest()
    {
    }

    /// <summary>The headers of the request; null when it has none.</summary>
    public virtual AllHeaders? Headers => null;

    public sealed record Batch(SqlBatch Value) : ServerRequest
    {
        public override AllHeaders Headers => Value.Headers;
    }

    public sealed record Rpc(RpcRequest Value) : ServerRequest
    {
        public override AllHeaders Headers => Value.Headers;
    }

    public sealed record TransactionManager(TransactionManagerRequest Value) : ServerRequest
    {
        public override AllHeaders Headers => Value.Headers;
    }

    /// <summary>The rows of a bulk load, after its <c>INSERT BULK</c> batch.</summary>
    public sealed record BulkLoad(IReadOnlyList<ColumnMetadata> Columns, IReadOnlyList<SqlValue[]> Rows)
        : ServerRequest;

    /// <summary>Asks to cancel the request in progress.</summary>
    public sealed record Attention : ServerRequest;

    /// <param name="columnEncryption">Whether it was negotiated: the columns of a bulk load then have a key table.</param>
    /// <exception cref="WireFormatException">The message is malformed, or not a request.</exception>
    public static ServerRequest Decode(PacketType type, ReadOnlySpan<byte> payload, bool columnEncryption = false) =>
        type switch
        {
            PacketType.SqlBatch => new Batch(SqlBatch.Decode(payload)),
            PacketType.Rpc => new Rpc(RpcRequest.Decode(payload)),
            PacketType.TransactionManager => new TransactionManager(TransactionManagerRequest.Decode(payload)),
            PacketType.BulkLoad => DecodeBulkLoad(payload, columnEncryption),
            PacketType.Attention => new Attention(),
            _ => throw new SqlProtocolException($"unexpected {type} message"),
        };

    // COLMETADATA, rows, DONE ([MS-TDS] 2.2.6.1).
    private static BulkLoad DecodeBulkLoad(ReadOnlySpan<byte> payload, bool columnEncryption)
    {
        var decoder = new TokenDecoder(TdsVersion.V7_4) { ColumnEncryption = columnEncryption };
        var reader = new TdsReader(payload);
        IReadOnlyList<ColumnMetadata>? columns = null;
        var rows = new List<SqlValue[]>();
        var done = false;
        while (!done && !reader.IsEmpty)
        {
            switch (decoder.Decode(ref reader))
            {
                case ColMetaDataToken metadata:
                    columns = metadata.Columns;
                    break;
                case RowToken row:
                    rows.Add(row.Values);
                    break;
                case DoneToken:
                    done = true;
                    break;
                case var other:
                    throw new SqlProtocolException($"unexpected {other.GetType().Name} in a bulk load");
            }
        }

        return new BulkLoad(columns ?? throw new SqlProtocolException("a bulk load without columns"), rows);
    }
}
