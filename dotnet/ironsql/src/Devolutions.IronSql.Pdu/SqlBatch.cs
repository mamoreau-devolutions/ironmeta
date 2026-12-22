using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>A T-SQL batch ([MS-TDS] 2.2.6.7).</summary>
public sealed record SqlBatch(AllHeaders Headers, string Sql)
{
    public static SqlBatch Decode(ReadOnlySpan<byte> message)
    {
        var reader = new TdsReader(message);
        var headers = AllHeaders.Decode(ref reader);
        return new SqlBatch(headers, TdsStrings.DecodeUtf16(reader.RemainingSpan));
    }

    public byte[] Encode()
    {
        var writer = new WireWriter(checked(22 + (Sql.Length * 2)));
        Headers.Encode(writer);
        writer.WriteUtf16(Sql);
        return writer.ToArray();
    }
}
