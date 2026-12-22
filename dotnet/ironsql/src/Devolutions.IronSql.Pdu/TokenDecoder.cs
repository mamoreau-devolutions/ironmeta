using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>
/// Reads the tokens of a server's responses ([MS-TDS] 2.2.7). It keeps the columns of the current result set, which rows
/// are read with.
/// </summary>
public sealed class TokenDecoder(TdsVersion version)
{
    private ColumnMetadata[]? _columns;

    public TdsVersion Version { get; set; } = version;

    /// <summary>The negotiated version of DATACLASSIFICATION; 2 adds ranks.</summary>
    public byte DataClassificationVersion { get; set; } = 1;

    /// <summary>Whether column encryption was negotiated: COLMETADATA then has a key table.</summary>
    public bool ColumnEncryption { get; set; }

    /// <summary>The columns of the current result set.</summary>
    public IReadOnlyList<ColumnMetadata>? Columns => _columns;

    /// <summary>Forgets the current result set.</summary>
    public void Reset() => _columns = null;

    /// <summary>
    /// Reads the next token. When the input ends inside it, throws <see cref="IncompleteDataException"/> and leaves this
    /// decoder as it was: call again from the start of the token, with more data.
    /// </summary>
    public Token Decode(ref TdsReader reader)
    {
        var wide = Version.Is72OrLater;
        var type = reader.ReadByte();
        switch (type)
        {
            case TokenType.ColMetaData:
                // Without metadata, the client is to use what it has.
                _columns = ColumnMetadata.DecodeAll(ref reader, wide, ColumnEncryption) ?? _columns ?? [];
                return new ColMetaDataToken(_columns);
            case TokenType.Row or TokenType.NbcRow:
                return DecodeRow(ref reader, type == TokenType.NbcRow);
            case TokenType.Done or TokenType.DoneProc or TokenType.DoneInProc:
                return DoneToken.Decode(ref reader, (DoneKind)type, wide);
            case TokenType.EnvChange:
                return EnvChangeToken.Decode(ref reader);
            case TokenType.Error or TokenType.Info:
                return MessageToken.Decode(ref reader, type == TokenType.Error, wide);
            case TokenType.LoginAck:
                return LoginAckToken.Decode(ref reader);
            case TokenType.FeatureExtAck:
                return FeatureExtAckToken.Decode(ref reader);
            case TokenType.FedAuthInfo:
                return FedAuthInfoToken.Decode(ref reader);
            case TokenType.Order:
                return OrderToken.Decode(ref reader);
            case TokenType.ReturnStatus:
                return new ReturnStatusToken(reader.ReadInt32());
            case TokenType.ReturnValue:
                return ReturnValueToken.Decode(ref reader, wide);
            case TokenType.SessionState:
                return SessionStateToken.Decode(ref reader);
            case TokenType.Sspi:
                return new SspiToken(reader.ReadUsVarByte().ToArray());
            case TokenType.TabName:
                return TabNameToken.Decode(ref reader);
            case TokenType.ColInfo:
                return ColInfoToken.Decode(ref reader);
            case TokenType.DataClassification:
                return DataClassificationToken.Decode(ref reader, DataClassificationVersion);
            case TokenType.AltMetaData or TokenType.AltRow or TokenType.Offset:
                throw new WireFormatException($"token stream: 0x{type:x2} (COMPUTE BY, OFFSET) is not supported");
            default:
                throw new WireFormatException($"token stream: unknown token 0x{type:x2}");
        }
    }

    /// <summary>
    /// How much of the data must be there before it is worth calling <see cref="Decode"/>: at most its length when the
    /// token is complete, or may be. Rows and other tokens with lengths are looked at without decoding their values, so
    /// that a large value that comes in many packets is not decoded, nor an exception thrown, for each.
    /// </summary>
    public long RequiredLength(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 1;
        }

        switch (data[0])
        {
            case TokenType.Row or TokenType.NbcRow when _columns is { } columns:
                return RequiredRowLength(data, columns);
            case TokenType.Done or TokenType.DoneProc or TokenType.DoneInProc:
                return Version.Is72OrLater ? 13 : 9;
            case TokenType.ReturnStatus:
                return 5;
            case TokenType.EnvChange or TokenType.Error or TokenType.Info or TokenType.LoginAck or TokenType.Order
                or TokenType.Sspi or TokenType.TabName or TokenType.ColInfo:
                return data.Length < 3 ? 3 : 3 + BinaryPrimitives.ReadUInt16LittleEndian(data[1..]);
            case TokenType.FedAuthInfo or TokenType.SessionState:
                return data.Length < 5 ? 5 : 5 + (long)BinaryPrimitives.ReadUInt32LittleEndian(data[1..]);
            default:
                return 1;
        }
    }

    private static long RequiredRowLength(ReadOnlySpan<byte> data, ColumnMetadata[] columns)
    {
        long position = 1;
        ReadOnlySpan<byte> nulls = default;
        if (data[0] == TokenType.NbcRow)
        {
            var size = (columns.Length + 7) / 8;
            if (!ValueDecoder.Advance(data, ref position, size))
            {
                return position;
            }

            nulls = data.Slice(1, size);
        }

        for (var i = 0; i < columns.Length; i++)
        {
            if (!IsNull(nulls, i) && !ValueDecoder.TrySkip(data, ref position, columns[i].Type))
            {
                break;
            }
        }

        return position;
    }

    private static bool IsNull(ReadOnlySpan<byte> bitmap, int column) =>
        !bitmap.IsEmpty && (bitmap[column / 8] & (1 << (column % 8))) != 0;

    private RowToken DecodeRow(ref TdsReader reader, bool nullBitmap)
    {
        var columns = _columns ?? throw new WireFormatException("ROW: no COLMETADATA before it");
        var nulls = nullBitmap ? reader.ReadBytes((columns.Length + 7) / 8) : default;
        var values = new SqlValue[columns.Length];
        for (var i = 0; i < values.Length; i++)
        {
            if (!IsNull(nulls, i))
            {
                values[i] = ValueDecoder.Decode(ref reader, columns[i].Type, textPointer: true);
            }
        }

        return new RowToken(values);
    }
}
