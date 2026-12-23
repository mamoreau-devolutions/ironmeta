using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class TokenTests
{
    private static readonly TdsVersion[] Versions =
    [
        TdsVersion.V7_0, TdsVersion.V7_1, TdsVersion.V7_2, TdsVersion.V7_3B, TdsVersion.V7_4, TdsVersion.V8_0,
    ];

    public static TheoryData<string> TokenStreams() => new(Corpus("token_stream").Select(path => Path.GetFileName(path)));

    /// <summary>
    /// The options of FEDAUTHINFO may overlap: decoding each would take far too long for a message of the size a login accepts.
    /// </summary>
    [Fact]
    public void FedAuthInfoDecodesEachValueOnce()
    {
        static byte[] Token(params byte[] ids)
        {
            var body = new WireWriter();
            body.WriteUInt32LittleEndian((uint)ids.Length);
            foreach (var id in ids)
            {
                // Odd for others than the known ones: no text.
                body.WriteByte(id);
                body.WriteUInt32LittleEndian(id <= 2 ? 2u : 1u);
                body.WriteUInt32LittleEndian(0);
            }

            var token = new WireWriter();
            token.WriteByte(0xEE);
            token.WriteUInt32LittleEndian((uint)body.Length);
            token.WriteBytes(body.ToArray());
            return token.ToArray();
        }

        Assert.IsType<FedAuthInfoToken>(Assert.Single(DecodeAll(Token(1, 3, 2, 3))));
        Assert.Throws<WireFormatException>(() => DecodeAll(Token(1, 1)));
        Assert.Throws<WireFormatException>(() => DecodeAll(Token(1, 2, 2)));
    }

    [Fact]
    public void TokensRoundTrip()
    {
        var bytes = SampleStream();
        var tokens = DecodeAll(bytes);
        Assert.Equal(bytes, EncodeAll(tokens));

        Assert.Equal("16.0.1000", Assert.IsType<LoginAckToken>(tokens[0]).ServerVersion);
        Assert.Equal(new EnvChangeToken.Text(EnvChangeToken.TextKind.Database, "tempdb", "master"), tokens[1]);
        Assert.Contains(new EnvChangeToken.PacketSize(8000, 4096), tokens);
        Assert.Contains(new EnvChangeToken.SqlCollation(Collation.Default, null), tokens);
        Assert.Contains(new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Begin, 7), tokens);
        Assert.Contains(new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Rollback, 8), tokens);
        Assert.Contains(new EnvChangeToken.ResetConnectionAck(), tokens);
        Assert.Contains(new EnvChangeToken.Routing("replica", 1444), tokens);
        Assert.Contains(new EnvChangeToken.Routing("replica", 1444, "db"), tokens);
        Assert.Equal([1, 2, 3], tokens.OfType<EnvChangeToken.PromoteTransaction>().Single().DtcToken);
        Assert.Contains(
            new FedAuthInfoToken("https://login.example.com/tenant", "https://database.example.com/"),
            tokens);
        Assert.Contains(new MessageToken(SampleMessage, IsError: true), tokens);
        Assert.Contains(new MessageToken(SampleMessage, IsError: false), tokens);
        Assert.Contains(new ReturnStatusToken(-6), tokens);
        var rows = tokens.OfType<RowToken>().Select(row => row.Values).ToArray();
        Assert.Equal([1, "a", new byte[] { 1, 2 }], rows[0]);
        Assert.Equal([SqlValue.Null, "b", SqlValue.Null], rows[1]);
        Assert.Equal(rows[1], rows[2]);
        var returned = tokens.OfType<ReturnValueToken>().Single();
        Assert.Equal(("@out", -5L), (returned.Name, returned.Value.AsBigInt()));
        var state = tokens.OfType<SessionStateToken>().Single();
        Assert.True(state.IsRecoverable);
        Assert.Equal([1, 255], state.Entries.Select(entry => entry.Value.Length));
    }

    /// <summary>Cut anywhere, a stream is incomplete, and the decoder goes on from the same token later.</summary>
    [Fact]
    public void ATokenCutAnywhereIsIncomplete()
    {
        var bytes = SampleStream();
        var decoder = new TokenDecoder(TdsVersion.V7_4);
        var start = 0;
        while (start < bytes.Length)
        {
            var whole = new TdsReader(bytes.AsSpan(start));
            var probe = Clone(decoder);
            probe.Decode(ref whole);
            var length = whole.Position;
            for (var cut = 0; cut < length; cut++)
            {
                var part = bytes.AsSpan(start, cut);
                var required = decoder.RequiredLength(part);
                Assert.True(required <= length, $"{required} bytes required of {length}");
                Assert.IsType<IncompleteDataException>(DecodeError(decoder, part));
            }

            Assert.True(decoder.RequiredLength(bytes.AsSpan(start)) <= length);
            var reader = new TdsReader(bytes.AsSpan(start));
            decoder.Decode(ref reader);
            start += length;
        }
    }

    /// <summary>A row is not worth decoding before all of it is there.</summary>
    [Fact]
    public void RowsAreMeasuredBeforeTheyAreDecoded()
    {
        ColumnMetadata[] columns =
        [
            new("text", ValueEncoder.InferType(new string('x', 5000))),
            new("blob", new TypeInfo(DataType.Image, TypeLength.Long(int.MaxValue))),
            new("variant", new TypeInfo(DataType.SsVariant, TypeLength.Long(8009))),
            new("n", ValueEncoder.InferType(1)),
        ];
        var writer = new WireWriter();
        ColumnMetadata.EncodeAll(writer, columns);
        var decoder = new TokenDecoder(TdsVersion.V7_4);
        var reader = new TdsReader(writer.WrittenSpan);
        decoder.Decode(ref reader);
        foreach (var nullBitmap in new[] { false, true })
        {
            writer.Clear();
            RowToken.Encode(
                writer,
                columns,
                [new string('x', 5000), new byte[3000], SqlValue.Variant("v"), SqlValue.Null],
                nullBitmap);
            var row = writer.ToArray();
            Assert.Equal(row.Length, decoder.RequiredLength(row));
            for (var cut = 1; cut < row.Length; cut++)
            {
                Assert.InRange(decoder.RequiredLength(row.AsSpan(0, cut)), cut + 1, row.Length);
            }
        }
    }

    [Theory]
    [MemberData(nameof(TokenStreams))]
    public void RecordedStreamsDecode(string name)
    {
        var data = File.ReadAllBytes(Path.Combine(CorpusRoot, "token_stream", name));
        var decoder = new TokenDecoder(Versions[(data[0] & 0x0F) % Versions.Length])
        {
            DataClassificationVersion = (data[0] & 0x80) != 0 ? (byte)2 : (byte)1,
        };
        var reader = new TdsReader(data.AsSpan(1));
        var tokens = new List<Token>();
        while (!reader.IsEmpty)
        {
            Assert.InRange(decoder.RequiredLength(reader.RemainingSpan), 0, reader.Remaining);
            tokens.Add(decoder.Decode(ref reader));
        }

        Assert.True(Assert.IsType<DoneToken>(tokens[^1]).IsFinal);
    }

    /// <summary>Random changes to recorded streams make format errors, never anything else.</summary>
    [Fact]
    public void ChangedStreamsFailCleanly()
    {
        var random = new Random(12345);
        foreach (var path in Corpus("token_stream"))
        {
            var original = File.ReadAllBytes(path);
            for (var round = 0; round < 200; round++)
            {
                var data = original.ToArray();
                for (var i = 0; i < 1 + (round % 4); i++)
                {
                    data[random.Next(data.Length)] = (byte)random.Next(256);
                }

                var decoder = new TokenDecoder(Versions[(data[0] & 0x0F) % Versions.Length]);
                var reader = new TdsReader(data.AsSpan(1));
                try
                {
                    while (!reader.IsEmpty)
                    {
                        decoder.RequiredLength(reader.RemainingSpan);
                        decoder.Decode(ref reader);
                    }
                }
                catch (WireFormatException)
                {
                    // Expected.
                }
            }
        }
    }

    [Fact]
    public void DeprecatedAndUnknownTokensAreRefused()
    {
        foreach (byte type in new byte[] { TokenType.AltMetaData, TokenType.AltRow, TokenType.Offset, 0x02 })
        {
            Assert.IsType<WireFormatException>(DecodeError(new TokenDecoder(TdsVersion.V7_4), [type, 0, 0, 0]));
        }

        // A row without columns.
        Assert.IsType<WireFormatException>(DecodeError(new TokenDecoder(TdsVersion.V7_4), [TokenType.Row, 0]));

        // The strings are longer than the token: more data would not help.
        Assert.IsType<WireFormatException>(
            DecodeError(new TokenDecoder(TdsVersion.V7_4), [TokenType.EnvChange, 2, 0, 1, 9, 0, 0, 0]));
    }

    [Fact]
    public void NoMetadataKeepsTheColumns()
    {
        var writer = new WireWriter();
        ColumnMetadata.EncodeAll(writer, [new ColumnMetadata("a", ValueEncoder.InferType(1))]);
        writer.WriteBytes([TokenType.ColMetaData, 0xFF, 0xFF]);
        var tokens = DecodeAll(writer.ToArray());
        Assert.Equal("a", Assert.IsType<ColMetaDataToken>(tokens[1]).Columns.Single().Name);
    }

    /// <summary>The parts of the name of a table are counted in one byte.</summary>
    [Fact]
    public void TooManyTableNamePartsAreRefused()
    {
        static void Encode(int parts) => ColumnMetadata.EncodeAll(
            new WireWriter(),
            [
                new ColumnMetadata("c", new TypeInfo(DataType.Image, TypeLength.Long(100)))
                {
                    TableName = Enumerable.Repeat("t", parts).ToArray(),
                },
            ]);

        Encode(4);
        Assert.Throws<EncodeException>(() => Encode(256));
    }

    [Fact]
    public void EncryptedColumnsRoundTrip()
    {
        var key = new EncryptionKeyInfo(
            5,
            1,
            1,
            0x0102_0304_0506_0708,
            [new EncryptionKeyValue([1, 2, 3], "MSSQL_CERTIFICATE_STORE", "CurrentUser/My/ABCDEF", "RSA_OAEP")]);
        var crypto = new CryptoMetadata(
            ValueEncoder.InferType(1),
            new CipherAlgorithm(CipherAlgorithm.AeadAes256CbcHmacSha256, ColumnEncryptionType.Deterministic),
            ValueNormalization.Version,
            Key: key);
        var column = new ColumnMetadata("secret", ParamCipherInfo.CiphertextType)
        {
            Flags = ColumnFlags.Nullable | ColumnFlags.Encrypted,
            Crypto = crypto,
        };
        var writer = new WireWriter();
        ColumnMetadata.EncodeAll(writer, [column], [key]);
        var bytes = writer.ToArray();

        var decoder = new TokenDecoder(TdsVersion.V7_4) { ColumnEncryption = true };
        var reader = new TdsReader(bytes);
        var decoded = Assert.IsType<ColMetaDataToken>(decoder.Decode(ref reader)).Columns.Single();
        Assert.Equal(crypto.BaseType, decoded.Crypto!.BaseType);
        Assert.Equal(crypto.Algorithm, decoded.Crypto.Algorithm);
        Assert.Equal(key.CekMetadataVersion, decoded.Crypto.Key!.CekMetadataVersion);
        Assert.Equal("CurrentUser/My/ABCDEF", decoded.Crypto.Key.Values.Single().KeyPath);
        writer.Clear();
        ColumnMetadata.EncodeAll(writer, [decoded], [decoded.Crypto.Key]);
        Assert.Equal(bytes, writer.ToArray());

        // Not negotiated: the key table and the flag make no sense.
        Assert.IsAssignableFrom<WireFormatException>(DecodeError(new TokenDecoder(TdsVersion.V7_4), bytes));
    }

    [Fact]
    public void BulkLoadDecodesAsARowStream()
    {
        ColumnMetadata[] columns =
        [
            new("id", BulkLoad.SendType(new TypeInfo(DataType.Int4, TypeLength.Fixed(4)))),
            new("text", TypeInfo.FromSqlType("nvarchar(max)")!),
            new("old", new TypeInfo(DataType.Text, TypeLength.Long(int.MaxValue)) { Collation = Collation.Default }),
        ];
        var writer = new WireWriter();
        BulkLoad.EncodeColumns(writer, columns);
        BulkLoad.EncodeRow(writer, columns, [1, "a", "b"]);
        BulkLoad.EncodeRow(writer, columns, [SqlValue.Null, SqlValue.Null, SqlValue.Null]);
        BulkLoad.EncodeDone(writer, 2);
        var tokens = DecodeAll(writer.ToArray());
        Assert.Equal([1, "a", "b"], Assert.IsType<RowToken>(tokens[1]).Values);
        Assert.All(Assert.IsType<RowToken>(tokens[2]).Values, value => Assert.True(value.IsNull));
        Assert.Equal(2ul, Assert.IsType<DoneToken>(tokens[3]).RowsAffected);
        Assert.Throws<EncodeException>(() => BulkLoad.EncodeRow(writer, columns, [1]));
    }

    private static string CorpusRoot => Path.Combine(AppContext.BaseDirectory, "Corpus");

    private static ServerMessage SampleMessage => new(208, 1, 16, "Invalid object name 'x'.", "srv", "", 3);

    private static string[] Corpus(string target) => Directory.GetFiles(Path.Combine(CorpusRoot, target));

    private static byte[] SampleStream()
    {
        ColumnMetadata[] columns =
        [
            new("id", ValueEncoder.InferType(0)),
            new("name", ValueEncoder.InferType("x")),
            new("blob", new TypeInfo(DataType.Image, TypeLength.Long(int.MaxValue))),
        ];
        SqlValue[] first = [1, "a", new byte[] { 1, 2 }];
        SqlValue[] second = [SqlValue.Null, "b", SqlValue.Null];
        var writer = new WireWriter();
        writer.WriteBytes(EncodeAll(
        [
            new LoginAckToken(TdsVersion.V7_4, "ironsql", 16, 0, 1000),
            new EnvChangeToken.Text(EnvChangeToken.TextKind.Database, "tempdb", "master"),
            new EnvChangeToken.PacketSize(8000, 4096),
            new EnvChangeToken.SqlCollation(Collation.Default, null),
            new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Begin, 7),
            new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Commit, 7),
            new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Rollback, 8),
            new EnvChangeToken.ResetConnectionAck(),
            new EnvChangeToken.PromoteTransaction([1, 2, 3]),
            new EnvChangeToken.Routing("replica", 1444),
            new EnvChangeToken.Routing("replica", 1444, "db"),
            new FeatureExtAckToken([new FeatureAck(FeatureId.Utf8Support, [1])]),
            new FedAuthInfoToken("https://login.example.com/tenant", "https://database.example.com/"),
            new MessageToken(SampleMessage, IsError: true),
            new MessageToken(SampleMessage, IsError: false),
            new ColMetaDataToken(columns),
        ]));
        RowToken.Encode(writer, columns, first, nullBitmap: false);
        RowToken.Encode(writer, columns, second, nullBitmap: false);
        RowToken.Encode(writer, columns, second, nullBitmap: false);
        writer.WriteBytes(EncodeAll(
        [
            new DoneToken(DoneKind.InProcedure, DoneStatus.Count | DoneStatus.More, 0xC1, 3),
            new ReturnStatusToken(-6),
            new ReturnValueToken("@out", ValueEncoder.InferType(0L), -5L) { Ordinal = 1 },
            new SspiToken([9, 8, 7]),
            new SessionStateToken(4, true, [new SessionStateEntry(2, [1]), new SessionStateEntry(3, new byte[255])]),
            new DoneToken(DoneKind.Procedure),
        ]));
        return writer.ToArray();
    }

    private static byte[] EncodeAll(IEnumerable<Token> tokens)
    {
        var writer = new WireWriter();
        IReadOnlyList<ColumnMetadata> columns = [];
        foreach (var token in tokens)
        {
            switch (token)
            {
                case ColMetaDataToken metadata:
                    columns = metadata.Columns;
                    ColumnMetadata.EncodeAll(writer, columns);
                    break;
                case RowToken row:
                    RowToken.Encode(writer, columns, row.Values, nullBitmap: false);
                    break;
                case LoginAckToken t:
                    t.Encode(writer);
                    break;
                case EnvChangeToken t:
                    t.Encode(writer);
                    break;
                case FeatureExtAckToken t:
                    t.Encode(writer);
                    break;
                case FedAuthInfoToken t:
                    t.Encode(writer);
                    break;
                case MessageToken t:
                    t.Encode(writer);
                    break;
                case DoneToken t:
                    t.Encode(writer);
                    break;
                case ReturnStatusToken t:
                    t.Encode(writer);
                    break;
                case ReturnValueToken t:
                    t.Encode(writer);
                    break;
                case SspiToken t:
                    t.Encode(writer);
                    break;
                case SessionStateToken t:
                    t.Encode(writer);
                    break;
                default:
                    Assert.Fail($"{token} has no encoder");
                    break;
            }
        }

        return writer.ToArray();
    }

    private static List<Token> DecodeAll(byte[] bytes)
    {
        var decoder = new TokenDecoder(TdsVersion.V7_4);
        var reader = new TdsReader(bytes);
        var tokens = new List<Token>();
        while (!reader.IsEmpty)
        {
            tokens.Add(decoder.Decode(ref reader));
        }

        return tokens;
    }

    private static Exception? DecodeError(TokenDecoder decoder, ReadOnlySpan<byte> bytes)
    {
        try
        {
            var reader = new TdsReader(bytes);
            decoder.Decode(ref reader);
            return null;
        }
        catch (Exception e)
        {
            return e;
        }
    }

    /// <summary>A decoder with the same columns.</summary>
    private static TokenDecoder Clone(TokenDecoder decoder)
    {
        var clone = new TokenDecoder(decoder.Version);
        if (decoder.Columns is { } columns)
        {
            var writer = new WireWriter();
            ColumnMetadata.EncodeAll(writer, columns);
            var reader = new TdsReader(writer.WrittenSpan);
            clone.Decode(ref reader);
        }

        return clone;
    }
}
