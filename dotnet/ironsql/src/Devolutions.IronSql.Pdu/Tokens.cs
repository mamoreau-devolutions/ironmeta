using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The identifiers of the tokens of a server's response ([MS-TDS] 2.2.7).</summary>
public static class TokenType
{
    public const byte AltMetaData = 0x88;
    public const byte AltRow = 0xD3;
    public const byte ColInfo = 0xA5;
    public const byte ColMetaData = 0x81;
    public const byte DataClassification = 0xA3;
    public const byte Done = 0xFD;
    public const byte DoneInProc = 0xFF;
    public const byte DoneProc = 0xFE;
    public const byte EnvChange = 0xE3;
    public const byte Error = 0xAA;
    public const byte FeatureExtAck = 0xAE;
    public const byte FedAuthInfo = 0xEE;
    public const byte Info = 0xAB;
    public const byte LoginAck = 0xAD;
    public const byte NbcRow = 0xD2;
    public const byte Offset = 0x78;
    public const byte Order = 0xA9;
    public const byte ReturnStatus = 0x79;
    public const byte ReturnValue = 0xAC;
    public const byte Row = 0xD1;
    public const byte SessionState = 0xE4;
    public const byte Sspi = 0xED;
    public const byte TabName = 0xA4;
}

/// <summary>A token of a server's response.</summary>
public abstract record Token;

/// <summary>The columns of a new result set.</summary>
public sealed record ColMetaDataToken(IReadOnlyList<ColumnMetadata> Columns) : Token;

/// <summary>A row (ROW or NBCROW): one value for each column of the current result set.</summary>
public sealed record RowToken(SqlValue[] Values) : Token
{
    /// <summary>
    /// Writes a row; as NBCROW, where a bitmap says which values are NULL, when <paramref name="nullBitmap"/> is set.
    /// </summary>
    public static void Encode(
        WireWriter writer,
        IReadOnlyList<ColumnMetadata> columns,
        ReadOnlySpan<SqlValue> values,
        bool nullBitmap)
    {
        if (values.Length != columns.Count)
        {
            throw EncodeException.Field("ROW", "ColumnData", $"{values.Length} values for {columns.Count} columns");
        }

        writer.WriteByte(nullBitmap ? TokenType.NbcRow : TokenType.Row);
        if (nullBitmap)
        {
            var start = writer.Length;
            writer.WriteZeros((columns.Count + 7) / 8);
            var bitmap = writer.Patch(start, writer.Length - start);
            for (var i = 0; i < values.Length; i++)
            {
                if (values[i].IsNull)
                {
                    bitmap[i / 8] |= (byte)(1 << (i % 8));
                }
            }
        }

        for (var i = 0; i < values.Length; i++)
        {
            if (!nullBitmap || !values[i].IsNull)
            {
                ValueEncoder.Encode(writer, columns[i].Type, values[i], inRow: true);
            }
        }
    }
}

/// <summary>The <c>Status</c> bits of DONE tokens.</summary>
[Flags]
public enum DoneStatus : ushort
{
    /// <summary>The last result of the request.</summary>
    Final = 0,

    /// <summary>More results follow.</summary>
    More = 0x0001,

    /// <summary>The statement failed.</summary>
    Error = 0x0002,

    /// <summary>A transaction is in progress.</summary>
    InTransaction = 0x0004,

    /// <summary>The row count is valid.</summary>
    Count = 0x0010,

    /// <summary>Acknowledges an ATTENTION.</summary>
    Attention = 0x0020,

    /// <summary>A severe error: the results of the request are to be discarded.</summary>
    ServerError = 0x0100,
}

/// <summary>What a <see cref="DoneToken"/> ends.</summary>
public enum DoneKind : byte
{
    /// <summary>A statement of a batch (DONE).</summary>
    Statement = TokenType.Done,

    /// <summary>A stored procedure (DONEPROC).</summary>
    Procedure = TokenType.DoneProc,

    /// <summary>A statement in a stored procedure (DONEINPROC).</summary>
    InProcedure = TokenType.DoneInProc,
}

/// <summary>DONE, DONEPROC or DONEINPROC ([MS-TDS] 2.2.7.6 to 2.2.7.8).</summary>
public sealed record DoneToken(DoneKind Kind, DoneStatus Status = DoneStatus.Final, ushort Command = 0, ulong RowCount = 0)
    : Token
{
    /// <summary>Whether no result follows in the response.</summary>
    public bool IsFinal => (Status & DoneStatus.More) == 0;

    public bool HasError => (Status & (DoneStatus.Error | DoneStatus.ServerError)) != 0;

    /// <summary>The number of rows affected, when the server gives it.</summary>
    public ulong? RowsAffected => (Status & DoneStatus.Count) != 0 ? RowCount : null;

    public void Encode(WireWriter writer)
    {
        writer.WriteByte((byte)Kind);
        writer.WriteUInt16LittleEndian((ushort)Status);
        writer.WriteUInt16LittleEndian(Command);
        writer.WriteUInt64LittleEndian(RowCount);
    }

    internal static DoneToken Decode(ref TdsReader reader, DoneKind kind, bool wide) => new(
        kind,
        (DoneStatus)reader.ReadUInt16(),
        reader.ReadUInt16(),
        wide ? reader.ReadUInt64() : reader.ReadUInt32());
}

/// <summary>An error or an informational message of the server.</summary>
/// <param name="Class">The severity: up to 10 is informational, 20 and more ends the connection.</param>
public sealed record ServerMessage(
    int Number,
    byte State,
    byte Class,
    string Message,
    string Server = "",
    string Procedure = "",
    uint Line = 0)
{
    /// <summary>Whether the server ends the connection.</summary>
    public bool IsFatal => Class >= 20;

    public override string ToString()
    {
        var server = Server.Length > 0 ? $", Server {Server}" : "";
        var procedure = Procedure.Length > 0 ? $", Procedure {Procedure}" : "";
        return $"Msg {Number}, Level {Class}, State {State}{server}{procedure}, Line {Line}: {Message}";
    }
}

/// <summary>ERROR or INFO ([MS-TDS] 2.2.7.10, 2.2.7.13).</summary>
public sealed record MessageToken(ServerMessage Message, bool IsError) : Token
{
    private const string Name = "ERROR";

    /// <summary>Writes the token, as TDS 7.2 and later have it.</summary>
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(IsError ? TokenType.Error : TokenType.Info);
        var start = writer.Length;
        writer.WriteUInt16LittleEndian(0);
        writer.WriteInt32LittleEndian(Message.Number);
        writer.WriteByte(Message.State);
        writer.WriteByte(Message.Class);
        writer.WriteUsVarChar(Message.Message, Name);
        writer.WriteBVarChar(Message.Server, Name);
        writer.WriteBVarChar(Message.Procedure, Name);
        writer.WriteUInt32LittleEndian(Message.Line);
        writer.PatchLength16(start, Name);
    }

    internal static MessageToken Decode(ref TdsReader reader, bool isError, bool wide)
    {
        var body = reader.Split((int)reader.ReadUInt16());
        return new MessageToken(
            new ServerMessage(
                body.ReadInt32(),
                body.ReadByte(),
                body.ReadByte(),
                body.ReadUsVarChar(),
                body.ReadBVarChar(),
                body.ReadBVarChar(),
                wide ? body.ReadUInt32() : body.ReadUInt16()),
            isError);
    }
}

/// <summary>LOGINACK ([MS-TDS] 2.2.7.14): the login succeeded.</summary>
/// <param name="Interface">0 for SQL_DFLT, 1 for SQL_TSQL.</param>
public sealed record LoginAckToken(
    TdsVersion TdsVersion,
    string ProgramName,
    byte Major,
    byte Minor,
    ushort Build,
    byte Interface = 1) : Token
{
    private const string Name = "LOGINACK";

    public string ServerVersion => $"{Major}.{Minor}.{Build}";

    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.LoginAck);
        var start = writer.Length;
        writer.WriteUInt16LittleEndian(0);
        writer.WriteByte(Interface);
        writer.WriteUInt32BigEndian(TdsVersion.Value);
        writer.WriteBVarChar(ProgramName, Name);
        writer.WriteByte(Major);
        writer.WriteByte(Minor);
        writer.WriteUInt16BigEndian(Build);
        writer.PatchLength16(start, Name);
    }

    internal static LoginAckToken Decode(ref TdsReader reader)
    {
        var body = reader.Split((int)reader.ReadUInt16());
        var type = body.ReadByte();
        return new LoginAckToken(
            new TdsVersion(body.ReadUInt32BigEndian()),
            body.ReadBVarChar(),
            body.ReadByte(),
            body.ReadByte(),
            body.ReadUInt16BigEndian(),
            type);
    }
}

/// <summary>A feature the server acknowledges: an identifier of <see cref="FeatureId"/> and its data.</summary>
public sealed record FeatureAck(byte Id, byte[] Data);

/// <summary>FEATUREEXTACK ([MS-TDS] 2.2.7.11).</summary>
public sealed record FeatureExtAckToken(IReadOnlyList<FeatureAck> Features) : Token
{
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.FeatureExtAck);
        foreach (var feature in Features)
        {
            writer.WriteByte(feature.Id);
            writer.WriteLVarByte(feature.Data);
        }

        writer.WriteByte(FeatureId.Terminator);
    }

    internal static FeatureExtAckToken Decode(ref TdsReader reader)
    {
        var features = new List<FeatureAck>();
        while (reader.ReadByte() is not FeatureId.Terminator and var id)
        {
            features.Add(new FeatureAck(id, reader.ReadLVarByte().ToArray()));
        }

        return new FeatureExtAckToken(features);
    }
}

/// <summary>FEDAUTHINFO ([MS-TDS] 2.2.7.12): where to get an access token, and for what.</summary>
public sealed record FedAuthInfoToken(string? StsUrl, string? Spn) : Token
{
    private const string Name = "FEDAUTHINFO";
    private const byte InfoStsUrl = 1;
    private const byte InfoSpn = 2;

    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.FedAuthInfo);
        var start = writer.Length;
        writer.WriteUInt32LittleEndian(0);

        (byte Id, string? Value)[] options = [(InfoStsUrl, StsUrl), (InfoSpn, Spn)];
        var count = options.Count(option => option.Value is not null);
        writer.WriteUInt32LittleEndian((uint)count);

        // The offsets start at the count.
        var offset = 4 + (9 * count);
        foreach (var (id, value) in options)
        {
            if (value is not null)
            {
                writer.WriteByte(id);
                writer.WriteUInt32LittleEndian((uint)value.Length * 2);
                writer.WriteUInt32LittleEndian((uint)offset);
                offset += value.Length * 2;
            }
        }

        foreach (var (_, value) in options)
        {
            writer.WriteUtf16(value);
        }

        writer.Patch32(start, writer.Length - start - 4);
    }

    internal static FedAuthInfoToken Decode(ref TdsReader reader)
    {
        var body = reader.ReadLVarByte();
        var headers = new TdsReader(body).Split(body.Length);
        string? stsUrl = null;
        string? spn = null;
        for (var count = headers.ReadUInt32(); count > 0; count--)
        {
            var id = headers.ReadByte();
            long length = headers.ReadUInt32();
            long offset = headers.ReadUInt32();
            if (offset + length > body.Length)
            {
                throw new WireFormatException($"{Name}: data out of bounds");
            }

            // Each could name all of the body: only as many are decoded as there are values to give.
            var data = body.Slice((int)offset, (int)length);
            switch (id)
            {
                case InfoStsUrl when stsUrl is null:
                    stsUrl = TdsStrings.DecodeUtf16(data);
                    break;
                case InfoSpn when spn is null:
                    spn = TdsStrings.DecodeUtf16(data);
                    break;
                case InfoStsUrl or InfoSpn:
                    throw new WireFormatException($"{Name}: the option {id} comes twice");
            }
        }

        return new FedAuthInfoToken(stsUrl, spn);
    }
}

/// <summary>ORDER ([MS-TDS] 2.2.7.16): the ordinals, from 1, of the columns the result is sorted by.</summary>
public sealed record OrderToken(ushort[] Columns) : Token
{
    internal static OrderToken Decode(ref TdsReader reader)
    {
        int length = reader.ReadUInt16();
        var body = reader.Split(length);
        var columns = new ushort[(length + 1) / 2];
        for (var i = 0; i < columns.Length; i++)
        {
            columns[i] = body.ReadUInt16();
        }

        return new OrderToken(columns);
    }
}

/// <summary>RETURNSTATUS ([MS-TDS] 2.2.7.17): what a stored procedure returned.</summary>
public sealed record ReturnStatusToken(int Value) : Token
{
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.ReturnStatus);
        writer.WriteInt32LittleEndian(Value);
    }
}

/// <summary>The <c>Status</c> of a RETURNVALUE.</summary>
public enum ReturnValueStatus : byte
{
    OutputParameter = 1,
    FunctionResult = 2,
}

/// <summary>RETURNVALUE ([MS-TDS] 2.2.7.18): an output parameter, or the result of a function.</summary>
public sealed record ReturnValueToken(string Name, TypeInfo Type, SqlValue Value) : Token
{
    private const string TokenName = "RETURNVALUE";

    public ushort Ordinal { get; init; }

    public ReturnValueStatus Status { get; init; } = ReturnValueStatus.OutputParameter;

    public uint UserType { get; init; }

    public ColumnFlags Flags { get; init; } = ColumnFlags.Nullable;

    /// <summary>How the value is encrypted: <see cref="Value"/> is then the ciphertext.</summary>
    public CryptoMetadata? Crypto { get; init; }

    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.ReturnValue);
        writer.WriteUInt16LittleEndian(Ordinal);
        writer.WriteBVarChar(Name, TokenName);
        writer.WriteByte((byte)Status);
        writer.WriteUInt32LittleEndian(UserType);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        Type.Encode(writer);
        Crypto?.Encode(writer, withOrdinal: false);
        ValueEncoder.Encode(writer, Type, Value, inRow: false);
    }

    internal static ReturnValueToken Decode(ref TdsReader reader, bool wide)
    {
        var ordinal = reader.ReadUInt16();
        var name = reader.ReadBVarChar();
        var status = (ReturnValueStatus)reader.ReadByte();
        var userType = wide ? reader.ReadUInt32() : reader.ReadUInt16();
        var flags = (ColumnFlags)reader.ReadUInt16();
        var type = TypeInfo.Decode(ref reader);
        var crypto = (flags & ColumnFlags.Encrypted) != 0 ? CryptoMetadata.Decode(ref reader, keys: null) : null;
        return new ReturnValueToken(name, type, ValueDecoder.Decode(ref reader, type, textPointer: false))
        {
            Ordinal = ordinal,
            Status = status,
            UserType = userType,
            Flags = flags,
            Crypto = crypto,
        };
    }
}

/// <summary>SSPI ([MS-TDS] 2.2.7.22): a token of integrated authentication.</summary>
public sealed record SspiToken(byte[] Data) : Token
{
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.Sspi);
        writer.WriteUsVarByte(Data, "SSPI");
    }
}

/// <summary>TABNAME ([MS-TDS] 2.2.7.23): the tables of a browse-mode result, each a name in parts.</summary>
public sealed record TabNameToken(IReadOnlyList<string[]> Tables) : Token
{
    internal static TabNameToken Decode(ref TdsReader reader)
    {
        var body = reader.Split((int)reader.ReadUInt16());
        var tables = new List<string[]>();
        while (!body.IsEmpty)
        {
            tables.Add(ColumnMetadata.ReadTableName(ref body));
        }

        return new TabNameToken(tables);
    }
}

/// <summary>The origin of a column of a browse-mode result.</summary>
/// <param name="Status">0x04 for an expression, 0x08 for a key, 0x10 when hidden, 0x20 with another name.</param>
public sealed record ColumnOrigin(byte Column, byte Table, byte Status, string? BaseName);

/// <summary>COLINFO ([MS-TDS] 2.2.7.3).</summary>
public sealed record ColInfoToken(IReadOnlyList<ColumnOrigin> Columns) : Token
{
    private const byte DifferentName = 0x20;

    internal static ColInfoToken Decode(ref TdsReader reader)
    {
        var body = reader.Split((int)reader.ReadUInt16());
        var columns = new List<ColumnOrigin>();
        while (!body.IsEmpty)
        {
            var column = body.ReadByte();
            var table = body.ReadByte();
            var status = body.ReadByte();
            var name = (status & DifferentName) != 0 ? body.ReadBVarChar() : null;
            columns.Add(new ColumnOrigin(column, table, status, name));
        }

        return new ColInfoToken(columns);
    }
}

/// <summary>A part of the state of a session.</summary>
public sealed record SessionStateEntry(byte Id, byte[] Value)
{
    private const byte LongLength = 0xFF;

    /// <summary>Reads a <c>SessionStateDataSet</c>, such as the acknowledgement of session recovery.</summary>
    public static List<SessionStateEntry> DecodeSet(ReadOnlySpan<byte> data)
    {
        var reader = new TdsReader(data);
        return DecodeSet(ref reader);
    }

    internal static List<SessionStateEntry> DecodeSet(ref TdsReader reader)
    {
        var entries = new List<SessionStateEntry>();
        while (!reader.IsEmpty)
        {
            var id = reader.ReadByte();
            uint length = reader.ReadByte();
            if (length == LongLength)
            {
                length = reader.ReadUInt32();
            }

            entries.Add(new SessionStateEntry(id, reader.ReadBytes(length).ToArray()));
        }

        return entries;
    }

    internal static void EncodeSet(WireWriter writer, IEnumerable<SessionStateEntry> entries)
    {
        foreach (var entry in entries)
        {
            writer.WriteByte(entry.Id);
            if (entry.Value.Length < LongLength)
            {
                writer.WriteByte((byte)entry.Value.Length);
                writer.WriteBytes(entry.Value);
            }
            else
            {
                writer.WriteByte(LongLength);
                writer.WriteLVarByte(entry.Value);
            }
        }
    }
}

/// <summary>SESSIONSTATE ([MS-TDS] 2.2.7.21): what to send back to recover the session of a dead connection.</summary>
public sealed record SessionStateToken(
    uint Sequence,
    bool IsRecoverable,
    IReadOnlyList<SessionStateEntry> Entries) : Token
{
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.SessionState);
        var start = writer.Length;
        writer.WriteUInt32LittleEndian(0);
        writer.WriteUInt32LittleEndian(Sequence);
        writer.WriteByte(IsRecoverable ? (byte)1 : (byte)0);
        SessionStateEntry.EncodeSet(writer, Entries);
        writer.Patch32(start, writer.Length - start - 4);
    }

    internal static SessionStateToken Decode(ref TdsReader reader)
    {
        var body = reader.Split(reader.ReadUInt32());
        return new SessionStateToken(
            body.ReadUInt32(),
            (body.ReadByte() & 1) != 0,
            SessionStateEntry.DecodeSet(ref body));
    }
}

/// <summary>A sensitivity label or information type.</summary>
public sealed record SensitivityLabel(string Name, string Id);

/// <summary>The classification of a column: indexes in the lists of its token, and a rank.</summary>
public sealed record SensitivityProperty(ushort? Label, ushort? InformationType, int? Rank);

/// <summary>DATACLASSIFICATION ([MS-TDS] 2.2.7.5): how sensitive the columns of a result are.</summary>
/// <param name="Rank">The rank of the whole result, from version 2 on.</param>
/// <param name="Columns">For each column, its properties.</param>
public sealed record DataClassificationToken(
    IReadOnlyList<SensitivityLabel> Labels,
    IReadOnlyList<SensitivityLabel> InformationTypes,
    int? Rank,
    IReadOnlyList<SensitivityProperty[]> Columns) : Token
{
    internal static DataClassificationToken Decode(ref TdsReader reader, byte version)
    {
        var labels = ReadLabels(ref reader);
        var types = ReadLabels(ref reader);
        int? rank = version >= 2 ? reader.ReadInt32() : null;
        var columns = new SensitivityProperty[reader.ReadUInt16()][];
        for (var i = 0; i < columns.Length; i++)
        {
            // The counts are only what the peer says: nothing is allocated for them.
            var properties = new List<SensitivityProperty>();
            for (int count = reader.ReadUInt16(); count > 0; count--)
            {
                properties.Add(new SensitivityProperty(
                    ReadIndex(ref reader),
                    ReadIndex(ref reader),
                    version >= 2 ? reader.ReadInt32() : null));
            }

            columns[i] = [.. properties];
        }

        return new DataClassificationToken(labels, types, rank, columns);
    }

    private static SensitivityLabel[] ReadLabels(ref TdsReader reader)
    {
        var labels = new SensitivityLabel[reader.ReadUInt16()];
        for (var i = 0; i < labels.Length; i++)
        {
            labels[i] = new SensitivityLabel(reader.ReadBVarChar(), reader.ReadBVarChar());
        }

        return labels;
    }

    private static ushort? ReadIndex(ref TdsReader reader) =>
        reader.ReadUInt16() is not ushort.MaxValue and var index ? index : null;
}
