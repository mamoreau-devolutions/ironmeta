using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The system procedures that have a number.</summary>
public enum ProcId : ushort
{
    SpCursor = 1,
    SpCursorOpen = 2,
    SpCursorPrepare = 3,
    SpCursorExecute = 4,
    SpCursorPrepExec = 5,
    SpCursorUnprepare = 6,
    SpCursorFetch = 7,
    SpCursorOption = 8,
    SpCursorClose = 9,
    SpExecuteSql = 10,
    SpPrepare = 11,
    SpExecute = 12,
    SpPrepExec = 13,
    SpPrepExecRpc = 14,
    SpUnprepare = 15,
}

/// <summary>The options of a call.</summary>
[Flags]
public enum RpcOptions : ushort
{
    None = 0,
    WithRecompile = 0x0001,
    NoMetadata = 0x0002,
    ReuseMetadata = 0x0004,
}

/// <summary>The status of a parameter.</summary>
[Flags]
public enum ParamStatus : byte
{
    None = 0,

    /// <summary>An output parameter.</summary>
    ByRef = 0x01,

    /// <summary>The procedure is to use its default value.</summary>
    Default = 0x02,
    Encrypted = 0x08,
}

/// <summary>What a parameter holds.</summary>
public abstract record ParamValue
{
    private ParamValue()
    {
    }

    /// <summary>A value, sent as <paramref name="Type"/>.</summary>
    public sealed record Scalar(SqlValue Value, TypeInfo Type) : ParamValue
    {
        /// <summary>A value sent as the type <see cref="ValueEncoder.InferType"/> gives it.</summary>
        public Scalar(SqlValue value)
            : this(value, ValueEncoder.InferType(value))
        {
        }
    }

    public sealed record Table(TableValuedParameter Value) : ParamValue;

    /// <summary>
    /// A value encrypted by the client (Always Encrypted); a null <paramref name="Ciphertext"/> is NULL, which is not
    /// encrypted.
    /// </summary>
    public sealed record Encrypted(byte[]? Ciphertext, ParamCipherInfo Cipher) : ParamValue;
}

/// <summary>A parameter of a call.</summary>
/// <param name="Name">With its <c>@</c>, or empty for a positional parameter.</param>
public sealed record RpcParam(string Name, ParamValue Value, ParamStatus Status = ParamStatus.None)
{
    public RpcParam(string name, SqlValue value, ParamStatus status = ParamStatus.None)
        : this(name, new ParamValue.Scalar(value), status)
    {
    }
}

/// <summary>A call of a procedure, by number or by name (<c>RPCReqBatch</c>).</summary>
public sealed record RpcCall
{
    public RpcCall(ProcId id, params RpcParam[] parameters)
    {
        Id = id;
        Parameters = [.. parameters];
    }

    public RpcCall(string name, params RpcParam[] parameters)
    {
        Name = name;
        Parameters = [.. parameters];
    }

    /// <summary>The number of the procedure; null when it is called by name.</summary>
    public ProcId? Id { get; }

    /// <summary>The name of the procedure; null when it is called by number.</summary>
    public string? Name { get; }

    public RpcOptions Options { get; init; }

    /// <summary>Followed by <c>NoExecFlag</c>: the server answers the call with an error instead of running it.</summary>
    public bool IsSkipped { get; set; }

    public List<RpcParam> Parameters { get; }

    /// <summary>
    /// A call of <c>sp_executesql</c>, with parameters named <c>@P1</c>, <c>@P2</c>... in the statement.
    /// </summary>
    public static RpcCall ExecuteSql(string sql, params SqlValue[] values)
    {
        var parameters = values
            .Select((value, i) => new RpcParam($"@P{i + 1}", value))
            .ToArray();
        return new RpcCall(
            ProcId.SpExecuteSql,
            [new RpcParam("", sql), new RpcParam("", Declare(parameters)), .. parameters]);
    }

    /// <summary>The declaration of parameters in the form <c>@P1 int, @P2 nvarchar(4000)</c>.</summary>
    public static string Declare(IEnumerable<RpcParam> parameters) =>
        string.Join(", ", parameters.Select(parameter =>
        {
            var type = parameter.Value switch
            {
                ParamValue.Scalar scalar => scalar.Type.SqlTypeName(),
                ParamValue.Encrypted encrypted => encrypted.Cipher.BaseType.SqlTypeName(),
                ParamValue.Table table => $"{QualifiedName(table.Value)} READONLY",
                _ => throw new InvalidOperationException(),
            };
            var output = (parameter.Status & ParamStatus.ByRef) != 0 ? " OUTPUT" : "";
            return $"{parameter.Name} {type}{output}";
        }));

    private static string QualifiedName(TableValuedParameter table) =>
        string.Join(
            '.',
            new[] { table.DatabaseName, table.Schema, table.TypeName }
                .SkipWhile(part => part.Length == 0)
                .Select(part => part.Length == 0 ? "" : $"[{part.Replace("]", "]]", StringComparison.Ordinal)}]"));
}

/// <summary>An RPC message ([MS-TDS] 2.2.6.6): one call, or several.</summary>
public sealed record RpcRequest(AllHeaders Headers, IReadOnlyList<RpcCall> Calls)
{
    private const string Name = "RPCRequest";
    private const ushort ByNumber = 0xFFFF;
    private const byte BatchFlag = 0xFF;
    private const byte NoExecFlag = 0xFE;

    /// <summary>The most parameters that SQL Server takes in a call.</summary>
    private const int MaxParameters = 2100;

    public static RpcRequest Decode(ReadOnlySpan<byte> message)
    {
        var reader = new TdsReader(message);
        var headers = AllHeaders.Decode(ref reader);
        long emptyCells = reader.Remaining + (4L << 20);
        var calls = new List<RpcCall> { DecodeCall(ref reader, ref emptyCells) };
        while (!reader.IsEmpty)
        {
            calls[^1].IsSkipped = reader.ReadByte() == NoExecFlag;

            // The server ignores a separator after the last call.
            if (!reader.IsEmpty)
            {
                calls.Add(DecodeCall(ref reader, ref emptyCells));
            }
        }

        return new RpcRequest(headers, calls);
    }

    public byte[] Encode()
    {
        var writer = new WireWriter(512);
        Headers.Encode(writer);
        for (var i = 0; i < Calls.Count; i++)
        {
            EncodeCall(writer, Calls[i]);
            if (Calls[i].IsSkipped)
            {
                writer.WriteByte(NoExecFlag);
            }
            else if (i < Calls.Count - 1)
            {
                writer.WriteByte(BatchFlag);
            }
        }

        return writer.ToArray();
    }

    private static RpcCall DecodeCall(ref TdsReader reader, ref long emptyCells)
    {
        int nameLength = reader.ReadUInt16();
        ProcId id = default;
        var name = "";
        if (nameLength == ByNumber)
        {
            id = (ProcId)reader.ReadUInt16();
            if (!Enum.IsDefined(id))
            {
                throw new WireFormatException($"{Name}: unknown procedure {(ushort)id}");
            }
        }
        else
        {
            name = reader.ReadUtf16(nameLength);
        }

        var options = (RpcOptions)reader.ReadUInt16();
        var call = nameLength == ByNumber
            ? new RpcCall(id) { Options = options }
            : new RpcCall(name) { Options = options };
        while (!reader.IsEmpty && reader.PeekByte() is not (BatchFlag or NoExecFlag))
        {
            if (call.Parameters.Count == MaxParameters)
            {
                throw new WireFormatException($"{Name}: more than {MaxParameters} parameters");
            }

            call.Parameters.Add(DecodeParameter(ref reader, ref emptyCells));
        }

        return call;
    }

    private static RpcParam DecodeParameter(ref TdsReader reader, ref long emptyCells)
    {
        var name = reader.ReadBVarChar();
        var status = (ParamStatus)reader.ReadByte();
        if ((status & ParamStatus.Encrypted) == 0 && reader.PeekByte() == (byte)DataType.Tvp)
        {
            var table = TableValuedParameter.Decode(ref reader, ref emptyCells);
            return new RpcParam(name, new ParamValue.Table(table), status);
        }

        var type = TypeInfo.DecodeParameter(ref reader);
        var value = ValueDecoder.Decode(ref reader, type, textPointer: false);
        if ((status & ParamStatus.Encrypted) == 0)
        {
            return new RpcParam(name, new ParamValue.Scalar(value, type), status);
        }

        if (value.Kind is not (SqlValueKind.Binary or SqlValueKind.Null))
        {
            throw new WireFormatException($"{Name}: an encrypted value is not binary");
        }

        return new RpcParam(
            name,
            new ParamValue.Encrypted(value.IsNull ? null : value.AsBinary(), ParamCipherInfo.Decode(ref reader)),
            status);
    }

    private static void EncodeCall(WireWriter writer, RpcCall call)
    {
        if (call.Id is { } id)
        {
            writer.WriteUInt16LittleEndian(ByNumber);
            writer.WriteUInt16LittleEndian((ushort)id);
        }
        else
        {
            writer.WriteUsVarChar(call.Name!, Name);
        }

        writer.WriteUInt16LittleEndian((ushort)call.Options);
        foreach (var parameter in call.Parameters)
        {
            writer.WriteBVarChar(parameter.Name, Name);
            var encrypted = parameter.Value is ParamValue.Encrypted ? ParamStatus.Encrypted : ParamStatus.None;
            writer.WriteByte((byte)(parameter.Status | encrypted));
            switch (parameter.Value)
            {
                case ParamValue.Scalar scalar:
                    scalar.Type.EncodeParameter(writer);
                    ValueEncoder.Encode(writer, scalar.Type, scalar.Value, inRow: false);
                    break;
                case ParamValue.Table table:
                    table.Value.Encode(writer);
                    break;
                case ParamValue.Encrypted value:
                    var type = ParamCipherInfo.CiphertextType;
                    type.Encode(writer);
                    ValueEncoder.Encode(writer, type, value.Ciphertext, inRow: false);
                    value.Cipher.Encode(writer);
                    break;
            }
        }
    }
}
