using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>Transaction isolation levels (<c>ISOLATION_LEVEL</c>).</summary>
public enum TdsIsolationLevel : byte
{
    /// <summary>Keeps the current level.</summary>
    Unchanged = 0,
    ReadUncommitted = 1,
    ReadCommitted = 2,
    RepeatableRead = 3,
    Serializable = 4,
    Snapshot = 5,
}

/// <summary>A transaction to start right after a commit or a rollback.</summary>
public sealed record BeginAfter(TdsIsolationLevel IsolationLevel, string Name);

/// <summary>What a transaction manager request asks for.</summary>
public abstract record TmRequest
{
    private TmRequest(ushort type) => Type = type;

    public ushort Type { get; }

    public sealed record GetDtcAddress() : TmRequest(0);

    public sealed record Propagate(byte[] Token) : TmRequest(1);

    public sealed record Begin(TdsIsolationLevel IsolationLevel, string Name) : TmRequest(5);

    public sealed record Promote() : TmRequest(6);

    public sealed record Commit(string Name, BeginAfter? BeginAfter = null) : TmRequest(7);

    public sealed record Rollback(string Name, BeginAfter? BeginAfter = null) : TmRequest(8);

    public sealed record Save(string Name) : TmRequest(9);
}

/// <summary>A TransMgrReq message ([MS-TDS] 2.2.6.9).</summary>
public sealed record TransactionManagerRequest(AllHeaders Headers, TmRequest Request)
{
    private const string Name = "TransMgrReq";

    public static TransactionManagerRequest Decode(ReadOnlySpan<byte> message)
    {
        var reader = new TdsReader(message);
        var headers = AllHeaders.Decode(ref reader);
        var type = reader.ReadUInt16();
        TmRequest request;
        switch (type)
        {
            case 0:
                reader.ReadUsVarByte();
                request = new TmRequest.GetDtcAddress();
                break;
            case 1:
                request = new TmRequest.Propagate(reader.ReadUsVarByte().ToArray());
                break;
            case 5:
                request = new TmRequest.Begin(ReadIsolation(ref reader), ReadName(ref reader));
                break;
            case 6:
                request = new TmRequest.Promote();
                break;
            case 7:
                request = new TmRequest.Commit(ReadName(ref reader), ReadBeginAfter(ref reader));
                break;
            case 8:
                request = new TmRequest.Rollback(ReadName(ref reader), ReadBeginAfter(ref reader));
                break;
            case 9:
                request = new TmRequest.Save(ReadName(ref reader));
                break;
            default:
                throw new WireFormatException($"{Name}: unknown request {type}");
        }

        return new TransactionManagerRequest(headers, request);
    }

    public byte[] Encode()
    {
        var writer = new WireWriter(64);
        Headers.Encode(writer);
        writer.WriteUInt16LittleEndian(Request.Type);
        switch (Request)
        {
            case TmRequest.GetDtcAddress:
                writer.WriteUInt16LittleEndian(0);
                break;
            case TmRequest.Propagate propagate:
                writer.WriteUsVarByte(propagate.Token, Name);
                break;
            case TmRequest.Begin begin:
                writer.WriteByte((byte)begin.IsolationLevel);
                WriteName(writer, begin.Name);
                break;
            case TmRequest.Commit commit:
                WriteEnd(writer, commit.Name, commit.BeginAfter);
                break;
            case TmRequest.Rollback rollback:
                WriteEnd(writer, rollback.Name, rollback.BeginAfter);
                break;
            case TmRequest.Save save:
                WriteName(writer, save.Name);
                break;
        }

        return writer.ToArray();
    }

    private static string ReadName(ref TdsReader reader) => TdsStrings.DecodeUtf16(reader.ReadBVarByte());

    private static TdsIsolationLevel ReadIsolation(ref TdsReader reader)
    {
        var level = (TdsIsolationLevel)reader.ReadByte();
        return Enum.IsDefined(level)
            ? level
            : throw new WireFormatException($"{Name}: unknown isolation level {(byte)level}");
    }

    private static BeginAfter? ReadBeginAfter(ref TdsReader reader) =>
        (reader.ReadByte() & 0x01) != 0 ? new BeginAfter(ReadIsolation(ref reader), ReadName(ref reader)) : null;

    /// <summary>A name, counted in bytes.</summary>
    private static void WriteName(WireWriter writer, string name) =>
        writer.WriteBVarByte(TdsStrings.Utf16Bytes(name), Name);

    private static void WriteEnd(WireWriter writer, string name, BeginAfter? beginAfter)
    {
        WriteName(writer, name);
        if (beginAfter is null)
        {
            writer.WriteByte(0);
            return;
        }

        writer.WriteByte(1);
        writer.WriteByte((byte)beginAfter.IsolationLevel);
        WriteName(writer, beginAfter.Name);
    }
}
