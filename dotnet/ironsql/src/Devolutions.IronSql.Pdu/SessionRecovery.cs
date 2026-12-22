using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>
/// The state of a session, in the SESSIONRECOVERY feature of LOGIN7 ([MS-TDS] 2.2.6.4). In the second set, the current
/// state, a value that is null (or not among the states) is as in the first, the initial state.
/// </summary>
public sealed record SessionRecoveryData
{
    private const string Name = "SessionRecoveryData";

    public string? Database { get; init; }

    public Collation? Collation { get; init; }

    public string? Language { get; init; }

    public IReadOnlyList<SessionStateEntry> States { get; init; } = [];

    public static SessionRecoveryData Decode(ref TdsReader reader)
    {
        var body = reader.Split(reader.ReadUInt32());
        var database = body.ReadBVarChar();
        var collationSize = body.ReadByte();
        Collation? collation = collationSize switch
        {
            0 => null,
            Pdu.Collation.Size => Pdu.Collation.Decode(ref body),
            _ => throw new WireFormatException($"{Name}: a collation of {collationSize} bytes"),
        };
        var language = body.ReadBVarChar();
        return new SessionRecoveryData
        {
            Database = database.Length > 0 ? database : null,
            Collation = collation,
            Language = language.Length > 0 ? language : null,
            States = SessionStateEntry.DecodeSet(ref body),
        };
    }

    public void Encode(WireWriter writer)
    {
        var start = writer.Length;
        writer.WriteUInt32LittleEndian(0);
        writer.WriteBVarChar(Database ?? "", Name);
        writer.WriteBVarByte(Collation?.ToBytes(), Name);
        writer.WriteBVarChar(Language ?? "", Name);
        SessionStateEntry.EncodeSet(writer, States);
        writer.Patch32(start, writer.Length - start - 4);
    }
}

/// <summary>The data of the SESSIONRECOVERY feature: the state of the session at first, and what it became.</summary>
public sealed record SessionRecoveryFeature(SessionRecoveryData Initial, SessionRecoveryData Current)
{
    public static SessionRecoveryFeature Decode(ReadOnlySpan<byte> data)
    {
        var reader = new TdsReader(data);
        return new SessionRecoveryFeature(
            SessionRecoveryData.Decode(ref reader),
            SessionRecoveryData.Decode(ref reader));
    }

    public byte[] Encode()
    {
        var writer = new WireWriter();
        Initial.Encode(writer);
        Current.Encode(writer);
        return writer.ToArray();
    }
}
