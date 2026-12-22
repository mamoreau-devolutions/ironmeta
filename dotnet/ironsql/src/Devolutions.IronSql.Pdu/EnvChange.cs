using System.Buffers.Binary;
using System.Globalization;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>ENVCHANGE ([MS-TDS] 2.2.7.9): something changed in the session.</summary>
public abstract record EnvChangeToken : Token
{
    private const string Name = "ENVCHANGE";

    private EnvChangeToken()
    {
    }

    /// <summary>What changed among the values that are strings: the <c>Type</c> field.</summary>
    public enum TextKind : byte
    {
        Database = 1,
        Language = 2,
        CharacterSet = 3,
        UnicodeSortLocale = 5,
        UnicodeSortFlags = 6,

        /// <summary>The failover partner of a mirrored database.</summary>
        MirroringPartner = 13,
        UserInstance = 19,
    }

    /// <summary>What happened to a transaction: the <c>Type</c> field.</summary>
    public enum TransactionKind : byte
    {
        Begin = 8,
        Commit = 9,
        Rollback = 10,
        EnlistDtc = 11,
        Defect = 12,

        /// <summary>The transaction was ended by another session, or by its coordinator.</summary>
        Ended = 17,
    }

    public sealed record Text(TextKind Kind, string New, string Old = "") : EnvChangeToken;

    public sealed record PacketSize(uint New, uint Old) : EnvChangeToken;

    public sealed record SqlCollation(Collation? New, Collation? Old) : EnvChangeToken;

    public sealed record Transaction(TransactionKind Kind, ulong Descriptor) : EnvChangeToken;

    /// <summary>The token of a transaction promoted to a distributed one.</summary>
    public sealed record PromoteTransaction(byte[] DtcToken) : EnvChangeToken;

    public sealed record TransactionManagerAddress(byte[] Address) : EnvChangeToken;

    /// <summary>The connection was reset, as the request asked.</summary>
    public sealed record ResetConnectionAck : EnvChangeToken;

    /// <summary>The client must log in to another server.</summary>
    /// <param name="Database">The database to open there (enhanced routing).</param>
    public sealed record Routing(string Host, ushort Port, string? Database = null) : EnvChangeToken;

    public sealed record Unknown(byte Type, byte[] Data) : EnvChangeToken;

    public void Encode(WireWriter writer)
    {
        writer.WriteByte(TokenType.EnvChange);
        var start = writer.Length;
        writer.WriteUInt16LittleEndian(0);
        switch (this)
        {
            case Text text:
                WriteStrings(writer, (byte)text.Kind, text.New, text.Old);
                break;
            case PacketSize size:
                WriteStrings(
                    writer,
                    4,
                    size.New.ToString(CultureInfo.InvariantCulture),
                    size.Old.ToString(CultureInfo.InvariantCulture));
                break;
            case SqlCollation collation:
                WriteBytes(writer, 7, collation.New?.ToBytes() ?? [], collation.Old?.ToBytes() ?? []);
                break;
            case Transaction transaction:
                var descriptor = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(descriptor, transaction.Descriptor);
                if (transaction.Kind is TransactionKind.Begin or TransactionKind.Defect)
                {
                    WriteBytes(writer, (byte)transaction.Kind, descriptor, []);
                }
                else
                {
                    WriteBytes(writer, (byte)transaction.Kind, [], descriptor);
                }

                break;
            case PromoteTransaction promote:
                // LENGTH only counts the type; a value with a 32-bit length and an empty old value follow.
                writer.WriteByte(15);
                writer.PatchLength16(start, Name);
                writer.WriteLVarByte(promote.DtcToken);
                writer.WriteByte(0);
                return;
            case TransactionManagerAddress address:
                WriteBytes(writer, 16, address.Address, []);
                break;
            case ResetConnectionAck:
                WriteBytes(writer, 18, [], []);
                break;
            case Routing routing:
                writer.WriteByte(routing.Database is null ? (byte)20 : (byte)21);
                var valueStart = writer.Length;
                writer.WriteUInt16LittleEndian(0);
                writer.WriteByte(0); // Protocol: TCP
                writer.WriteUInt16LittleEndian(routing.Port);
                writer.WriteUsVarChar(routing.Host, Name);
                if (routing.Database is { } database)
                {
                    writer.WriteUsVarChar(database, Name);
                }

                writer.PatchLength16(valueStart, Name);
                writer.WriteUInt16LittleEndian(0); // OldValue
                break;
            case Unknown unknown:
                writer.WriteByte(unknown.Type);
                writer.WriteBytes(unknown.Data);
                break;
        }

        writer.PatchLength16(start, Name);
    }

    internal static EnvChangeToken Decode(ref TdsReader reader)
    {
        int length = reader.ReadUInt16();
        if (reader.PeekByte() == 15)
        {
            reader.Skip(1);
            var token = reader.ReadLVarByte().ToArray();
            reader.Skip(Math.Max(length - 1, 1)); // The empty old value.
            return new PromoteTransaction(token);
        }

        var body = reader.Split(length);
        var type = body.ReadByte();
        switch (type)
        {
            case 1 or 2 or 3:
                return new Text((TextKind)type, body.ReadBVarChar(), body.ReadBVarChar());
            case 4:
                return new PacketSize(ParseNumber(body.ReadBVarChar()), ParseNumber(body.ReadBVarChar()));
            case 5 or 6 or 13 or 19:
                return new Text((TextKind)type, body.ReadBVarChar());
            case 7:
                return new SqlCollation(ReadCollation(ref body), ReadCollation(ref body));
            case 8 or 12:
                return new Transaction((TransactionKind)type, ReadDescriptor(ref body));
            case 9 or 10 or 11 or 17:
                body.ReadBVarByte();
                return new Transaction((TransactionKind)type, ReadDescriptor(ref body));
            case 16:
                return new TransactionManagerAddress(body.ReadBVarByte().ToArray());
            case 18:
                return new ResetConnectionAck();
            case 20 or 21:
                var value = body.Split((int)body.ReadUInt16());
                value.ReadByte(); // Protocol
                var port = value.ReadUInt16();
                return new Routing(value.ReadUsVarChar(), port, type == 21 ? value.ReadUsVarChar() : null);
            default:
                return new Unknown(type, body.RemainingSpan.ToArray());
        }
    }

    private static uint ParseNumber(string text) =>
        uint.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? number : 0;

    private static Collation? ReadCollation(ref TdsReader body)
    {
        var bytes = body.ReadBVarByte();
        if (bytes.Length != Collation.Size)
        {
            return null;
        }

        var reader = new TdsReader(bytes);
        return Collation.Decode(ref reader);
    }

    private static ulong ReadDescriptor(ref TdsReader body)
    {
        var bytes = body.ReadBVarByte();
        Span<byte> descriptor = stackalloc byte[8];
        descriptor.Clear();
        bytes[..Math.Min(bytes.Length, 8)].CopyTo(descriptor);
        return BinaryPrimitives.ReadUInt64LittleEndian(descriptor);
    }

    private static void WriteStrings(WireWriter writer, byte type, string newValue, string oldValue)
    {
        writer.WriteByte(type);
        writer.WriteBVarChar(newValue, Name);
        writer.WriteBVarChar(oldValue, Name);
    }

    private static void WriteBytes(WireWriter writer, byte type, byte[] newValue, byte[] oldValue)
    {
        writer.WriteByte(type);
        writer.WriteBVarByte(newValue, Name);
        writer.WriteBVarByte(oldValue, Name);
    }
}
