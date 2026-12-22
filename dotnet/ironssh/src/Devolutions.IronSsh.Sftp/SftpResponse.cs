using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary>A response from the server, with the fields after its id.</summary>
public abstract record SftpResponse
{
    private SftpResponse()
    {
    }

    public abstract byte PacketType { get; }

    /// <summary>The outcome of a request that returns nothing, or an error. Servers may omit the texts.</summary>
    public sealed record Status(SftpStatus Code, string Message = "", string LanguageTag = "") : SftpResponse
    {
        public override byte PacketType => SftpPacketType.Status;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteUInt32BigEndian((uint)Code);
            writer.WriteSshString(Message);
            writer.WriteSshString(LanguageTag);
        }
    }

    /// <summary>An open file or directory.</summary>
    public sealed record Handle(byte[] Value) : SftpResponse
    {
        public override byte PacketType => SftpPacketType.Handle;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Value);
    }

    /// <summary>What a read returned.</summary>
    public sealed record Data(byte[] Bytes) : SftpResponse
    {
        public override byte PacketType => SftpPacketType.Data;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Bytes);
    }

    /// <summary>Entries of a directory, or one path.</summary>
    public sealed record Name(IReadOnlyList<SftpName> Entries) : SftpResponse
    {
        public override byte PacketType => SftpPacketType.Name;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteUInt32BigEndian((uint)Entries.Count);
            foreach (var entry in Entries)
            {
                writer.WriteSshString(entry.FileName);
                writer.WriteSshString(entry.LongName);
                entry.Attributes.Write(writer);
            }
        }
    }

    public sealed record Attributes(SftpAttributes Value) : SftpResponse
    {
        public override byte PacketType => SftpPacketType.Attributes;

        private protected override void WriteFields(WireWriter writer) => Value.Write(writer);
    }

    /// <summary>The answer to an extension, such as <see cref="SftpStatVfs"/> or <see cref="SftpLimits"/>.</summary>
    public sealed record ExtendedReply(byte[] Content) : SftpResponse
    {
        public override byte PacketType => SftpPacketType.ExtendedReply;

        private protected override void WriteFields(WireWriter writer) => writer.WriteBytes(Content);
    }

    /// <summary>The whole packet: length, type, id and fields.</summary>
    public byte[] EncodePacket(uint id)
    {
        var writer = SftpPacket.Start(PacketType, id);
        WriteFields(writer);
        return SftpPacket.Finish(writer);
    }

    /// <summary>Decodes a packet without its length.</summary>
    public static (uint Id, SftpResponse Response) DecodePacket(ReadOnlySpan<byte> packet)
    {
        var reader = new WireReader(packet);
        var type = reader.ReadByte();
        var id = reader.ReadUInt32BigEndian();
        return (id, type switch
        {
            SftpPacketType.Status => new Status(
                (SftpStatus)reader.ReadUInt32BigEndian(),
                reader.IsEmpty ? string.Empty : reader.ReadSshText(),
                reader.IsEmpty ? string.Empty : reader.ReadSshString()),
            SftpPacketType.Handle => new Handle(reader.ReadSshBytes().ToArray()),
            SftpPacketType.Data => new Data(reader.ReadSshBytes().ToArray()),
            SftpPacketType.Name => new Name(ReadEntries(ref reader)),
            SftpPacketType.Attributes => new Attributes(SftpAttributes.Read(ref reader)),
            SftpPacketType.ExtendedReply => new ExtendedReply(reader.ReadToEnd().ToArray()),
            _ => throw new WireFormatException($"unknown SFTP response type {type}"),
        });
    }

    private protected abstract void WriteFields(WireWriter writer);

    private static List<SftpName> ReadEntries(scoped ref WireReader reader)
    {
        // The count is not trusted with an allocation: each entry takes bytes, which run out.
        var entries = new List<SftpName>();
        for (var count = reader.ReadUInt32BigEndian(); count > 0; count--)
        {
            entries.Add(new SftpName(reader.ReadSshText(), reader.ReadSshText(), SftpAttributes.Read(ref reader)));
        }

        return entries;
    }
}
