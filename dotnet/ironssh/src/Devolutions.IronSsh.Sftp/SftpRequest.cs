using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// A request from the client, with the fields after its id. Paths are bytes in version 3: OpenSSH uses UTF-8, and
/// anything else is replaced when decoding.
/// </summary>
public abstract record SftpRequest
{
    private SftpRequest()
    {
    }

    public abstract byte PacketType { get; }

    /// <summary>Opens a file; <paramref name="Attributes"/> apply when it is created.</summary>
    public sealed record Open(string Path, SftpOpenFlags Flags, SftpAttributes Attributes) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Open;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Path);
            writer.WriteUInt32BigEndian((uint)Flags);
            Attributes.Write(writer);
        }
    }

    public sealed record Close(byte[] Handle) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Close;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Handle);
    }

    public sealed record Read(byte[] Handle, ulong Offset, uint Length) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Read;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshBytes(Handle);
            writer.WriteUInt64BigEndian(Offset);
            writer.WriteUInt32BigEndian(Length);
        }
    }

    public sealed record Write(byte[] Handle, ulong Offset, byte[] Data) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Write;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshBytes(Handle);
            writer.WriteUInt64BigEndian(Offset);
            writer.WriteSshBytes(Data);
        }
    }

    /// <summary>The attributes of a path, not following a final symbolic link.</summary>
    public sealed record Lstat(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Lstat;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    public sealed record Fstat(byte[] Handle) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Fstat;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Handle);
    }

    public sealed record Setstat(string Path, SftpAttributes Attributes) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Setstat;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Path);
            Attributes.Write(writer);
        }
    }

    public sealed record Fsetstat(byte[] Handle, SftpAttributes Attributes) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Fsetstat;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshBytes(Handle);
            Attributes.Write(writer);
        }
    }

    public sealed record Opendir(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Opendir;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>The next entries of an open directory.</summary>
    public sealed record Readdir(byte[] Handle) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Readdir;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Handle);
    }

    public sealed record Remove(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Remove;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    public sealed record Mkdir(string Path, SftpAttributes Attributes) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Mkdir;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Path);
            Attributes.Write(writer);
        }
    }

    public sealed record Rmdir(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Rmdir;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>The canonical absolute form of a path.</summary>
    public sealed record Realpath(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Realpath;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>The attributes of a path, following symbolic links.</summary>
    public sealed record Stat(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Stat;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>
    /// Renames; an existing <paramref name="To"/> is refused, unlike by <see cref="SftpExtendedRequest.PosixRename"/>.
    /// </summary>
    public sealed record Rename(string From, string To) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Rename;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(From);
            writer.WriteSshString(To);
        }
    }

    public sealed record Readlink(string Path) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Readlink;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>
    /// Creates a symbolic link. Encoded as OpenSSH does, which servers expect: <paramref name="Target"/> first, the
    /// reverse of the draft.
    /// </summary>
    public sealed record Symlink(string Link, string Target) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Symlink;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Target);
            writer.WriteSshString(Link);
        }
    }

    /// <summary>A request of an extension; <see cref="SftpExtendedRequest"/> has the known ones as typed
    /// fields.</summary>
    public sealed record Extended(string Name, byte[] Data) : SftpRequest
    {
        public override byte PacketType => SftpPacketType.Extended;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Name);
            writer.WriteBytes(Data);
        }
    }

    /// <summary>The whole packet: length, type, id and fields.</summary>
    public byte[] EncodePacket(uint id)
    {
        var writer = SftpPacket.Start(PacketType, id);
        WriteFields(writer);
        return SftpPacket.Finish(writer);
    }

    /// <summary>Decodes a packet without its length.</summary>
    public static (uint Id, SftpRequest Request) DecodePacket(ReadOnlySpan<byte> packet)
    {
        var reader = new WireReader(packet);
        var type = reader.ReadByte();
        var id = reader.ReadUInt32BigEndian();
        return (id, type switch
        {
            SftpPacketType.Open => new Open(
                reader.ReadSshText(),
                (SftpOpenFlags)reader.ReadUInt32BigEndian(),
                SftpAttributes.Read(ref reader)),
            SftpPacketType.Close => new Close(ReadHandle(ref reader)),
            SftpPacketType.Read => new Read(
                ReadHandle(ref reader),
                reader.ReadUInt64BigEndian(),
                reader.ReadUInt32BigEndian()),
            SftpPacketType.Write => new Write(
                ReadHandle(ref reader),
                reader.ReadUInt64BigEndian(),
                reader.ReadSshBytes().ToArray()),
            SftpPacketType.Lstat => new Lstat(reader.ReadSshText()),
            SftpPacketType.Fstat => new Fstat(ReadHandle(ref reader)),
            SftpPacketType.Setstat => new Setstat(reader.ReadSshText(), SftpAttributes.Read(ref reader)),
            SftpPacketType.Fsetstat => new Fsetstat(ReadHandle(ref reader), SftpAttributes.Read(ref reader)),
            SftpPacketType.Opendir => new Opendir(reader.ReadSshText()),
            SftpPacketType.Readdir => new Readdir(ReadHandle(ref reader)),
            SftpPacketType.Remove => new Remove(reader.ReadSshText()),
            SftpPacketType.Mkdir => new Mkdir(reader.ReadSshText(), SftpAttributes.Read(ref reader)),
            SftpPacketType.Rmdir => new Rmdir(reader.ReadSshText()),
            SftpPacketType.Realpath => new Realpath(reader.ReadSshText()),
            SftpPacketType.Stat => new Stat(reader.ReadSshText()),
            SftpPacketType.Rename => new Rename(reader.ReadSshText(), reader.ReadSshText()),
            SftpPacketType.Readlink => new Readlink(reader.ReadSshText()),
            SftpPacketType.Symlink => ReadSymlink(ref reader),
            SftpPacketType.Extended => new Extended(reader.ReadSshString(), reader.ReadToEnd().ToArray()),
            _ => throw new WireFormatException($"unknown SFTP request type {type}"),
        });
    }

    private protected abstract void WriteFields(WireWriter writer);

    private static byte[] ReadHandle(scoped ref WireReader reader) => reader.ReadSshBytes().ToArray();

    private static Symlink ReadSymlink(scoped ref WireReader reader)
    {
        var target = reader.ReadSshText();
        return new Symlink(reader.ReadSshText(), target);
    }
}
