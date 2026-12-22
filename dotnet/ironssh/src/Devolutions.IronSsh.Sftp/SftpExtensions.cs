using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary>The names of OpenSSH's SFTP extensions (section 4 of its <c>PROTOCOL</c> file).</summary>
public static class SftpExtensions
{
    public const string PosixRename = "posix-rename@openssh.com";
    public const string Statvfs = "statvfs@openssh.com";
    public const string Fstatvfs = "fstatvfs@openssh.com";
    public const string Hardlink = "hardlink@openssh.com";
    public const string Fsync = "fsync@openssh.com";
    public const string Lsetstat = "lsetstat@openssh.com";
    public const string Limits = "limits@openssh.com";
    public const string ExpandPath = "expand-path@openssh.com";
    public const string CopyData = "copy-data";
    public const string HomeDirectory = "home-directory";

    /// <summary>The extensions <see cref="SftpServer"/> can serve, in the order it announces them.</summary>
    public static IReadOnlyList<string> All { get; } = Array.AsReadOnly<string>(
    [
        PosixRename, Hardlink, Fsync, Limits, Lsetstat, ExpandPath, CopyData, Statvfs, Fstatvfs, HomeDirectory,
    ]);
}

/// <summary>A request of an extension, as typed fields.</summary>
public abstract record SftpExtendedRequest
{
    private SftpExtendedRequest()
    {
    }

    /// <summary>The name of the extension.</summary>
    public abstract string ExtensionName { get; }

    /// <summary>Renames, replacing <paramref name="To"/> if it exists (status reply).</summary>
    public sealed record PosixRename(string From, string To) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.PosixRename;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(From);
            writer.WriteSshString(To);
        }
    }

    /// <summary>Statistics of the file system holding <paramref name="Path"/> (<see cref="SftpStatVfs"/>
    /// reply).</summary>
    public sealed record Statvfs(string Path) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Statvfs;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>The same for an open file.</summary>
    public sealed record Fstatvfs(byte[] Handle) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Fstatvfs;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Handle);
    }

    /// <summary>
    /// Creates the hard link <paramref name="New"/> to <paramref name="Existing"/> (status reply).
    /// </summary>
    public sealed record Hardlink(string Existing, string New) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Hardlink;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Existing);
            writer.WriteSshString(New);
        }
    }

    /// <summary>Flushes an open file to storage (status reply).</summary>
    public sealed record Fsync(byte[] Handle) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Fsync;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Handle);
    }

    /// <summary>
    /// <see cref="SftpRequest.Setstat"/> that does not follow a final symbolic link (status reply).
    /// </summary>
    public sealed record Lsetstat(string Path, SftpAttributes Attributes) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Lsetstat;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshString(Path);
            Attributes.Write(writer);
        }
    }

    /// <summary>The server's limits (<see cref="SftpLimits"/> reply).</summary>
    public sealed record Limits : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.Limits;

        private protected override void WriteFields(WireWriter writer)
        {
        }
    }

    /// <summary>
    /// <see cref="SftpRequest.Realpath"/> that also expands <c>~</c> and <c>~user</c> (name reply).
    /// </summary>
    public sealed record ExpandPath(string Path) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.ExpandPath;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Path);
    }

    /// <summary>
    /// Copies <paramref name="Length"/> bytes (0: to the end) from an open file to another, on the server (status
    /// reply).
    /// </summary>
    public sealed record CopyData(byte[] From, ulong FromOffset, ulong Length, byte[] To, ulong ToOffset)
        : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.CopyData;

        private protected override void WriteFields(WireWriter writer)
        {
            writer.WriteSshBytes(From);
            writer.WriteUInt64BigEndian(FromOffset);
            writer.WriteUInt64BigEndian(Length);
            writer.WriteSshBytes(To);
            writer.WriteUInt64BigEndian(ToOffset);
        }
    }

    /// <summary>The home directory of <paramref name="User"/> (name reply).</summary>
    public sealed record HomeDirectory(string User) : SftpExtendedRequest
    {
        public override string ExtensionName => SftpExtensions.HomeDirectory;

        private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(User);
    }

    /// <summary>The request to send.</summary>
    public SftpRequest.Extended ToRequest()
    {
        var writer = new WireWriter();
        WriteFields(writer);
        return new SftpRequest.Extended(ExtensionName, writer.ToArray());
    }

    /// <summary>Decodes a request; null for an unknown extension.</summary>
    public static SftpExtendedRequest? FromRequest(SftpRequest.Extended request)
    {
        var reader = new WireReader(request.Data);
        return request.Name switch
        {
            SftpExtensions.PosixRename => new PosixRename(reader.ReadSshText(), reader.ReadSshText()),
            SftpExtensions.Statvfs => new Statvfs(reader.ReadSshText()),
            SftpExtensions.Fstatvfs => new Fstatvfs(reader.ReadSshBytes().ToArray()),
            SftpExtensions.Hardlink => new Hardlink(reader.ReadSshText(), reader.ReadSshText()),
            SftpExtensions.Fsync => new Fsync(reader.ReadSshBytes().ToArray()),
            SftpExtensions.Lsetstat => new Lsetstat(reader.ReadSshText(), SftpAttributes.Read(ref reader)),
            SftpExtensions.Limits => new Limits(),
            SftpExtensions.ExpandPath => new ExpandPath(reader.ReadSshText()),
            SftpExtensions.CopyData => new CopyData(
                reader.ReadSshBytes().ToArray(),
                reader.ReadUInt64BigEndian(),
                reader.ReadUInt64BigEndian(),
                reader.ReadSshBytes().ToArray(),
                reader.ReadUInt64BigEndian()),
            SftpExtensions.HomeDirectory => new HomeDirectory(reader.ReadSshText()),
            _ => null,
        };
    }

    private protected abstract void WriteFields(WireWriter writer);
}

/// <summary>The answer to <c>statvfs@openssh.com</c>, as <c>statvfs(3)</c> gives it.</summary>
public readonly record struct SftpStatVfs
{
    public ulong BlockSize { get; init; }

    /// <summary>The fundamental block size, the unit of the block counts.</summary>
    public ulong FragmentSize { get; init; }

    public ulong Blocks { get; init; }

    public ulong BlocksFree { get; init; }

    /// <summary>The blocks free for unprivileged users.</summary>
    public ulong BlocksAvailable { get; init; }

    public ulong Files { get; init; }

    public ulong FilesFree { get; init; }

    public ulong FilesAvailable { get; init; }

    public ulong FileSystemId { get; init; }

    /// <summary><c>ST_RDONLY</c> (1) and <c>ST_NOSUID</c> (2).</summary>
    public ulong Flags { get; init; }

    public ulong MaxNameLength { get; init; }

    /// <summary>The bytes available to unprivileged users.</summary>
    public ulong AvailableBytes => SaturatingMultiply(BlocksAvailable, FragmentSize);

    public ulong TotalBytes => SaturatingMultiply(Blocks, FragmentSize);

    /// <summary>Decodes the content of the extended reply.</summary>
    public static SftpStatVfs Decode(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        return new SftpStatVfs
        {
            BlockSize = reader.ReadUInt64BigEndian(),
            FragmentSize = reader.ReadUInt64BigEndian(),
            Blocks = reader.ReadUInt64BigEndian(),
            BlocksFree = reader.ReadUInt64BigEndian(),
            BlocksAvailable = reader.ReadUInt64BigEndian(),
            Files = reader.ReadUInt64BigEndian(),
            FilesFree = reader.ReadUInt64BigEndian(),
            FilesAvailable = reader.ReadUInt64BigEndian(),
            FileSystemId = reader.ReadUInt64BigEndian(),
            Flags = reader.ReadUInt64BigEndian(),
            MaxNameLength = reader.ReadUInt64BigEndian(),
        };
    }

    public byte[] Encode()
    {
        var writer = new WireWriter();
        foreach (var value in (ReadOnlySpan<ulong>)
            [
                BlockSize, FragmentSize, Blocks, BlocksFree, BlocksAvailable, Files, FilesFree, FilesAvailable,
                FileSystemId, Flags, MaxNameLength,
            ])
        {
            writer.WriteUInt64BigEndian(value);
        }

        return writer.ToArray();
    }

    private static ulong SaturatingMultiply(ulong a, ulong b) =>
        Math.BigMul(a, b, out var low) == 0 ? low : ulong.MaxValue;
}

/// <summary>The answer to <c>limits@openssh.com</c>; 0 means no limit, or unknown.</summary>
public readonly record struct SftpLimits(
    ulong MaxPacketLength,
    ulong MaxReadLength,
    ulong MaxWriteLength,
    ulong MaxOpenHandles)
{
    /// <summary>Decodes the content of the extended reply.</summary>
    public static SftpLimits Decode(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        return new SftpLimits(
            reader.ReadUInt64BigEndian(),
            reader.ReadUInt64BigEndian(),
            reader.ReadUInt64BigEndian(),
            reader.ReadUInt64BigEndian());
    }

    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteUInt64BigEndian(MaxPacketLength);
        writer.WriteUInt64BigEndian(MaxReadLength);
        writer.WriteUInt64BigEndian(MaxWriteLength);
        writer.WriteUInt64BigEndian(MaxOpenHandles);
        return writer.ToArray();
    }
}
