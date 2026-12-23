using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary>File attributes; each is optional.</summary>
public sealed record SftpAttributes
{
    /// <summary>No attribute at all.</summary>
    public static readonly SftpAttributes None = new();

    internal const uint TypeMask = 0xF000;
    internal const uint DirectoryType = 0x4000;
    internal const uint RegularType = 0x8000;
    internal const uint LinkType = 0xA000;

    private const uint HasSize = 0x01;
    private const uint HasOwner = 0x02;
    private const uint HasPermissions = 0x04;
    private const uint HasTimes = 0x08;
    private const uint HasExtended = 0x8000_0000;

    public ulong? Size { get; init; }

    /// <summary>The numeric user and group.</summary>
    public (uint UserId, uint GroupId)? Owner { get; init; }

    /// <summary>POSIX mode bits, file type included.</summary>
    public uint? Permissions { get; init; }

    /// <summary>Access and modification times, in seconds since the Unix epoch.</summary>
    public (uint Accessed, uint Modified)? Times { get; init; }

    public IReadOnlyList<(string Name, byte[] Data)> Extended { get; init; } = [];

    public bool IsDirectory => (Permissions & TypeMask) == DirectoryType;

    public bool IsRegularFile => (Permissions & TypeMask) == RegularType;

    public bool IsSymbolicLink => (Permissions & TypeMask) == LinkType;

    public void Write(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(
            (Size is null ? 0 : HasSize)
            | (Owner is null ? 0 : HasOwner)
            | (Permissions is null ? 0 : HasPermissions)
            | (Times is null ? 0 : HasTimes)
            | (Extended.Count == 0 ? 0 : HasExtended));
        if (Size is { } size)
        {
            writer.WriteUInt64BigEndian(size);
        }

        if (Owner is { } owner)
        {
            writer.WriteUInt32BigEndian(owner.UserId);
            writer.WriteUInt32BigEndian(owner.GroupId);
        }

        if (Permissions is { } permissions)
        {
            writer.WriteUInt32BigEndian(permissions);
        }

        if (Times is { } times)
        {
            writer.WriteUInt32BigEndian(times.Accessed);
            writer.WriteUInt32BigEndian(times.Modified);
        }

        if (Extended.Count != 0)
        {
            writer.WriteUInt32BigEndian((uint)Extended.Count);
            foreach (var (name, data) in Extended)
            {
                writer.WriteSshString(name);
                writer.WriteSshBytes(data);
            }
        }
    }

    public static SftpAttributes Read(scoped ref WireReader reader)
    {
        var flags = reader.ReadUInt32BigEndian();
        return new SftpAttributes
        {
            Size = (flags & HasSize) != 0 ? reader.ReadUInt64BigEndian() : null,
            Owner = (flags & HasOwner) != 0 ? (reader.ReadUInt32BigEndian(), reader.ReadUInt32BigEndian()) : null,
            Permissions = (flags & HasPermissions) != 0 ? reader.ReadUInt32BigEndian() : null,
            Times = (flags & HasTimes) != 0 ? (reader.ReadUInt32BigEndian(), reader.ReadUInt32BigEndian()) : null,
            Extended = (flags & HasExtended) != 0 ? ReadExtended(ref reader) : [],
        };
    }

    private static List<(string Name, byte[] Data)> ReadExtended(scoped ref WireReader reader)
    {
        // The count is not trusted with an allocation: each entry takes bytes, which run out.
        var extended = new List<(string, byte[])>();
        for (var count = reader.ReadUInt32BigEndian(); count > 0; count--)
        {
            extended.Add((reader.ReadSshString(), reader.ReadSshBytes().ToArray()));
        }

        return extended;
    }
}

/// <summary>A file of a directory, or a path.</summary>
/// <param name="FileName">
/// The name, or the path in the answers to <c>realpath</c> and <c>readlink</c>: see <see cref="SftpPath"/> about what is not UTF-8.
/// </param>
/// <param name="LongName">A line in the style of <c>ls -l</c>, for display only.</param>
/// <param name="Attributes">The attributes of the file.</param>
public sealed record SftpName(string FileName, string LongName, SftpAttributes Attributes)
{
    /// <summary>The name to show: <see cref="SftpPath.ToDisplay"/> of <see cref="FileName"/>.</summary>
    public string DisplayName => SftpPath.ToDisplay(FileName);
}
