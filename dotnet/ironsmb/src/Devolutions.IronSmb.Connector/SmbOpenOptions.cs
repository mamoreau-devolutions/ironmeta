using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>A lease to ask for: the opens of a file with the same key share it.</summary>
public readonly record struct LeaseRequest(Guid Key, LeaseState State)
{
    /// <summary>A lease with a new random key.</summary>
    public static LeaseRequest New(LeaseState state) => new(Guid.NewGuid(), state);
}

/// <summary>How to open a file, a directory or a named pipe.</summary>
public sealed record SmbOpenOptions
{
    /// <summary>The rights that reading a file takes: its data, attributes and extended attributes.</summary>
    public const AccessMask ReadAccess = AccessMask.FileReadData | AccessMask.FileReadEa | AccessMask.ReadControl;

    /// <summary>The rights that writing a file takes.</summary>
    public const AccessMask WriteAccess = AccessMask.FileWriteData
        | AccessMask.FileAppendData
        | AccessMask.FileWriteAttributes
        | AccessMask.FileWriteEa;

    private const AccessMask AttributesAccess = AccessMask.FileReadAttributes | AccessMask.Synchronize;

    /// <summary>Rights to ask for: only the attributes by default.</summary>
    public AccessMask Access { get; init; } = AttributesAccess;

    /// <summary>What other opens may do meanwhile: everything by default.</summary>
    public ShareAccess Share { get; init; } = ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete;

    /// <summary>What to do when the file exists, and when it does not: an existing file by default.</summary>
    public CreateDisposition Disposition { get; init; } = CreateDisposition.Open;

    public CreateOptions Options { get; init; }

    /// <summary>Attributes of a file that is created.</summary>
    public FileAttributes Attributes { get; init; }

    /// <summary>
    /// Oplock to ask for: <see cref="OplockLevel.Batch"/>, <see cref="OplockLevel.Exclusive"/> or
    /// <see cref="OplockLevel.LevelII"/>. The server may grant less.
    /// </summary>
    public OplockLevel Oplock { get; init; }

    /// <summary>
    /// Lease to ask for, which takes precedence over <see cref="Oplock"/> when the server supports leases (SMB 2.1 and
    /// later).
    /// </summary>
    public LeaseRequest? Lease { get; init; }

    /// <summary>
    /// Asks for a durable handle: one the server keeps for a while when the connection breaks, so that it can be
    /// reopened on a new connection ([MS-SMB2] 3.2.4.3.5). Servers only make durable the opens that hold a batch oplock
    /// or a lease with handle caching: ask for one too.
    /// </summary>
    public bool Durable { get; init; }

    /// <summary>
    /// Asks for a persistent handle ([MS-SMB2] 3.2.4.3.5): a durable handle that needs no oplock or lease, on a
    /// continuously available share of a server that grants them (SMB 3.x). Elsewhere it asks for a plain durable
    /// handle.
    /// </summary>
    public bool Persistent { get; init; }

    /// <summary>
    /// The lease this client holds on the parent directory (<c>ParentLeaseKey</c>, SMB 3.x): changes made through this
    /// open do not break it ([MS-SMB2] 3.2.4.3.8). Only sent with a lease request. The client fills it in on its own
    /// when an open of the parent directory on the same tree holds a lease.
    /// </summary>
    public Guid? ParentLeaseKey { get; init; }

    /// <summary>Opens an existing file to read it.</summary>
    public static SmbOpenOptions Read { get; } = Create(FileMode.Open, FileAccess.Read);

    /// <summary>Opens an existing directory to list or watch it.</summary>
    public static SmbOpenOptions ListDirectory { get; } = new()
    {
        Access = AttributesAccess | ReadAccess,
        Options = CreateOptions.DirectoryFile,
    };

    /// <summary>Opens a named pipe, to write to it and read from it.</summary>
    public static SmbOpenOptions Pipe { get; } = new() { Access = AttributesAccess | ReadAccess | WriteAccess };

    /// <summary>
    /// The options of <see cref="FileStream"/>. With <see cref="FileMode.Append"/>, the caller writes at the end.
    /// </summary>
    public static SmbOpenOptions Create(
        FileMode mode,
        FileAccess access,
        FileShare share = FileShare.ReadWrite | FileShare.Delete)
    {
        var rights = AttributesAccess;
        if ((access & FileAccess.Read) != 0)
        {
            rights |= ReadAccess;
        }

        if ((access & FileAccess.Write) != 0)
        {
            rights |= WriteAccess;
        }

        return new SmbOpenOptions
        {
            Access = rights,
            Share = (ShareAccess)(share & (FileShare.ReadWrite | FileShare.Delete)),
            Options = CreateOptions.NonDirectoryFile,
            Disposition = mode switch
            {
                FileMode.CreateNew => CreateDisposition.Create,
                FileMode.Create => CreateDisposition.OverwriteIf,
                FileMode.Open => CreateDisposition.Open,
                FileMode.OpenOrCreate or FileMode.Append => CreateDisposition.OpenIf,
                FileMode.Truncate => CreateDisposition.Overwrite,
                _ => throw new ArgumentOutOfRangeException(nameof(mode)),
            },
        };
    }
}

/// <summary>
/// Changes reported by one CHANGE_NOTIFY. With <paramref name="Overflow"/>, more changes happened than the server could
/// report: list the directory again to find out what changed.
/// </summary>
public sealed record DirectoryChanges(IReadOnlyList<FileNotifyInformation> Changes, bool Overflow);

/// <summary>Attributes, times and size of a file or directory.</summary>
public sealed record SmbMetadata
{
    public SmbMetadata(CreateResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        CreationTime = response.CreationTime;
        LastAccessTime = response.LastAccessTime;
        LastWriteTime = response.LastWriteTime;
        ChangeTime = response.ChangeTime;
        AllocationSize = response.AllocationSize;
        Length = response.EndOfFile;
        Attributes = response.FileAttributes;
    }

    public SmbMetadata(FileNetworkOpenInformation information)
    {
        ArgumentNullException.ThrowIfNull(information);
        CreationTime = information.CreationTime;
        LastAccessTime = information.LastAccessTime;
        LastWriteTime = information.LastWriteTime;
        ChangeTime = information.ChangeTime;
        AllocationSize = information.AllocationSize;
        Length = information.EndOfFile;
        Attributes = information.FileAttributes;
    }

    public FileTime CreationTime { get; }

    public FileTime LastAccessTime { get; }

    public FileTime LastWriteTime { get; }

    public FileTime ChangeTime { get; }

    public ulong AllocationSize { get; }

    /// <summary>Size in bytes.</summary>
    public ulong Length { get; }

    public FileAttributes Attributes { get; }

    public bool IsDirectory => (Attributes & FileAttributes.Directory) != 0;
}
