namespace Devolutions.IronSmb.Pdu;

/// <summary>File, directory and generic access rights ([MS-SMB2] 2.2.13.1).</summary>
[Flags]
public enum AccessMask : uint
{
    None = 0,
    FileReadData = 0x0000_0001,
    FileWriteData = 0x0000_0002,
    FileAppendData = 0x0000_0004,
    FileReadEa = 0x0000_0008,
    FileWriteEa = 0x0000_0010,
    FileExecute = 0x0000_0020,
    FileDeleteChild = 0x0000_0040,
    FileReadAttributes = 0x0000_0080,
    FileWriteAttributes = 0x0000_0100,
    Delete = 0x0001_0000,
    ReadControl = 0x0002_0000,
    WriteDac = 0x0004_0000,
    WriteOwner = 0x0008_0000,
    Synchronize = 0x0010_0000,
    AccessSystemSecurity = 0x0100_0000,
    MaximumAllowed = 0x0200_0000,
    GenericAll = 0x1000_0000,
    GenericExecute = 0x2000_0000,
    GenericWrite = 0x4000_0000,
    GenericRead = 0x8000_0000,

    /// <summary><c>FILE_LIST_DIRECTORY</c> (same bit as <c>FILE_READ_DATA</c>).</summary>
    FileListDirectory = 0x0000_0001,

    /// <summary><c>FILE_ADD_FILE</c> (same bit as <c>FILE_WRITE_DATA</c>).</summary>
    FileAddFile = 0x0000_0002,

    /// <summary><c>FILE_ADD_SUBDIRECTORY</c> (same bit as <c>FILE_APPEND_DATA</c>).</summary>
    FileAddSubdirectory = 0x0000_0004,

    /// <summary><c>FILE_TRAVERSE</c> (same bit as <c>FILE_EXECUTE</c>).</summary>
    FileTraverse = 0x0000_0020,

    /// <summary>Rights implied by <c>FILE_GENERIC_READ</c>.</summary>
    FileGenericRead = 0x0012_0089,

    /// <summary>Rights implied by <c>FILE_GENERIC_WRITE</c>.</summary>
    FileGenericWrite = 0x0012_0116,

    /// <summary>Rights implied by <c>FILE_ALL_ACCESS</c>.</summary>
    FileAllAccess = 0x001F_01FF,
}

/// <summary>Sharing mode of an open.</summary>
[Flags]
public enum ShareAccess : uint
{
    None = 0,
    Read = 0x0000_0001,
    Write = 0x0000_0002,
    Delete = 0x0000_0004,
}

/// <summary>Options of a CREATE request ([MS-SMB2] 2.2.13).</summary>
[Flags]
public enum CreateOptions : uint
{
    None = 0,
    DirectoryFile = 0x0000_0001,
    WriteThrough = 0x0000_0002,
    SequentialOnly = 0x0000_0004,
    NoIntermediateBuffering = 0x0000_0008,
    SynchronousIoAlert = 0x0000_0010,
    SynchronousIoNonalert = 0x0000_0020,
    NonDirectoryFile = 0x0000_0040,
    CompleteIfOplocked = 0x0000_0100,
    NoEaKnowledge = 0x0000_0200,
    RandomAccess = 0x0000_0800,
    DeleteOnClose = 0x0000_1000,
    OpenByFileId = 0x0000_2000,
    OpenForBackupIntent = 0x0000_4000,
    NoCompression = 0x0000_8000,
    OpenRemoteInstance = 0x0000_0400,
    OpenRequiringOplock = 0x0001_0000,
    DisallowExclusive = 0x0002_0000,
    ReserveOpfilter = 0x0010_0000,
    OpenReparsePoint = 0x0020_0000,
    OpenNoRecall = 0x0040_0000,
    OpenForFreeSpaceQuery = 0x0080_0000,
}

/// <summary>What to do when the file exists or not.</summary>
public enum CreateDisposition : uint
{
    /// <summary>Replace if it exists, create otherwise.</summary>
    Supersede = 0,

    /// <summary>Open if it exists, fail otherwise.</summary>
    Open = 1,

    /// <summary>Fail if it exists, create otherwise.</summary>
    Create = 2,

    /// <summary>Open if it exists, create otherwise.</summary>
    OpenIf = 3,

    /// <summary>Overwrite if it exists, fail otherwise.</summary>
    Overwrite = 4,

    /// <summary>Overwrite if it exists, create otherwise.</summary>
    OverwriteIf = 5,
}

/// <summary>Outcome of a CREATE.</summary>
public enum CreateAction : uint
{
    Superseded = 0,
    Opened = 1,
    Created = 2,
    Overwritten = 3,
}

/// <summary>Impersonation level of a CREATE.</summary>
public enum ImpersonationLevel : uint
{
    Anonymous = 0,
    Identification = 1,
    Impersonation = 2,
    Delegate = 3,
}

/// <summary>Oplock level.</summary>
public enum OplockLevel : byte
{
    None = 0x00,
    LevelII = 0x01,
    Exclusive = 0x08,
    Batch = 0x09,
    Lease = 0xFF,
}

/// <summary>The kind of information of QUERY_INFO and SET_INFO.</summary>
public enum InfoType : byte
{
    File = 0x01,
    Filesystem = 0x02,
    Security = 0x03,
    Quota = 0x04,
}

/// <summary>
/// Parts of a security descriptor, in the <c>AdditionalInformation</c> of QUERY_INFO and SET_INFO ([MS-SMB2] 2.2.37).
/// </summary>
[Flags]
public enum SecurityInformation : uint
{
    None = 0,
    Owner = 0x0000_0001,
    Group = 0x0000_0002,

    /// <summary>The access control list.</summary>
    Dacl = 0x0000_0004,

    /// <summary>The audit list, which takes <see cref="AccessMask.AccessSystemSecurity"/>.</summary>
    Sacl = 0x0000_0008,

    /// <summary>The integrity label.</summary>
    Label = 0x0000_0010,
    Attribute = 0x0000_0020,
    Scope = 0x0000_0040,
    Backup = 0x0001_0000,
}

/// <summary>File information classes ([MS-FSCC] 2.4).</summary>
public enum FileInformationClass : byte
{
    Directory = 1,
    FullDirectory = 2,
    BothDirectory = 3,
    Basic = 4,
    Standard = 5,
    Internal = 6,
    Ea = 7,
    Access = 8,
    Name = 9,
    Rename = 10,
    Names = 12,
    Disposition = 13,
    Position = 14,
    Mode = 16,
    Alignment = 17,
    All = 18,
    Allocation = 19,
    EndOfFile = 20,
    Stream = 22,
    NetworkOpen = 34,
    AttributeTag = 35,
    IdBothDirectory = 37,
    IdFullDirectory = 38,
    DispositionEx = 64,
}

/// <summary>File system information classes ([MS-FSCC] 2.5).</summary>
public enum FsInformationClass : byte
{
    Volume = 1,
    Size = 3,
    Device = 4,
    Attribute = 5,
    FullSize = 7,
    SectorSize = 11,
}

/// <summary><c>Action</c> of a <see cref="FileNotifyInformation"/>.</summary>
public enum FileAction : uint
{
    Added = 1,
    Removed = 2,
    Modified = 3,
    RenamedOldName = 4,
    RenamedNewName = 5,
}
