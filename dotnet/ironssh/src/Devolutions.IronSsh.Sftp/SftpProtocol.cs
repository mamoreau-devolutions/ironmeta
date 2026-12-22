namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// The SSH File Transfer Protocol, version 3 (draft-ietf-secsh-filexfer-02), the version OpenSSH speaks.
/// </summary>
public static class SftpProtocol
{
    public const uint Version = 3;

    /// <summary>
    /// The longest packet <see cref="SftpPacketReader"/> accepts: OpenSSH's limit (256 KiB) with room for its headers.
    /// </summary>
    public const int MaxPacketLength = (256 * 1024) + 1024;

    /// <summary>
    /// A read length that servers are known to honor in full (OpenSSH caps reads at 255 KiB, others at 32 KiB).
    /// </summary>
    public const int DefaultReadLength = 32 * 1024;
}

/// <summary>Packet types.</summary>
public static class SftpPacketType
{
    public const byte Init = 1;
    public const byte Version = 2;
    public const byte Open = 3;
    public const byte Close = 4;
    public const byte Read = 5;
    public const byte Write = 6;
    public const byte Lstat = 7;
    public const byte Fstat = 8;
    public const byte Setstat = 9;
    public const byte Fsetstat = 10;
    public const byte Opendir = 11;
    public const byte Readdir = 12;
    public const byte Remove = 13;
    public const byte Mkdir = 14;
    public const byte Rmdir = 15;
    public const byte Realpath = 16;
    public const byte Stat = 17;
    public const byte Rename = 18;
    public const byte Readlink = 19;
    public const byte Symlink = 20;
    public const byte Status = 101;
    public const byte Handle = 102;
    public const byte Data = 103;
    public const byte Name = 104;
    public const byte Attributes = 105;
    public const byte Extended = 200;
    public const byte ExtendedReply = 201;
}

/// <summary>The <c>SSH_FXF_*</c> flags of <see cref="SftpRequest.Open"/>.</summary>
[Flags]
public enum SftpOpenFlags : uint
{
    None = 0,
    Read = 0x01,
    Write = 0x02,
    Append = 0x04,
    Create = 0x08,
    Truncate = 0x10,

    /// <summary>With <see cref="Create"/>, fails when the file exists.</summary>
    Exclusive = 0x20,
}
