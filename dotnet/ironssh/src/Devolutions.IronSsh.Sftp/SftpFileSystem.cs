namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// The file system an <see cref="SftpServer"/> serves. Paths are as the client sent them: the file system resolves
/// them, relative ones against its own working directory. They may not be UTF-8: see <see cref="SftpPath"/>.
/// </summary>
/// <remarks>
/// A failure is an <see cref="SftpException"/> with the status for the client, or an exception of the .NET file APIs
/// (<see cref="IOException"/>, <see cref="UnauthorizedAccessException"/>, <see cref="ArgumentException"/>,
/// <see cref="NotSupportedException"/>), which the server translates. Any other exception ends the session. The methods
/// with a default body answer <see cref="SftpStatus.OpUnsupported"/>, unless they say otherwise.
/// </remarks>
public abstract class SftpFileSystem
{
    /// <summary>Opens a file; <paramref name="attributes"/> are for one it creates.</summary>
    public abstract SftpFile Open(string path, SftpOpenFlags flags, SftpAttributes attributes);

    public abstract SftpDirectory OpenDirectory(string path);

    /// <summary>The attributes of a path, following a final symbolic link.</summary>
    public abstract SftpAttributes GetAttributes(string path);

    /// <summary>The attributes of a path, not following a final symbolic link.</summary>
    public abstract SftpAttributes GetLinkAttributes(string path);

    public abstract void SetAttributes(string path, SftpAttributes attributes);

    /// <summary>
    /// <c>lsetstat@openssh.com</c>: <see cref="SetAttributes"/> not following a final symbolic link. By default a link
    /// is refused, as its own attributes cannot be set portably, and anything else goes to <see cref="SetAttributes"/>.
    /// </summary>
    public virtual void SetLinkAttributes(string path, SftpAttributes attributes)
    {
        if (GetLinkAttributes(path).IsSymbolicLink)
        {
            throw new SftpException(SftpStatus.OpUnsupported);
        }

        SetAttributes(path, attributes);
    }

    /// <summary>Removes a file or a symbolic link.</summary>
    public abstract void RemoveFile(string path);

    public abstract void CreateDirectory(string path, SftpAttributes attributes);

    /// <summary>Removes an empty directory.</summary>
    public abstract void RemoveDirectory(string path);

    /// <summary>The canonical absolute path; <c>.</c> is the working directory.</summary>
    public abstract string GetRealPath(string path);

    /// <summary>
    /// Renames. <paramref name="overwrite"/>, from <c>posix-rename@openssh.com</c>, replaces an existing
    /// <paramref name="to"/>, which must be refused otherwise.
    /// </summary>
    public abstract void Rename(string from, string to, bool overwrite);

    /// <summary>The target of a symbolic link.</summary>
    public abstract string ReadLink(string path);

    public abstract void CreateSymbolicLink(string link, string target);

    /// <summary><c>hardlink@openssh.com</c>.</summary>
    public virtual void CreateHardLink(string existing, string link) =>
        throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary>
    /// <c>statvfs@openssh.com</c>: statistics of the file system holding <paramref name="path"/>. Override
    /// <see cref="Serves"/> too, so that the server announces it.
    /// </summary>
    public virtual SftpStatVfs GetStatistics(string path) => throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary>
    /// <c>home-directory</c>: the absolute home directory of <paramref name="user"/>, or of the session's user when
    /// empty.
    /// </summary>
    public virtual string GetHomeDirectory(string user) => throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary>
    /// Whether this file system implements an extension, so that the server announces it. By default, every one but
    /// <c>statvfs@openssh.com</c>, <c>fstatvfs@openssh.com</c> and <c>home-directory</c>. (<c>copy-data</c> needs
    /// nothing: the server copies with <see cref="SftpFile.Read"/> and <see cref="SftpFile.Write"/>.)
    /// </summary>
    public virtual bool Serves(string extension) =>
        extension is not (SftpExtensions.Statvfs or SftpExtensions.Fstatvfs or SftpExtensions.HomeDirectory);
}

/// <summary>An open file of an <see cref="SftpFileSystem"/>. Its methods fail as those of the file system.</summary>
public abstract class SftpFile
{
    /// <summary>
    /// Up to <paramref name="length"/> bytes at <paramref name="offset"/>. Fewer is fine; none means the end of the
    /// file.
    /// </summary>
    public abstract byte[] Read(ulong offset, int length);

    public abstract void Write(ulong offset, ReadOnlySpan<byte> data);

    public abstract SftpAttributes GetAttributes();

    public virtual void SetAttributes(SftpAttributes attributes) => throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary><c>fsync@openssh.com</c>. Does nothing by default.</summary>
    public virtual void Flush()
    {
    }

    /// <summary><c>fstatvfs@openssh.com</c>: statistics of the file system holding the file.</summary>
    public virtual SftpStatVfs GetStatistics() => throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary>Called once, last. Does nothing by default.</summary>
    public virtual void Close()
    {
    }
}

/// <summary>An open directory of an <see cref="SftpFileSystem"/>.</summary>
public abstract class SftpDirectory
{
    /// <summary>The next entries; none at the end.</summary>
    public abstract IReadOnlyList<SftpName> ReadEntries();

    /// <summary>Called once, last. Does nothing by default.</summary>
    public virtual void Close()
    {
    }
}
