using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Proxy;

/// <summary>Which SFTP requests go through: all by default.</summary>
/// <remarks>
/// Paths are compared as the server gets them (<see cref="SftpPath"/>), but a symbolic link of it that leads out of the roots is not
/// noticed. Under roots, paths and
/// the targets of links with a <c>..</c> are refused: after a link, or once something is moved, it leads elsewhere than its text
/// says. (Clients usually have the server resolve them first.) So are the extensions that this library does not know, under
/// roots or when nothing may change.
/// </remarks>
public sealed record SftpPolicy
{
    /// <summary>Lets only through what changes nothing: reading files, directories, attributes and links.</summary>
    public bool IsReadOnly { get; init; }

    /// <summary>
    /// The absolute directories (<c>/srv/share</c>, or <c>/C:/Data</c> on Windows) that the client may use, with what they
    /// contain; null for all.
    /// </summary>
    public IReadOnlyList<string>? Roots { get; init; }

    /// <summary>
    /// Where relative paths start, which is the home of the user on most servers. Without it, they are refused under roots.
    /// </summary>
    public string? Home { get; init; }

    /// <summary>Whether to ignore the case of the ASCII letters of paths, as servers on Windows do.</summary>
    public bool IgnoresCase { get; init; }

    /// <summary>Whether a request goes through.</summary>
    public bool Allows(SftpRequest request) => request switch
    {
        // Where things are reveals no contents, and what is open was judged when it was opened.
        SftpRequest.Realpath or SftpRequest.Close or SftpRequest.Read or SftpRequest.Fstat or SftpRequest.Readdir => true,
        SftpRequest.Write or SftpRequest.Fsetstat => !IsReadOnly,
        SftpRequest.Open r => !(IsReadOnly && IsForWriting(r.Flags)) && AllowsPath(r.Path),
        SftpRequest.Lstat r => AllowsPath(r.Path),
        SftpRequest.Stat r => AllowsPath(r.Path),
        SftpRequest.Opendir r => AllowsPath(r.Path),
        SftpRequest.Readlink r => AllowsPath(r.Path),
        SftpRequest.Setstat r => !IsReadOnly && AllowsPath(r.Path),
        SftpRequest.Remove r => !IsReadOnly && AllowsPath(r.Path),
        SftpRequest.Mkdir r => !IsReadOnly && AllowsPath(r.Path),
        SftpRequest.Rmdir r => !IsReadOnly && AllowsPath(r.Path),
        SftpRequest.Rename r => !IsReadOnly && AllowsPath(r.From) && AllowsPath(r.To),
        SftpRequest.Symlink r => !IsReadOnly && AllowsPath(r.Link) && AllowsLinkTarget(r.Link, r.Target),
        SftpRequest.Extended r => AllowsExtension(r),
        _ => false,
    };

    private static bool IsForWriting(SftpOpenFlags flags) =>
        (flags & (SftpOpenFlags.Write | SftpOpenFlags.Append | SftpOpenFlags.Create | SftpOpenFlags.Truncate)) != 0;

    private bool AllowsExtension(SftpRequest.Extended extended)
    {
        SftpExtendedRequest? request = null;
        try
        {
            request = SftpExtendedRequest.FromRequest(extended);
        }
        catch (WireFormatException)
        {
            // Judged as one that is not known.
        }

        return request switch
        {
            SftpExtendedRequest.Limits or SftpExtendedRequest.ExpandPath or SftpExtendedRequest.HomeDirectory
                or SftpExtendedRequest.Fstatvfs or SftpExtendedRequest.Fsync => true,
            SftpExtendedRequest.Statvfs r => AllowsPath(r.Path),
            SftpExtendedRequest.CopyData => !IsReadOnly,
            SftpExtendedRequest.Lsetstat r => !IsReadOnly && AllowsPath(r.Path),
            SftpExtendedRequest.PosixRename r => !IsReadOnly && AllowsPath(r.From) && AllowsPath(r.To),
            SftpExtendedRequest.Hardlink r => !IsReadOnly && AllowsPath(r.Existing) && AllowsPath(r.New),
            _ => !IsReadOnly && Roots is null,
        };
    }

    /// <summary>The target of a link starts from the directory of the link.</summary>
    private bool AllowsLinkTarget(string link, string target)
    {
        if (Roots is null)
        {
            return true;
        }

        var links = RemotePath.GetReadings(link, NormalizedHome);
        return !IsUnclear(target)
            && links.Count != 0
            && links.All(path => AreUnderRoots(RemotePath.GetReadings(target, path[..path.LastIndexOf('/')])));
    }

    private bool AllowsPath(string path) =>
        Roots is null || (!IsUnclear(path) && AreUnderRoots(RemotePath.GetReadings(path, NormalizedHome)));

    private string? NormalizedHome => Home is null ? null : RemotePath.Normalize(Home, null);

    private static bool IsUnclear(string path) => RemotePath.HasParent(path) || path.Contains('\0', StringComparison.Ordinal);

    private bool AreUnderRoots(IReadOnlyList<string> paths) => paths.Count != 0 && paths.All(IsUnderRoots);

    private bool IsUnderRoots(string path)
    {
        path = Fold(path);
        return Roots!.Select(root => RemotePath.Normalize(root, null)).OfType<string>().Select(Fold).Any(root =>
            root == "/"
            || path == root
            || (path.StartsWith(root, StringComparison.Ordinal) && path[root.Length] == '/'));
    }

    private string Fold(string path) => !IgnoresCase
        ? path
        : string.Create(path.Length, path, static (folded, path) =>
        {
            for (var i = 0; i < folded.Length; i++)
            {
                folded[i] = char.IsAsciiLetterUpper(path[i]) ? (char)(path[i] | 0x20) : path[i];
            }
        });
}
