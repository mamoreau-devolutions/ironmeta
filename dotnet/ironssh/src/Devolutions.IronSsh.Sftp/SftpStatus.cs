namespace Devolutions.IronSsh.Sftp;

/// <summary><c>SSH_FX_*</c> status codes. Other values may be received.</summary>
public enum SftpStatus : uint
{
    Ok = 0,
    Eof = 1,
    NoSuchFile = 2,
    PermissionDenied = 3,
    Failure = 4,
    BadMessage = 5,
    NoConnection = 6,
    ConnectionLost = 7,
    OpUnsupported = 8,
}

public static class SftpStatusExtensions
{
    /// <summary>A short description, such as <c>no such file</c>.</summary>
    public static string GetDescription(this SftpStatus status) => status switch
    {
        SftpStatus.Ok => "ok",
        SftpStatus.Eof => "end of file",
        SftpStatus.NoSuchFile => "no such file",
        SftpStatus.PermissionDenied => "permission denied",
        SftpStatus.Failure => "failure",
        SftpStatus.BadMessage => "bad message",
        SftpStatus.NoConnection => "no connection",
        SftpStatus.ConnectionLost => "connection lost",
        SftpStatus.OpUnsupported => "operation unsupported",
        _ => "unknown status",
    };
}

/// <summary>An operation failed with an SFTP status.</summary>
public class SftpException : Exception
{
    public SftpException(SftpStatus status, string? message = null, Exception? innerException = null)
        : base(string.IsNullOrEmpty(message) ? $"{status.GetDescription()} ({(uint)status})" : message, innerException)
    {
        Status = status;
    }

    public SftpStatus Status { get; }

    /// <summary>
    /// The status standing for <paramref name="exception"/>, thrown by a file system; null when it is not a failure of
    /// the operation but a defect, which must not be hidden.
    /// </summary>
    internal static SftpStatus? StatusOf(Exception exception) => exception switch
    {
        SftpException e => e.Status,
        FileNotFoundException or DirectoryNotFoundException => SftpStatus.NoSuchFile,
        UnauthorizedAccessException => SftpStatus.PermissionDenied,
        // .NET reports sizes and names the system refuses, which clients choose, as argument errors.
        IOException or ArgumentException or NotSupportedException => SftpStatus.Failure,
        _ => null,
    };
}
