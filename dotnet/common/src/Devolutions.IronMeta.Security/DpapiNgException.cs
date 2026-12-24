namespace Devolutions.IronMeta.Security;

/// <summary>Why <see cref="DpapiNg"/> failed.</summary>
public enum DpapiNgError
{
    /// <summary>
    /// Any other failure. The native library gives the same status for a domain controller that cannot be reached, a blob
    /// whose contents are damaged, and usually a wrong password: when the KDC refuses it, the library tries NTLM, and does
    /// not tell why the domain controller then refuses the call.
    /// </summary>
    Other,

    /// <summary>What was given is not a DPAPI-NG blob.</summary>
    InvalidBlob,

    /// <summary>
    /// The account is valid, but the secret is not for it. For <see cref="DpapiNg.UnprotectAsCurrentUserAsync"/>, also that
    /// Windows can reach no domain controller, which it does not tell apart.
    /// </summary>
    AccessDenied,

    /// <summary>The user name or the password was refused; but see <see cref="Other"/>.</summary>
    LogonDenied,

    /// <summary>The KDC or the KDC proxy cannot be reached or refused the request.</summary>
    NoAuthority,

    /// <summary>The KDC does not know the domain controller by this name, or the account.</summary>
    UnknownTarget,

    /// <summary>The clocks of this machine and of the KDC are too far apart.</summary>
    TimeSkew,

    /// <summary>
    /// The application's <see cref="DpapiNgOptions.GetConnectionUrl"/> failed, or gave a URL that is not <c>wss://</c>,
    /// <c>ws://</c> or <c>tcp://</c>: see the inner exception.
    /// </summary>
    NoConnectionUrl,
}

/// <summary>A secret could not be protected or unprotected. The message never contains it.</summary>
public sealed class DpapiNgException : Exception
{
    public DpapiNgException(DpapiNgError error, string message, uint status = 0, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
        Status = status;
    }

    public DpapiNgError Error { get; }

    /// <summary>The HRESULT of the native library or of the domain controller, or 0.</summary>
    public uint Status { get; }
}
