using System.Security.Authentication;

namespace Devolutions.IronMeta.Security;

/// <summary>Why a <see cref="ISecurityContext"/> failed.</summary>
public enum SecurityError
{
    /// <summary>Any other failure: see <see cref="SecurityContextException.Status"/>.</summary>
    Other,

    /// <summary>The peer's token is malformed or unexpected.</summary>
    InvalidToken,

    /// <summary>The user name or the password is wrong, or the account is not accepted.</summary>
    LogonDenied,

    /// <summary>A protected message or its token was altered, replayed or came out of order.</summary>
    MessageAltered,

    /// <summary>The client is bound to another channel, or to none where one is required.</summary>
    BadChannelBinding,

    /// <summary>The KDC or the KDC proxy cannot be reached or refused the request.</summary>
    NoAuthority,

    /// <summary>The KDC does not know the service principal name.</summary>
    UnknownTarget,

    /// <summary>The clocks of the client and of the KDC or the server are too far apart.</summary>
    TimeSkew,
}

/// <summary>Authentication or message protection failed. The message never contains a secret.</summary>
public sealed class SecurityContextException : AuthenticationException
{
    public SecurityContextException(SecurityError error, string message, uint status = 0, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
        Status = status;
    }

    public SecurityError Error { get; }

    /// <summary>The SSPI status code (<c>SEC_E_...</c>), or 0 when the failure is not from the security package.</summary>
    public uint Status { get; }
}
