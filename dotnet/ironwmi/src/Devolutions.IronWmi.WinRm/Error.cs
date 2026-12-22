using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.WinRm;

/// <summary>Why a WinRM exchange failed.</summary>
public enum WinRmError
{
    /// <summary>The server's HTTP response is malformed, too large, or not what WinRM answers.</summary>
    Protocol,

    /// <summary>The server refused the credentials (401).</summary>
    AuthenticationFailed,

    /// <summary>The server does not offer the authentication asked for.</summary>
    AuthenticationNotOffered,

    /// <summary>The server answered with an HTTP status and no WS-Management message.</summary>
    HttpStatus,

    /// <summary>The server answered an encrypted message in clear.</summary>
    NotEncrypted,
}

/// <summary>
/// The server's answer is not a WS-Management message: it refused the authentication, or does not speak WinRM. A SOAP
/// fault is not an exception here: it is the envelope of a response. A lost connection is an
/// <see cref="IOException"/>, a refused certificate an
/// <see cref="System.Security.Authentication.AuthenticationException"/>, and a failure of the security package a
/// <see cref="Devolutions.IronMeta.Security.SecurityContextException"/>.
/// </summary>
public sealed class WinRmException : WireFormatException
{
    public WinRmException(WinRmError error, string message, int? statusCode = null)
        : base(message)
    {
        Error = error;
        StatusCode = statusCode;
    }

    public WinRmError Error { get; }

    /// <summary>The HTTP status, when that is what failed.</summary>
    public int? StatusCode { get; }

    internal static WinRmException Protocol(string message) => new(WinRmError.Protocol, message);
}
