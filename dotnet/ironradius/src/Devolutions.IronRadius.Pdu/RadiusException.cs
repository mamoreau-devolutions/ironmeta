using Devolutions.IronMeta.Core;

namespace Devolutions.IronRadius.Pdu;

/// <summary>Why a packet is refused.</summary>
public enum RadiusError
{
    /// <summary>The packet breaks the format.</summary>
    Malformed,

    /// <summary>The authenticator does not match: another shared secret, or a forged packet.</summary>
    WrongAuthenticator,

    /// <summary>The <c>Message-Authenticator</c> does not match.</summary>
    WrongMessageAuthenticator,

    /// <summary>There is no <c>Message-Authenticator</c>, and it is required (CVE-2024-3596).</summary>
    MissingMessageAuthenticator,

    /// <summary>The answer is to another request.</summary>
    WrongIdentifier,

    /// <summary>The code is not one that belongs here.</summary>
    UnexpectedCode,

    /// <summary>The answer has a <c>Proxy-State</c> that the request did not have: a sign of a forged one.</summary>
    UnexpectedProxyState,

    /// <summary>The server did not prove with MS-CHAPv2 that it knows the password.</summary>
    ServerNotAuthenticated,
}

/// <summary>
/// A packet of the peer that cannot be used. The receiver drops it: RADIUS has no answer that says why.
/// </summary>
public sealed class RadiusException : WireFormatException
{
    public RadiusException(RadiusError error, string message)
        : base(message) => Error = error;

    public RadiusError Error { get; }

    internal static RadiusException Malformed(string what, string reason) =>
        new(RadiusError.Malformed, $"malformed {what}: {reason}");
}
