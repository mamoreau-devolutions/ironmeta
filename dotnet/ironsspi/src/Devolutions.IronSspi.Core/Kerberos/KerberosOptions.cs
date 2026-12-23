using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>What a client can ask of Kerberos besides its <see cref="ClientSecurityOptions"/>.</summary>
public sealed class KerberosClientOptions
{
    /// <summary>
    /// Asks the server for its own ticket first, and uses the session key of that one instead of the key of the service
    /// (RFC 4120 3.7, <c>ISC_REQ_USE_SESSION_KEY</c>), as Remote Desktop does. It is for a service that runs as a user,
    /// and takes one more leg and a server that accepts it. SPNEGO cannot fall back to NTLM then when there is no KDC.
    /// </summary>
    public bool UserToUser { get; init; }

    /// <summary>
    /// Asks the KDC for tickets that can be forwarded to other computers. They are not: the server gets no more than
    /// without it.
    /// </summary>
    public bool Forwardable { get; init; }
}

/// <summary>What a server can do with Kerberos besides its <see cref="ServerSecurityOptions"/>.</summary>
public sealed class KerberosServerOptions
{
    /// <summary>
    /// Also accepts clients that ask for the server's own ticket (<see cref="KerberosClientOptions.UserToUser"/>). The
    /// server then logs on to its KDC with the account of <see cref="ServerSecurityOptions.KerberosKey"/>, for each
    /// such client.
    /// </summary>
    public bool AcceptUserToUser { get; init; }

    /// <summary>How far the clocks of the clients and of the KDC may be off: at most a day.</summary>
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
