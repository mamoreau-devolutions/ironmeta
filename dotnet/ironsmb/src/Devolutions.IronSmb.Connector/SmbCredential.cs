using System.Net;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSmb.Connector;

/// <summary>Who authenticates a session, and how.</summary>
public sealed record SmbCredential
{
    public SmbCredential(NetworkCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        Credential = credential;
    }

    /// <summary>
    /// <paramref name="userName"/> is <c>user</c>, <c>DOMAIN\user</c> or <c>user@realm</c>, sent as given: no domain is
    /// made up for a name without one.
    /// </summary>
    public SmbCredential(string userName, string password)
        : this(new NetworkCredential(userName, password))
    {
    }

    /// <summary>Negotiate (Kerberos, falling back to NTLM) by default.</summary>
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>The account, with its password and domain.</summary>
    public NetworkCredential Credential { get; }

    /// <summary>
    /// The KDC (<c>tcp://dc.example.com:88</c>) or the KDC proxy (<c>https://gateway.example.com/KdcProxy</c>). When
    /// null, the KDC is discovered.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>The service principal name; <c>cifs/&lt;server&gt;</c> when null.</summary>
    public string? ServicePrincipalName { get; init; }

    /// <summary>
    /// Makes the client side of an authentication to a service principal name, instead of
    /// <see cref="SecurityContext.CreateClient"/>: called for every session, reauthentication and channel.
    /// </summary>
    public Func<string, ISecurityContext>? ContextFactory { get; init; }

    /// <summary>The security context of a new authentication to <paramref name="serverName"/>.</summary>
    internal ISecurityContext CreateContext(string serverName)
    {
        var target = ServicePrincipalName ?? $"cifs/{serverName}";
        return ContextFactory is { } factory
            ? factory(target)
            : SecurityContext.CreateClient(new ClientSecurityOptions
            {
                Package = Package,
                Credential = Credential,
                TargetName = target,
                KdcUrl = KdcUrl,
            });
    }

    /// <summary>Without the password.</summary>
    public override string ToString() => $"SmbCredential({Credential.UserName}, {Package})";
}
