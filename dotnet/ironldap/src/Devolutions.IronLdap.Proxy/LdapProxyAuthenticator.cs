using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Proxy;

/// <summary>How a client authenticated to the proxy.</summary>
public enum ClientAuthenticationMethod
{
    /// <summary>A simple bind.</summary>
    Simple,

    /// <summary>NTLM, in a <c>GSS-SPNEGO</c> or Sicily bind.</summary>
    Ntlm,

    /// <summary>Kerberos, in a <c>GSS-SPNEGO</c> or <c>GSSAPI</c> bind.</summary>
    Kerberos,

    /// <summary>A TLS client certificate, in an <c>EXTERNAL</c> bind.</summary>
    Certificate,
}

/// <summary>A client that authenticated to the proxy.</summary>
/// <param name="Method">How.</param>
/// <param name="Name">
/// The name of a simple bind, as the client wrote it; the account name for NTLM and Kerberos; for a certificate, the
/// name that <see cref="LdapProxyAuthenticator.AuthenticateCertificateAsync"/> gave.
/// </param>
/// <param name="Domain">The NTLM domain the client sent, or its Kerberos realm; empty otherwise.</param>
public sealed record ClientIdentity(ClientAuthenticationMethod Method, string Name, string Domain = "");

/// <summary>
/// Decides whether a client that binds to the proxy may use it, and with which credentials the proxy then binds to the
/// server. Each connection needs its own when it keeps state.
/// </summary>
/// <remarks>
/// A method refuses the client by throwing an <see cref="LdapResultException"/> (<see cref="Refuse"/>), whose result
/// the client gets. Another exception ends the connection.
/// </remarks>
public abstract class LdapProxyAuthenticator
{
    /// <summary>
    /// Checks a simple bind, which has a password: the proxy itself answers those without one, which authenticate
    /// nobody.
    /// </summary>
    public abstract ValueTask AuthenticateAsync(
        string name,
        ReadOnlyMemory<byte> password,
        CancellationToken cancellationToken);

    /// <summary>
    /// Accepts a client that NTLM or Kerberos authenticated and that is one of
    /// <see cref="LdapProxyOptions.ClientAccounts"/>; any by default. An account name says who it is only with
    /// its <see cref="ClientIdentity.Domain"/>: the <c>administrator</c> of another domain is someone else.
    /// </summary>
    public virtual ValueTask AuthenticateAccountAsync(ClientIdentity identity, CancellationToken cancellationToken) =>
        ValueTask.CompletedTask;

    /// <summary>
    /// Accepts a client that binds with a certificate, verified in the TLS handshake, and returns its name. None is
    /// accepted by default.
    /// </summary>
    /// <param name="certificate">The certificate, which the proxy disposes.</param>
    /// <param name="authorizationId">Whom the client asks to act as; empty for the certificate's own identity.</param>
    /// <param name="cancellationToken">The connection ended.</param>
    public virtual ValueTask<string> AuthenticateCertificateAsync(
        X509Certificate2 certificate,
        string authorizationId,
        CancellationToken cancellationToken) =>
        throw Refuse(ResultCode.InappropriateAuthentication, "the proxy does not accept certificates");

    /// <summary>
    /// The credentials to bind to the server with, for a client that was accepted; null, the default, for those of
    /// <see cref="LdapProxyOptions.Upstream"/>. When a client binds again as someone else, the proxy binds its
    /// connection to the server again.
    /// </summary>
    public virtual ValueTask<LdapAuthentication?> GetUpstreamAuthenticationAsync(
        ClientIdentity identity,
        CancellationToken cancellationToken) => default;

    /// <summary>The exception to throw to refuse a client.</summary>
    protected static LdapResultException Refuse(ResultCode code, string message) =>
        new("bind", new LdapResult(code, message));
}
