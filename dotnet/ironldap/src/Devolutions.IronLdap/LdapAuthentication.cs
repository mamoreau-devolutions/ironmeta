using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>How a client authenticates.</summary>
public abstract class LdapAuthentication
{
    private LdapAuthentication()
    {
    }

    /// <summary>An explicit anonymous bind.</summary>
    public static LdapAuthentication Anonymous { get; } = new AnonymousBind();

    /// <summary>
    /// A simple bind: a DN (or, with Active Directory, <c>DOMAIN\user</c> or a UPN) and a password. Refused on a
    /// connection without TLS unless <see cref="LdapClientOptions.AllowCleartextPassword"/> is set.
    /// </summary>
    public static LdapAuthentication Simple(string name, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);

        // Servers take an empty password for an anonymous bind, and accept it.
        ArgumentException.ThrowIfNullOrEmpty(password);
        return new SimpleBind(name, password);
    }

    /// <summary>A SASL bind, with the mechanism of <see cref="LdapClientOptions.SaslMechanism"/>.</summary>
    public static LdapAuthentication Sasl(LdapCredentials credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        return new SaslBind(credentials);
    }

    /// <summary>
    /// A Sicily NTLM bind (MS-ADTS 5.1.1.1.3): the legacy NTLM bind of Active Directory, without SASL or SPNEGO, with
    /// the same security layer and channel binding as SASL.
    /// </summary>
    public static LdapAuthentication Sicily(LdapCredentials credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        return new SicilyBind(credentials);
    }

    /// <summary>
    /// A SASL <c>EXTERNAL</c> bind: the server maps the TLS client certificate
    /// (<see cref="LdapTlsOptions.ClientCertificate"/>) to an account.
    /// </summary>
    /// <remarks>
    /// On LDAPS, Active Directory binds the connection with the certificate during the handshake, and refuses this bind
    /// (<c>authMethodNotSupported</c>): the client ignores that if "Who am I?" shows an identity. StartTLS, where this
    /// bind maps the certificate, is the reliable choice with Active Directory.
    /// </remarks>
    /// <param name="authorizationId">Another identity to act as, or null.</param>
    public static LdapAuthentication External(string? authorizationId = null) => new ExternalBind(authorizationId);

    /// <summary>Whether this is for the current Windows user, whoever that is when the bind starts.</summary>
    internal virtual bool IsForCurrentUser => false;

    /// <summary>The same, for this user when it is for the current one. Must not outlive them.</summary>
    internal virtual LdapAuthentication As(CapturedUser? user) => this;

    internal sealed class AnonymousBind : LdapAuthentication;

    internal sealed class SimpleBind(string name, string password) : LdapAuthentication
    {
        public string Name { get; } = name;

        public string Password { get; } = password;
    }

    internal sealed class SaslBind(LdapCredentials credentials) : LdapAuthentication
    {
        public LdapCredentials Credentials { get; } = credentials;

        internal override bool IsForCurrentUser => CurrentUser.IsAskedBy(Credentials);

        internal override LdapAuthentication As(CapturedUser? user) =>
            user is not null && IsForCurrentUser ? new SaslBind(CurrentUser.For(user, Credentials)) : this;
    }

    internal sealed class SicilyBind(LdapCredentials credentials) : LdapAuthentication
    {
        public LdapCredentials Credentials { get; } = credentials;

        internal override bool IsForCurrentUser => CurrentUser.IsAskedBy(Credentials);

        internal override LdapAuthentication As(CapturedUser? user) =>
            user is not null && IsForCurrentUser ? new SicilyBind(CurrentUser.For(user, Credentials)) : this;
    }

    internal sealed class ExternalBind(string? authorizationId) : LdapAuthentication
    {
        public string? AuthorizationId { get; } = authorizationId;
    }
}
