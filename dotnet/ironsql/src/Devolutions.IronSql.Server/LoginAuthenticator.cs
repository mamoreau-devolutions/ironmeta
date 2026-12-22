using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql.Server;

/// <summary>How a client proved its identity.</summary>
public enum LoginMethod
{
    SqlServer,
    Ntlm,
    Kerberos,
}

/// <summary>A client whose identity was verified.</summary>
/// <param name="Name">The login (SQL Server authentication) or the account (Windows authentication).</param>
/// <param name="Domain">The domain as the client named it, if it did.</param>
public sealed record ClientIdentity(LoginMethod Method, string Name, string? Domain = null);

/// <summary>
/// Decides on the logins of one connection, with what it must remember between the rounds of an SSPI exchange.
/// </summary>
public interface ILoginAuthenticator : IDisposable
{
    /// <summary>Who the client is, once a login was accepted; null when this does not say.</summary>
    ClientIdentity? Identity { get; }

    ValueTask<LoginDecision> AuthenticateAsync(LoginRequest request, CancellationToken cancellationToken = default);
}

/// <summary>Which Kerberos clients a server accepts.</summary>
/// <param name="Service">
/// The name that clients ask for to reach this server, or this proxy rather than what is behind it, and its account. For
/// SQL Server, it is <c>MSSQLSvc/server.example.com:1433</c>. Clients that ask for another name, such as the one without the port,
/// are refused. Give the same instance to every connection.
/// </param>
/// <param name="Accepts">
/// Whether a client may log in. Anyone in the domain can get a ticket, and in those it trusts: who the client is has been
/// verified, and nothing else. <see cref="ClientIdentity.Domain"/> is the realm, such as <c>EXAMPLE.COM</c>.
/// </param>
public sealed record KerberosLogins(KerberosServiceKey Service, Func<ClientIdentity, bool> Accepts);

/// <summary>
/// Whom a server accepts, as SQL Server does: its own logins, and Windows users over NTLM, Kerberos or SPNEGO.
/// </summary>
public sealed class LoginAccounts
{
    /// <summary>SQL Server logins, whose names ignore the case.</summary>
    public IReadOnlyList<NetworkCredential> SqlLogins { get; init; } = [];

    /// <summary>Windows users that log in with NTLM. One without a domain is accepted with any.</summary>
    public IReadOnlyList<NetworkCredential> WindowsUsers { get; init; } = [];

    /// <summary>Windows users that log in with Kerberos; null for none.</summary>
    public KerberosLogins? Kerberos { get; init; }

    /// <summary>
    /// The certificate of the server (DER), for Extended Protection: a client that binds its login to a TLS channel
    /// (<c>tls-server-end-point</c>, RFC 5929) must have bound it to this one, so that a login relayed from another
    /// channel is refused. Windows clients bind TDS 7.x logins with <c>tls-unique</c> and are refused too: only use it
    /// with TDS 8.0 clients and ironsql clients.
    /// </summary>
    public byte[]? ChannelCertificate { get; init; }

    /// <summary>
    /// Also refuses the Windows logins that are not bound to a channel, as SQL Server's setting does.
    /// </summary>
    public bool RequireChannelBinding { get; init; }

    /// <summary>
    /// Makes the server side of the SSPI exchanges. <see cref="WindowsUsers"/> and <see cref="Kerberos"/> need one, such as
    /// <c>SspiSecurityContextFactory.Instance</c> of the package <c>Devolutions.IronMeta.Security</c>. Without one, Windows
    /// logins are refused.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }
}

/// <summary>Checks the logins of one connection against <see cref="LoginAccounts"/>.</summary>
public sealed class LoginAuthenticator(LoginAccounts accounts) : ILoginAuthenticator
{
    /// <summary>The object identifier of Kerberos, as GSS-API tokens start with (RFC 2743 3.1).</summary>
    private static ReadOnlySpan<byte> KerberosMechanism =>
        [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    private ISecurityContext? _context;

    public ClientIdentity? Identity { get; private set; }

    public async ValueTask<LoginDecision> AuthenticateAsync(
        LoginRequest request,
        CancellationToken cancellationToken = default)
    {
        Identity = null;
        return request.Credentials switch
        {
            LoginCredentials.SqlLogin login => SqlLogin(login),
            LoginCredentials.Sspi sspi => await StepAsync(sspi.Token, cancellationToken).ConfigureAwait(false),
            _ => new LoginDecision.Reject(18456, "Login failed: access tokens are not accepted."),
        };
    }

    public void Dispose()
    {
        _context?.Dispose();
        _context = null;
    }

    private static bool IsPassword(string expected, string actual) => CryptographicOperations.FixedTimeEquals(
        MemoryMarshal.AsBytes(expected.AsSpan()),
        MemoryMarshal.AsBytes(actual.AsSpan()));

    private LoginDecision SqlLogin(LoginCredentials.SqlLogin login)
    {
        var known = accounts.SqlLogins.Any(account =>
            account.UserName.Equals(login.UserName, StringComparison.OrdinalIgnoreCase) &&
            IsPassword(account.Password, login.Password));
        if (!known)
        {
            return new LoginDecision.Reject(18456, $"Login failed for user '{login.UserName}'.");
        }

        Identity = new ClientIdentity(LoginMethod.SqlServer, login.UserName);
        return new LoginDecision.Accept();
    }

    private async ValueTask<LoginDecision> StepAsync(byte[] token, CancellationToken cancellationToken)
    {
        if (accounts.SecurityContextFactory is not { } factory)
        {
            return Untrusted();
        }

        try
        {
            _context ??= factory.CreateServer(new ServerSecurityOptions
            {
                Package = accounts.Kerberos is not null && IsKerberos(token)
                    ? SecurityPackage.Kerberos
                    : SecurityPackage.Negotiate,
                KerberosKey = accounts.Kerberos?.Service,
                Accounts = accounts.WindowsUsers,
                ChannelBinding = accounts.ChannelCertificate is { } certificate
                    ? Certificates.ChannelBinding(certificate)
                    : null,
                RequireChannelBinding = accounts.RequireChannelBinding,
            });
            var step = await _context.StepAsync(token, cancellationToken).ConfigureAwait(false);
            if (!step.IsComplete)
            {
                return new LoginDecision.ContinueSspi(step.Token);
            }

            var identity = IdentityOf(_context);
            Dispose();
            if (identity.Method == LoginMethod.Kerberos && accounts.Kerberos?.Accepts(identity) != true)
            {
                return new LoginDecision.Reject(18456, $"Login failed for user '{identity.Name}'.");
            }

            Identity = identity;
            return new LoginDecision.Accept(step.Token);
        }
        catch (SecurityContextException)
        {
            // Not why: SQL Server does not say either.
            Dispose();
            return Untrusted();
        }
    }

    /// <summary>Whether a first token is of Kerberos alone. The rest is NTLM or SPNEGO, which tell themselves apart.</summary>
    private static bool IsKerberos(ReadOnlySpan<byte> token)
    {
        if (token.Length < 2 || token[0] != 0x60)
        {
            return false;
        }

        // The long form of a length is followed by that many bytes of it.
        var header = 2 + (token[1] > 0x80 ? token[1] & 0x7F : 0);
        return token.Length > header && token[header..].StartsWith(KerberosMechanism);
    }

    private static LoginDecision.Reject Untrusted() => new(
        18452,
        "Login failed. The login is from an untrusted domain and cannot be used with Integrated authentication.");

    // `DOMAIN\user`, `user@suffix` or `user`, as the client gave it.
    private static ClientIdentity IdentityOf(ISecurityContext context)
    {
        var method = context.PackageName == "Kerberos" ? LoginMethod.Kerberos : LoginMethod.Ntlm;
        var name = context.ClientName ?? "";
        var separator = name.IndexOf('\\');
        if (separator >= 0)
        {
            return new ClientIdentity(method, name[(separator + 1)..], separator > 0 ? name[..separator] : null);
        }

        separator = name.LastIndexOf('@');
        return separator > 0
            ? new ClientIdentity(method, name[..separator], name[(separator + 1)..])
            : new ClientIdentity(method, name);
    }
}
