using System.Net;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// Tells which account of a server an authenticated client is. A server or a proxy that has accounts decides with this, not
/// with <see cref="ISecurityContext.ClientName"/> alone.
/// </summary>
/// <remarks>
/// <para>
/// The two mechanisms prove different things. An NTLM client knew the password of the account. A Kerberos client only has a
/// ticket: any user of the realm can get one, and so can those of every realm that it trusts, where the same user name is
/// someone else. So its realm always counts, and an account without a domain is of the server's own realm.
/// </para>
/// <para>
/// An account is a <see cref="NetworkCredential"/> with a domain, or without one and named <c>user</c>, <c>DOMAIN\user</c> or
/// <c>user@domain</c>. Case does not matter, as in Active Directory: do not use this with a KDC whose names differ only in it.
/// </para>
/// </remarks>
public static class ClientAccounts
{
    /// <summary>The account of <see cref="ServerSecurityOptions.Accounts"/> that the client is, or null when it is none.</summary>
    /// <param name="context">The server's context, complete.</param>
    /// <param name="options">The options that the context was created with.</param>
    /// <exception cref="InvalidOperationException">The authentication is not complete, or has failed.</exception>
    public static NetworkCredential? Find(ISecurityContext context, ServerSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(options);
        if (context.ClientName is not { } name)
        {
            return null;
        }

        return context.PackageName switch
        {
            "NTLM" => options.Accounts.FirstOrDefault(account => IsNtlmClient(name, account)),
            "Kerberos" when options.KerberosKey is { Realm: var realm } => options.Accounts.FirstOrDefault(
                account => IsKerberosClient(name, account, realm, options.NetBiosDomainName)),
            _ => null,
        };
    }

    /// <summary>Whether the client that a Kerberos ticket names is this account.</summary>
    /// <param name="principal">The client's name, <c>user@REALM</c>. Without a realm, it is no account.</param>
    /// <param name="account">The account. Its password does not count.</param>
    /// <param name="realm">The server's own realm, that of an account without a domain.</param>
    /// <param name="netBiosDomainName">
    /// The short name of the server's own domain, for accounts that have it as their domain. Without it, only the realm itself
    /// matches: a short name does not tell its realm.
    /// </param>
    public static bool IsKerberosClient(
        string principal, NetworkCredential account, string realm, string? netBiosDomainName = null)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(realm);

        // The realm has no '@', while a user name may.
        var separator = principal.LastIndexOf('@');
        if (separator <= 0 || separator == principal.Length - 1)
        {
            return false;
        }

        var clientRealm = principal[(separator + 1)..];
        var (user, domain) = Split(account);
        if (domain.Length == 0 && user.LastIndexOf('@') is >= 0 and var at)
        {
            (user, domain) = (user[..at], user[(at + 1)..]);
        }

        if (!Same(principal[..separator], user))
        {
            return false;
        }

        return Same(clientRealm, domain)
            || (Same(clientRealm, realm)
                && (domain.Length == 0 || (!string.IsNullOrEmpty(netBiosDomainName) && Same(domain, netBiosDomainName))));
    }

    /// <summary>
    /// Whether the name that a client gave to NTLM means this account. That is no proof: only
    /// <see cref="ISecurityContext.IsComplete"/> tells that the client also knew the password.
    /// </summary>
    /// <param name="name">
    /// The client's name, <c>DOMAIN\user</c>, <c>user@domain</c> or <c>user</c>. A domain that either side leaves out matches any.
    /// </param>
    /// <param name="account">The account. Its password does not count.</param>
    public static bool IsNtlmClient(string name, NetworkCredential account)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(account);
        var (user, domain) = Split(name);
        var (accountUser, accountDomain) = Split(account);
        if (user.Length == 0)
        {
            return false;
        }

        if (Same(user, accountUser))
        {
            return domain.Length == 0 || accountDomain.Length == 0 || Same(domain, accountDomain);
        }

        var separator = user.LastIndexOf('@');
        return domain.Length == 0
            && separator > 0
            && Same(user[..separator], accountUser)
            && (accountDomain.Length == 0 || Same(user[(separator + 1)..], accountDomain));
    }

    private static (string User, string Domain) Split(NetworkCredential account) =>
        account.Domain.Length == 0 ? Split(account.UserName) : (account.UserName, account.Domain);

    private static (string User, string Domain) Split(string name)
    {
        var separator = name.IndexOf('\\', StringComparison.Ordinal);
        return separator < 0 ? (name, string.Empty) : (name[(separator + 1)..], name[..separator]);
    }

    private static bool Same(string left, string right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
}
