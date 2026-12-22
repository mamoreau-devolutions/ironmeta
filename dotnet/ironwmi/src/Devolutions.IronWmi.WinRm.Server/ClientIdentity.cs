using System.Net;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>How a client proved its identity.</summary>
public enum AuthenticationMethod
{
    /// <summary>HTTP Basic: a user name and password with each request.</summary>
    Basic,

    /// <summary>NTLM, alone or inside SPNEGO.</summary>
    Ntlm,

    /// <summary>Kerberos, alone or inside SPNEGO.</summary>
    Kerberos,
}

/// <summary>The identity that a client proved.</summary>
/// <param name="User">The user name, as the matching account of <see cref="WinRmServerOptions.Accounts"/> has it.</param>
/// <param name="Domain">The domain, or the Kerberos realm; null when the client gave none.</param>
/// <param name="Method">How it authenticated.</param>
public sealed record ClientIdentity(string User, string? Domain, AuthenticationMethod Method)
{
    /// <summary><c>DOMAIN\user</c>, <c>user</c> without a domain, or <c>user@REALM</c> with Kerberos.</summary>
    public string Name => (Domain, Method) switch
    {
        (null, _) => User,
        (_, AuthenticationMethod.Kerberos) => $"{User}@{Domain}",
        _ => $"{Domain}\\{User}",
    };

    /// <summary><see cref="Name"/>.</summary>
    public override string ToString() => Name;

    /// <summary>The identity of a client that calls itself <paramref name="name"/>, as the first account it matches
    /// spells it.</summary>
    /// <param name="name"><c>DOMAIN\user</c>, <c>user@domain</c> or <c>user</c>.</param>
    /// <param name="accounts">The accounts.</param>
    /// <param name="method">How it authenticated.</param>
    /// <param name="account">The account, or null when none matches.</param>
    internal static ClientIdentity Of(
        string name,
        IReadOnlyList<NetworkCredential> accounts,
        AuthenticationMethod method,
        out NetworkCredential? account)
    {
        var (user, domain) = Split(name);
        foreach (var candidate in accounts)
        {
            var (accountUser, accountDomain) = candidate.Domain.Length == 0
                ? Split(candidate.UserName)
                : (candidate.UserName, candidate.Domain);
            if (Matches(user, domain, accountUser, accountDomain))
            {
                account = candidate;
                return new ClientIdentity(
                    accountUser,
                    domain.Length == 0 ? null : accountDomain.Length == 0 ? domain : accountDomain,
                    method);
            }

            // A user principal name.
            var at = user.LastIndexOf('@');
            if (domain.Length == 0 && at >= 0 && Matches(user[..at], user[(at + 1)..], accountUser, accountDomain))
            {
                account = candidate;
                return new ClientIdentity(accountUser, user[(at + 1)..], method);
            }
        }

        account = null;
        return new ClientIdentity(user, domain.Length == 0 ? null : domain, method);
    }

    /// <summary>
    /// The identity of the Kerberos client <paramref name="principal"/>, <c>user@REALM</c>, or null when it has no account:
    /// see <see cref="WinRmServerOptions.KerberosKey"/>.
    /// </summary>
    internal static ClientIdentity? OfPrincipal(string principal, WinRmServerOptions options)
    {
        var at = principal.LastIndexOf('@');
        if (at <= 0 || at == principal.Length - 1)
        {
            return null;
        }

        var (user, realm) = (principal[..at], principal[(at + 1)..]);
        var isOwnRealm = Same(realm, options.KerberosKey?.Realm);
        foreach (var candidate in options.Accounts)
        {
            var (accountUser, domain) = candidate.Domain.Length == 0
                ? Split(candidate.UserName)
                : (candidate.UserName, candidate.Domain);
            if (domain.Length == 0 && accountUser.LastIndexOf('@') is > 0 and var separator)
            {
                (accountUser, domain) = (accountUser[..separator], accountUser[(separator + 1)..]);
            }

            if (Same(user, accountUser)
                && (Same(realm, domain)
                    || (isOwnRealm
                        && (domain.Length == 0
                            || Same(domain, options.NetBiosDomainName)
                            || Same(domain, realm.Split('.')[0])))))
            {
                return new ClientIdentity(accountUser, realm, AuthenticationMethod.Kerberos);
            }
        }

        return null;

        static bool Same(string text, string? other) => text.Equals(other, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A domain that either side leaves out matches any.</summary>
    private static bool Matches(string user, string domain, string accountUser, string accountDomain) =>
        user.Length > 0
        && user.Equals(accountUser, StringComparison.OrdinalIgnoreCase)
        && (domain.Length == 0
            || accountDomain.Length == 0
            || domain.Equals(accountDomain, StringComparison.OrdinalIgnoreCase));

    private static (string User, string Domain) Split(string name)
    {
        var separator = name.IndexOf('\\', StringComparison.Ordinal);
        return separator < 0 ? (name, string.Empty) : (name[(separator + 1)..], name[..separator]);
    }
}
