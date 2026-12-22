using System.Net;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMsrpc.Server;

/// <summary>Who may come in with Kerberos: see <see cref="RpcServerOptions.KerberosKey"/>.</summary>
internal static class KerberosClients
{
    /// <summary>Whether an authenticated client has an account. NTLM has already checked it.</summary>
    public static bool IsAccepted(
        ISecurityContext context, KerberosServiceKey? key, IReadOnlyList<NetworkCredential> accounts) =>
        context.PackageName != "Kerberos" || (key is not null && HasAccount(context.ClientName ?? "", key.Realm, accounts));

    /// <summary>Whether a <c>user@REALM</c> is one of the accounts.</summary>
    internal static bool HasAccount(string principal, string ownRealm, IReadOnlyList<NetworkCredential> accounts)
    {
        var at = principal.LastIndexOf('@');
        if (at <= 0 || at == principal.Length - 1)
        {
            return false;
        }

        var (user, realm) = (principal[..at], principal[(at + 1)..]);
        var isOwnRealm = Same(realm, ownRealm);
        return accounts.Any(account =>
        {
            var (name, domain) = Split(account);
            return Same(user, name)
                && (Same(realm, domain)
                    || (isOwnRealm && (domain.Length == 0 || Same(domain, realm.Split('.')[0]))));
        });
    }

    /// <summary>The user and the domain of an account, which may be in its name: <c>DOMAIN\user</c> or a UPN.</summary>
    private static (string User, string Domain) Split(NetworkCredential account)
    {
        var name = account.UserName;
        if (account.Domain.Length != 0)
        {
            return (name, account.Domain);
        }

        var backslash = name.IndexOf('\\', StringComparison.Ordinal);
        if (backslash >= 0)
        {
            return (name[(backslash + 1)..], name[..backslash]);
        }

        var at = name.LastIndexOf('@');
        return at > 0 ? (name[..at], name[(at + 1)..]) : (name, "");
    }

    private static bool Same(string text, string other) => text.Equals(other, StringComparison.OrdinalIgnoreCase);
}
