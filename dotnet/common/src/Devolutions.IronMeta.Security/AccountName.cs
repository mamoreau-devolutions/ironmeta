using System.Net;

namespace Devolutions.IronMeta.Security;

/// <summary>A user name and its domain, as a <see cref="NetworkCredential"/> or a client gives them.</summary>
internal readonly record struct AccountName(string User, string Domain)
{
    /// <summary>Also takes <c>DOMAIN\user</c> as the user name of a credential without a domain.</summary>
    internal static AccountName Of(NetworkCredential credential)
    {
        var separator = credential.UserName.IndexOf('\\', StringComparison.Ordinal);
        return credential.Domain.Length == 0 && separator >= 0
            ? new AccountName(credential.UserName[(separator + 1)..], credential.UserName[..separator])
            : new AccountName(credential.UserName, credential.Domain);
    }

    /// <summary>
    /// Whether a client that gives this name means <paramref name="account"/>. A domain that either side leaves out
    /// matches any, and a client's UPN matches the account's user and domain as well as its whole name.
    /// </summary>
    internal bool Matches(AccountName account)
    {
        if (Same(User, account.User))
        {
            return Domain.Length == 0 || account.Domain.Length == 0 || Same(Domain, account.Domain);
        }

        var separator = User.LastIndexOf('@');
        return Domain.Length == 0
            && separator >= 0
            && Same(User[..separator], account.User)
            && (account.Domain.Length == 0 || Same(User[(separator + 1)..], account.Domain));
    }

    public override string ToString() => Domain.Length == 0 ? User : $"{Domain}\\{User}";

    private static bool Same(string left, string right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
}
