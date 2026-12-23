using System.Net;

namespace Devolutions.IronSspi;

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

    public override string ToString() => string.IsNullOrEmpty(Domain) ? User : $"{Domain}\\{User}";
}
