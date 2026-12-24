namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// The account that a connection to a domain controller is bound as, and its groups, as the domain controller itself sees
/// them: <c>tokenGroups</c> of its rootDSE (MS-ADTS 3.1.1.3.2.41).
/// </summary>
/// <remarks>
/// The account needs no right to read anything in the directory. Nested groups count, and so does the primary one.
/// </remarks>
public sealed record LogonIdentity
{
    private const string Groups = "tokenGroups";
    private const string PrincipalName = "msDS-PrincipalName";

    /// <summary>The start of the SIDs of accounts and groups of a domain or a computer.</summary>
    private const string AccountAuthority = "S-1-5-21-";

    /// <summary>The last part of the SID of the guest account of any domain (MS-DTYP 2.4.2.4).</summary>
    private const string Guest = "-501";

    /// <summary>The SID of the account, such as <c>S-1-5-21-1-2-3-1105</c>.</summary>
    public required string UserSid { get; init; }

    /// <summary><c>DOMAIN\user</c>, when the server tells it.</summary>
    public string? Name { get; init; }

    /// <summary>
    /// The SIDs of its groups in domains: global and universal ones, and the local ones of the domain of the server. The
    /// local groups of another domain are known to the controllers of that domain only.
    /// </summary>
    public required IReadOnlyList<string> GroupSids { get; init; }

    /// <summary>
    /// The other SIDs that the account has on the domain controller, such as <c>S-1-5-32-544</c> (Administrators) and
    /// <c>S-1-5-11</c> (Authenticated Users). They say nothing about another computer: an administrator of the domain
    /// controllers is not one of the computer of the application, nor the other way around.
    /// </summary>
    public required IReadOnlyList<string> ServerSids { get; init; }

    /// <summary>The search for it, to send after the bind.</summary>
    public static SearchRequest Request() => SearchRequest.RootDse(Groups, PrincipalName);

    /// <summary>Reads the entry of that search.</summary>
    /// <returns>
    /// Null when the bind identified nobody: an anonymous connection, or the guest account, which stands for any name when it
    /// is enabled.
    /// </returns>
    /// <exception cref="LdapFormatException">
    /// The server does not tell, as one that is not Active Directory, or a proxy that hides the groups.
    /// </exception>
    public static LogonIdentity? FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        List<string> sids =
        [
            .. (entry.Attribute(Groups)?.Values ?? []).Select(
                sid => ActiveDirectory.SidString(sid) ?? throw new LdapFormatException("a value of tokenGroups is not a SID")),
        ];

        // That of the account comes first.
        if (sids.Count == 0)
        {
            throw new LdapFormatException("the server does not tell the groups of the connection");
        }

        var user = sids[0];
        if (!IsAccount(user) || user.EndsWith(Guest, StringComparison.Ordinal))
        {
            return null;
        }

        return new LogonIdentity
        {
            UserSid = user,
            Name = entry.FirstText(PrincipalName),
            GroupSids = [.. sids.Skip(1).Where(IsAccount)],
            ServerSids = [.. sids.Skip(1).Where(static sid => !IsAccount(sid))],
        };
    }

    private static bool IsAccount(string sid) => sid.StartsWith(AccountAuthority, StringComparison.Ordinal);
}
