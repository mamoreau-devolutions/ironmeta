namespace Devolutions.IronMeta.Security;

/// <summary>
/// How the name in a ticket, which is that of <see cref="ISecurityContext.ClientName"/>, relates to the account of its PAC.
/// </summary>
/// <remarks>
/// A domain controller finds an account by its <c>sAMAccountName</c> or by its <c>userPrincipalName</c>, and the ticket can have the
/// name that the client asked with. The names are compared without regard to case.
/// </remarks>
public enum TicketNameKind
{
    /// <summary>
    /// None of the names below. It says nothing about the account, and another account can have it as its <c>sAMAccountName</c>.
    /// </summary>
    /// <remarks>
    /// It can be a <c>userPrincipalName</c> without its suffix: a client that asks for <c>alice.smith</c> gets a ticket with this name
    /// if no account has it as its <c>sAMAccountName</c>.
    /// </remarks>
    Other,

    /// <summary>
    /// The <c>sAMAccountName</c> of the account, alone or followed by its domain: <c>alice</c> or <c>alice@example.com</c>.
    /// </summary>
    Account,

    /// <summary>
    /// The <c>userPrincipalName</c> of the account: a whole one with its suffix, such as <c>alice.smith@example.com</c>, or that of a
    /// service without its suffix, such as <c>HTTP/web.example.com</c>. Those who manage the account choose this name, which can look
    /// like that of another account.
    /// </summary>
    UserPrincipalName,
}

/// <summary>
/// Who logged on and the groups of this account, from what Active Directory puts in its tickets for a service (the PAC of
/// MS-PAC). It has the SIDs of the groups, and not their names.
/// </summary>
/// <remarks>
/// <para>
/// Authorize on the SIDs. The names are for display: an account can be renamed, and those who manage an account choose its user
/// principal name.
/// </para>
/// <para>
/// It passed the checks that a service can make on its own: the signature with the key of the service, and the name and the time
/// of the logon against those of the ticket. The signatures of the KDC and of the ticket take a key that only a domain controller
/// has, so they are not checked. Whoever has the key of the service can thus make a ticket with any identity.
/// </para>
/// </remarks>
public sealed class KerberosIdentity
{
    /// <summary>The SID of the account, such as <c>S-1-5-21-1-2-3-1105</c>: the value to authorize on.</summary>
    public required string UserSid { get; init; }

    /// <summary>
    /// The SIDs of the enabled groups, each one once: the primary group, the other groups of the domain of the account, those of
    /// other domains and well-known ones, and the local groups of the domain of the service.
    /// </summary>
    /// <remarks>
    /// The local groups of the computer of the service are not among them, nor are those that Windows adds to every token, such as
    /// <c>S-1-5-11</c> (Authenticated Users). A rule that denies a group should also look at <see cref="DisabledGroupSids"/>.
    /// </remarks>
    public required IReadOnlyList<string> GroupSids { get; init; }

    /// <summary>
    /// The SIDs of the groups of the account that are not enabled (no <c>SE_GROUP_ENABLED</c>), without those that
    /// <see cref="GroupSids"/> has. They must not allow anything.
    /// </summary>
    public IReadOnlyList<string> DisabledGroupSids { get; init; } = [];

    /// <summary>Whether the name in the ticket is one of this account.</summary>
    public TicketNameKind TicketName { get; init; }

    /// <summary>The <c>sAMAccountName</c> of the account, for display.</summary>
    public required string AccountName { get; init; }

    /// <summary>The NetBIOS name of the domain of the account.</summary>
    public required string DomainName { get; init; }

    /// <summary>The user principal name, or null. It is for display: those who manage the account choose it.</summary>
    public string? UserPrincipalName { get; init; }

    /// <summary>
    /// Whether the account has no <c>userPrincipalName</c>, so that <see cref="UserPrincipalName"/> is made of its name and its
    /// domain.
    /// </summary>
    public bool IsUserPrincipalNameConstructed { get; init; }

    /// <summary>The DNS name of the domain of the account, or null.</summary>
    public string? DnsDomainName { get; init; }
}
