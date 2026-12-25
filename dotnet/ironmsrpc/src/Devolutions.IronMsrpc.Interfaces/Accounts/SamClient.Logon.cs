using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>An account of a computer, and its groups there.</summary>
/// <param name="Sid">Its SID.</param>
/// <param name="Name">Its name.</param>
/// <param name="Domain">The name of the computer.</param>
/// <param name="GroupSids">
/// What an access check on that computer looks at for a login of the account: its groups (<c>None</c>, 513, unless the
/// computer is a domain controller), the local ones, those of <c>BUILTIN</c> such as <c>S-1-5-32-544</c>
/// (Administrators), and what every login has: Everyone, Authenticated Users, This Organization and Local account. The
/// SIDs that tell how it logged in, such as <c>S-1-5-4</c> (interactively), are not here, nor are groups that have only
/// them as a member.
/// </param>
public sealed record AccountGroups(RpcSid Sid, string Name, string Domain, IReadOnlyList<RpcSid> GroupSids);

public sealed partial class SamClient
{
    /// <summary>The last part of the SID of the guest account (MS-DTYP 2.4.2.4).</summary>
    private const uint GuestRid = 501;

    /// <summary>How many SIDs <c>SamrGetAliasMembership</c> takes at once (MS-SAMR 2.2.7.5).</summary>
    private const int MaxSids = 1024;

    private static readonly RpcSid Builtin = new(5, 32);

    /// <summary>
    /// The account that the connection of <paramref name="user"/> is logged in as, and its groups: with a connection of its
    /// own for each login, that checks the name and the password of a local account, because a wrong one does not
    /// connect.
    /// </summary>
    /// <param name="user">
    /// A client on the same computer, which the user logged in to. This client may be of another account, and has to be
    /// for most users: Windows lets only administrators read the accounts of another computer.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    /// <returns>
    /// Null when the user is nobody or not of this computer, which is a refused login: an anonymous connection, the guest
    /// account, which stands for any name when it is enabled, or an account of a domain. For the last one, ask a domain
    /// controller for the groups, and <see cref="GetLocalGroupsAsync"/> for those of this computer.
    /// </returns>
    public async Task<AccountGroups?> GetLogonIdentityAsync(
        LsaClient user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        var (name, domain) = await user.GetUserNameAsync(cancellationToken).ConfigureAwait(false);
        if (domain is null)
        {
            throw new WireFormatException("the server did not tell the domain of the user");
        }

        var account = await GetAccountGroupsAsync($@"{domain}\{name}", cancellationToken).ConfigureAwait(false);
        return account?.Sid.SubAuthority is [.., GuestRid] ? null : account;
    }

    /// <summary>The groups of a user of this computer; null when it has no such user.</summary>
    /// <remarks>
    /// This checks no password, and says nothing about whether the account may log in. On a domain controller, it leaves
    /// out the groups that others are nested in: LDAP has them.
    /// </remarks>
    /// <param name="name"><c>name</c>, <c>.\name</c> or <c>COMPUTER\name</c>.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<AccountGroups?> GetAccountGroupsAsync(
        string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var end = name.IndexOf('\\');
        var domain = end < 0 ? "." : name[..end];
        name = name[(end + 1)..];
        await using var server = await OpenServerAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        foreach (var computer in await GetDomainsAsync(server, cancellationToken).ConfigureAwait(false))
        {
            var sid = await LookupDomainAsync(server, computer, cancellationToken).ConfigureAwait(false);
            if (sid.Equals(Builtin)
                || (domain != "." && !domain.Equals(computer, StringComparison.OrdinalIgnoreCase))
                || await FindUserAsync(server, sid, name, cancellationToken).ConfigureAwait(false) is not { } user)
            {
                continue;
            }

            // The guest is not an authenticated user.
            RpcSid[] everyone = user.Rid == GuestRid
                ? [new(1, 0), new(5, 113)]
                : [new(1, 0), new(5, 113), new(5, 11), new(5, 15)];
            var account = sid.WithRid(user.Rid);
            List<RpcSid> groups = [.. user.Groups.Select(group => sid.WithRid(group.Rid)), .. everyone];
            groups.AddRange(await GetLocalGroupsAsync(server, [.. groups, account], cancellationToken)
                .ConfigureAwait(false));
            if (groups.Contains(new RpcSid(5, 32, 544)))
            {
                // Local account and member of the Administrators group.
                groups.Add(new RpcSid(5, 114));
            }

            return new AccountGroups(account, user.Name, computer, groups);
        }

        return null;
    }

    /// <summary>
    /// The groups of this computer, its own and those of <c>BUILTIN</c>, that have any of <paramref name="sids"/> as a
    /// member.
    /// </summary>
    /// <param name="sids">
    /// For an account of a domain, its SID and those of its groups in the domain. Add those that every login has, such as
    /// <c>S-1-5-11</c> (Authenticated Users), if they count.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<IReadOnlyList<RpcSid>> GetLocalGroupsAsync(
        IReadOnlyCollection<RpcSid> sids, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sids);
        await using var server = await OpenServerAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        return await GetLocalGroupsAsync(server, sids, cancellationToken).ConfigureAwait(false);
    }

    private async Task<(uint Rid, string Name, IReadOnlyList<GroupMembership> Groups)?> FindUserAsync(
        SamHandle server, RpcSid sid, string name, CancellationToken cancellationToken)
    {
        await using var domain = await OpenDomainAsync(server, sid, DomainAccess.Lookup, cancellationToken)
            .ConfigureAwait(false);
        if (await LookupNamesAsync(domain, [name], cancellationToken).ConfigureAwait(false)
            is not [{ Use: SidNameUse.User, Rid: var rid }])
        {
            return null;
        }

        // The name as the account has it, and not as it was written.
        var named = await LookupRidsAsync(domain, [rid], cancellationToken).ConfigureAwait(false);
        await using var user = await OpenUserAsync(domain, rid, UserAccess.ListGroups, cancellationToken)
            .ConfigureAwait(false);
        return (rid, named[0].Name, await GetUserGroupsAsync(user, cancellationToken).ConfigureAwait(false));
    }

    private async Task<IReadOnlyList<RpcSid>> GetLocalGroupsAsync(
        SamHandle server, IReadOnlyCollection<RpcSid> sids, CancellationToken cancellationToken)
    {
        var groups = new List<RpcSid>();
        foreach (var name in await GetDomainsAsync(server, cancellationToken).ConfigureAwait(false))
        {
            var sid = await LookupDomainAsync(server, name, cancellationToken).ConfigureAwait(false);
            await using var domain = await OpenDomainAsync(
                server, sid, DomainAccess.GetAliasMembership, cancellationToken).ConfigureAwait(false);
            var rids = new SortedSet<uint>();
            foreach (var some in sids.Chunk(MaxSids))
            {
                rids.UnionWith(await GetAliasMembershipAsync(domain, some, cancellationToken).ConfigureAwait(false));
            }

            groups.AddRange(rids.Select(sid.WithRid));
        }

        return groups;
    }
}
