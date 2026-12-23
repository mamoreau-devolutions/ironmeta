using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>What <see cref="SamClient.FindAccountsAsync"/> looks for.</summary>
[Flags]
public enum AccountKinds
{
    None = 0,
    Users = 1,

    /// <summary>
    /// (Global) groups, and well-known ones such as <c>Everyone</c> when they are asked for by SID. A computer that is
    /// not a domain controller has one group of its own, <c>None</c>.
    /// </summary>
    Groups = 2,

    /// <summary>Aliases: the local groups.</summary>
    Aliases = 4,
    All = Users | Groups | Aliases,
}

/// <summary>An account that a search found.</summary>
/// <param name="Sid">Its SID.</param>
/// <param name="Name">Its name, without the domain.</param>
/// <param name="Domain">
/// The name of its domain: for a local account, that of the computer, or <c>BUILTIN</c>. Empty or null without one.
/// </param>
/// <param name="Kind">What it is.</param>
public sealed record FoundAccount(RpcSid Sid, string Name, string? Domain, SidNameUse Kind)
{
    /// <summary>
    /// Empty for a user without one. Null for a group, an alias, what is not an account of the server, and when the server
    /// refuses it.
    /// </summary>
    public string? FullName { get; init; }

    /// <summary>
    /// Empty for an account without one. Null for what is not an account of the server, and when the server refuses it.
    /// </summary>
    public string? Description { get; init; }

    /// <summary>Null for what is not a user of the server, and when the server refuses it.</summary>
    public bool? IsDisabled { get; init; }

    /// <summary>The text to show: <c>COMPUTER\name</c>, or the name alone without a domain.</summary>
    public string DisplayName => string.IsNullOrEmpty(Domain) ? Name : $@"{Domain}\{Name}";
}

/// <summary>Something that the server did not let the caller read.</summary>
/// <param name="Domain">The domain; null when it is not known.</param>
/// <param name="Operation">What was read.</param>
/// <param name="Error">Why it was not.</param>
public sealed record AccountSearchFailure(string? Domain, string Operation, Exception Error);

/// <summary>What <see cref="SamClient.FindAccountsAsync"/> found.</summary>
/// <param name="Accounts">The accounts, by domain, then by kind.</param>
/// <param name="HasMore">Whether there are more than the limit.</param>
/// <param name="Failures">What could not be read, which may have had more accounts.</param>
public sealed record AccountSearch(
    IReadOnlyList<FoundAccount> Accounts, bool HasMore, IReadOnlyList<AccountSearchFailure> Failures);

/// <summary>One search.</summary>
internal sealed class AccountFinder(SamClient sam, LsaClient? policy, AccountKinds kinds, int limit)
{
    private const UserAccountControl TrustAccounts = UserAccountControl.InterdomainTrustAccount
        | UserAccountControl.WorkstationTrustAccount | UserAccountControl.ServerTrustAccount;

    /// <summary><c>USER_ALL_USERACCOUNTCONTROL</c>.</summary>
    private const uint AccountControlField = 0x0010_0000;

    private static readonly RpcSid BuiltinSid = new(5, 32);

    private readonly List<FoundAccount> _accounts = [];
    private readonly List<AccountSearchFailure> _failures = [];
    private bool _hasMore;

    public async Task<AccountSearch> FindAsync(string text, CancellationToken cancellationToken)
    {
        var server = await sam.OpenServerAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        await using (server.ConfigureAwait(false))
        {
            var domains = await sam.GetDomainsAsync(server, cancellationToken).ConfigureAwait(false);
            if (WindowsTypes.ParseSid(text) is { } sid)
            {
                await FindSidAsync(server, domains, sid, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await FindNameAsync(server, domains, text, cancellationToken).ConfigureAwait(false);
            }
        }

        return new AccountSearch(_accounts, _hasMore, _failures);
    }

    private static bool IsIn(RpcSid sid, RpcSid domain) =>
        sid.SubAuthority.Length == domain.SubAuthority.Length + 1
        && sid.Equals(domain.WithRid(sid.SubAuthority[^1]));

    /// <summary>The name that Windows shows for a domain of the server.</summary>
    private static string NameOf(string domain, RpcSid sid) => sid.Equals(BuiltinSid) ? "BUILTIN" : domain;

    private bool IsWanted(SidNameUse kind) => kind switch
    {
        SidNameUse.User => kinds.HasFlag(AccountKinds.Users),
        SidNameUse.Group or SidNameUse.WellKnownGroup => kinds.HasFlag(AccountKinds.Groups),
        SidNameUse.Alias => kinds.HasFlag(AccountKinds.Aliases),
        _ => false,
    };

    private async Task FindSidAsync(
        SamHandle server, IReadOnlyList<string> domains, RpcSid sid, CancellationToken cancellationToken)
    {
        foreach (var name in domains)
        {
            var domain = await LookupDomainAsync(server, name, cancellationToken).ConfigureAwait(false);
            if (domain is not null && IsIn(sid, domain))
            {
                await TryAsync(name, "account", () => ReadAccountAsync(server, name, domain, sid, cancellationToken))
                    .ConfigureAwait(false);
                return;
            }
        }

        await FindElsewhereAsync(null, sid, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task FindNameAsync(
        SamHandle server, IReadOnlyList<string> domains, string text, CancellationToken cancellationToken)
    {
        var separator = text.IndexOf('\\', StringComparison.Ordinal);
        var part = text[(separator + 1)..];
        if (separator > 0 && text[..separator] != ".")
        {
            var wanted = text[..separator];
            domains = [.. domains.Where(d => d.Equals(wanted, StringComparison.OrdinalIgnoreCase))];
            if (domains.Count == 0)
            {
                await FindElsewhereAsync(text, null, wanted, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        foreach (var name in domains)
        {
            if (!_hasMore
                && await LookupDomainAsync(server, name, cancellationToken).ConfigureAwait(false) is { } sid)
            {
                await TryAsync(name, "domain", () => SearchAsync(server, name, sid, part, cancellationToken))
                    .ConfigureAwait(false);
            }
        }
    }

    private Task<RpcSid?> LookupDomainAsync(SamHandle server, string name, CancellationToken cancellationToken) =>
        TryAsync(name, "domain", async () =>
            (RpcSid?)await sam.LookupDomainAsync(server, name, cancellationToken).ConfigureAwait(false));

    private async Task<bool> SearchAsync(
        SamHandle server, string name, RpcSid sid, string part, CancellationToken cancellationToken)
    {
        var domain = await sam
            .OpenDomainAsync(server, sid, DomainAccess.ListAccounts | DomainAccess.Lookup, cancellationToken)
            .ConfigureAwait(false);
        await using (domain.ConfigureAwait(false))
        {
            var domainName = NameOf(name, sid);

            // Builtin has nothing but aliases.
            if (!sid.Equals(BuiltinSid))
            {
                if (kinds.HasFlag(AccountKinds.Users))
                {
                    await TryAsync(name, "users", SearchUsersAsync).ConfigureAwait(false);
                }

                if (kinds.HasFlag(AccountKinds.Groups) && !_hasMore)
                {
                    await TryAsync(name, "groups", SearchGroupsAsync).ConfigureAwait(false);
                }
            }

            if (kinds.HasFlag(AccountKinds.Aliases) && !_hasMore)
            {
                await TryAsync(name, "aliases", SearchAliasesAsync).ConfigureAwait(false);
            }

            return true;

            async Task<bool> SearchUsersAsync()
            {
                await foreach (var user in sam.GetDisplayUsersAsync(domain, cancellationToken).ConfigureAwait(false))
                {
                    if ((user.AccountControl & TrustAccounts) == 0
                        && (Matches(user.Name) || Matches(user.FullName))
                        && !Add(new FoundAccount(sid.WithRid(user.Rid), user.Name, domainName, SidNameUse.User)
                        {
                            FullName = user.FullName ?? "",
                            Description = user.Description ?? "",
                            IsDisabled = user.AccountControl.HasFlag(UserAccountControl.AccountDisabled),
                        }))
                    {
                        break;
                    }
                }

                return true;
            }

            async Task<bool> SearchGroupsAsync()
            {
                await foreach (var group in sam.GetDisplayGroupsAsync(domain, cancellationToken).ConfigureAwait(false))
                {
                    if (Matches(group.Name)
                        && !Add(new FoundAccount(sid.WithRid(group.Rid), group.Name, domainName, SidNameUse.Group)
                        {
                            Description = group.Description ?? "",
                        }))
                    {
                        break;
                    }
                }

                return true;
            }

            async Task<bool> SearchAliasesAsync()
            {
                var aliases = await sam.GetAliasesAsync(domain, cancellationToken).ConfigureAwait(false);
                foreach (var alias in aliases.Where(a => Matches(a.Name)))
                {
                    var found = new FoundAccount(sid.WithRid(alias.Rid), alias.Name, domainName, SidNameUse.Alias);
                    if (!Add(found))
                    {
                        break;
                    }

                    _accounts[^1] = await DescribeAsync(name, domain, alias.Rid, found, cancellationToken)
                        .ConfigureAwait(false);
                }

                return true;
            }
        }

        bool Matches(string? value) => value?.Contains(part, StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>Adds an account, or remembers that there was no room for it.</summary>
    private bool Add(FoundAccount account)
    {
        if (_accounts.Count == limit)
        {
            _hasMore = true;
            return false;
        }

        _accounts.Add(account);
        return true;
    }

    /// <summary>The account of the server with a SID, if there is one of the kinds wanted.</summary>
    private async Task<bool> ReadAccountAsync(
        SamHandle server, string name, RpcSid domainSid, RpcSid sid, CancellationToken cancellationToken)
    {
        var domain = await sam.OpenDomainAsync(server, domainSid, DomainAccess.Lookup, cancellationToken)
            .ConfigureAwait(false);
        await using (domain.ConfigureAwait(false))
        {
            var rid = sid.SubAuthority[^1];
            var known = (await sam.LookupRidsAsync(domain, [rid], cancellationToken).ConfigureAwait(false))[0];
            if (!IsWanted(known.Use))
            {
                return false;
            }

            var account = new FoundAccount(sid, known.Name, NameOf(name, domainSid), known.Use);
            if (known.Use == SidNameUse.User)
            {
                var user = await TryAsync(name, $"description of {known.Name}", ReadUserAsync).ConfigureAwait(false);
                if (user is not null)
                {
                    if ((user.AccountControl & TrustAccounts) != 0)
                    {
                        return false;
                    }

                    account = account with
                    {
                        FullName = user.FullName ?? "",
                        Description = user.Description ?? "",
                        IsDisabled = (user.WhichFields & AccountControlField) != 0
                            ? user.AccountControl.HasFlag(UserAccountControl.AccountDisabled)
                            : null,
                    };
                }
            }
            else
            {
                account = await DescribeAsync(name, domain, rid, account, cancellationToken).ConfigureAwait(false);
            }

            return Add(account);

            async Task<UserInformation?> ReadUserAsync()
            {
                var user = await sam
                    .OpenUserAsync(domain, rid, UserAccess.ReadGeneral | UserAccess.ReadAccount, cancellationToken)
                    .ConfigureAwait(false);
                await using (user.ConfigureAwait(false))
                {
                    return await sam.GetUserInformationAsync(user, cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    /// <summary>A group or an alias with its description, if the server lets it be read.</summary>
    private async Task<FoundAccount> DescribeAsync(
        string name, SamHandle domain, uint rid, FoundAccount account, CancellationToken cancellationToken)
    {
        var isAlias = account.Kind == SidNameUse.Alias;
        var description = await TryAsync(name, $"description of {account.Name}", async () =>
        {
            var handle = isAlias
                ? await sam.OpenAliasAsync(domain, rid, AliasAccess.ReadInformation, cancellationToken)
                    .ConfigureAwait(false)
                : await sam.OpenGroupAsync(domain, rid, GroupAccess.ReadInformation, cancellationToken)
                    .ConfigureAwait(false);
            await using (handle.ConfigureAwait(false))
            {
                return isAlias
                    ? (await sam.GetAliasInformationAsync(handle, cancellationToken).ConfigureAwait(false)).Description ?? ""
                    : (await sam.GetGroupInformationAsync(handle, cancellationToken).ConfigureAwait(false)).Description ?? "";
            }
        }).ConfigureAwait(false);
        return account with { Description = description };
    }

    /// <summary>The account with a name or a SID that is not of the server.</summary>
    private Task FindElsewhereAsync(string? name, RpcSid? sid, string? domain, CancellationToken cancellationToken) =>
        TryAsync(domain, "lookup", async () =>
        {
            if (policy is null)
            {
                throw new InvalidOperationException("the accounts of other domains need a client of MS-LSAT");
            }

            var handle = await policy.OpenPolicyAsync(PolicyAccess.LookupNames, cancellationToken)
                .ConfigureAwait(false);
            await using (handle.ConfigureAwait(false))
            {
                AccountTranslation? found = null;
                if (name is not null)
                {
                    found = (await policy.LookupNamesAsync(handle, [name], cancellationToken: cancellationToken)
                        .ConfigureAwait(false))[0];
                    sid = found.IsMapped ? found.Sid : null;
                }

                // The lookup of a name gives it as it was typed, that of a SID as it is.
                if (sid is not null)
                {
                    var named = (await policy.LookupSidsAsync(handle, [sid], cancellationToken: cancellationToken)
                        .ConfigureAwait(false))[0];
                    found = named.IsMapped ? named : found;
                }

                return found is { IsMapped: true, Sid: not null } && IsWanted(found.Use)
                    && Add(new FoundAccount(found.Sid, found.Name, found.Domain, found.Use));
            }
        });

    /// <summary>The result, or its default after a failure, which is added to the list.</summary>
    private async Task<T?> TryAsync<T>(string? domain, string operation, Func<Task<T>> read)
    {
        try
        {
            return await read().ConfigureAwait(false);
        }
        catch (Exception e) when (e is not (OperationCanceledException or OutOfMemoryException))
        {
            _failures.Add(new AccountSearchFailure(domain, operation, e));
            return default;
        }
    }
}
