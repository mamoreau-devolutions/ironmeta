using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>
/// The accounts of a server or a domain, on a connection bound to <see cref="SecurityAccountManager.Interface"/>. Open
/// the server, then a domain (<c>Builtin</c>, or the account domain), then an account in it, each with the access that
/// the calls on it need, and dispose the handles. A failed call throws an <see cref="RpcException"/> with its NTSTATUS
/// (<see cref="SamStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed partial class SamClient(RpcClient rpc)
{
    /// <summary>How many bytes a page of an enumeration should have.</summary>
    private const uint PreferredLength = 0x1_0000;

    /// <summary>How many accounts a page of display information may have.</summary>
    private const uint DisplayPage = 1000;

    /// <summary>The most entries of an enumeration: a server could otherwise send more for ever.</summary>
    private const int MaxEntries = 1 << 20;

    /// <summary>Far more pages than a server has: one that sends more would never stop.</summary>
    private const int MaxDisplayPages = 1 << 20;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>Opens the server.</summary>
    public async Task<SamHandle> OpenServerAsync(
        SamServerAccess access =
            SamServerAccess.Connect | SamServerAccess.EnumerateDomains | SamServerAccess.LookupDomain,
        CancellationToken cancellationToken = default)
    {
        var (server, status) = await Rpc.CallAsync(Connect, (null, (uint)access), cancellationToken)
            .ConfigureAwait(false);
        return Opened(Connect.Name, server, status);
    }

    /// <summary>The names of the domains: the account domain and <c>Builtin</c>.</summary>
    public async Task<IReadOnlyList<string>> GetDomainsAsync(
        SamHandle server, CancellationToken cancellationToken = default)
    {
        var entries = await EnumerateAsync(EnumerateDomainsInSamServer, server, cancellationToken)
            .ConfigureAwait(false);
        return [.. entries.Select(e => e.Name)];
    }

    /// <summary>The SID of a domain of the server.</summary>
    public async Task<RpcSid> LookupDomainAsync(
        SamHandle server, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(name);
        var (sid, status) = await Rpc.CallAsync(LookupDomainInSamServer, (server.Value, name), cancellationToken)
            .ConfigureAwait(false);
        return Returned(LookupDomainInSamServer.Name, sid, status);
    }

    public async Task<SamHandle> OpenDomainAsync(
        SamHandle server, RpcSid sid, DomainAccess access, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(sid);
        var (domain, status) = await Rpc.CallAsync(OpenDomain, (server.Value, (uint)access, sid), cancellationToken)
            .ConfigureAwait(false);
        return Opened(OpenDomain.Name, domain, status);
    }

    /// <summary>
    /// The user accounts of a domain, those of computers included, with <see cref="DomainAccess.ListAccounts"/>.
    /// </summary>
    /// <param name="domain">The domain.</param>
    /// <param name="filter">Only the accounts with one of these bits; all by default.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<SamEntry>> GetUsersAsync(
        SamHandle domain,
        UserAccountControl filter = UserAccountControl.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        return EnumerateAsync(
            EnumerateUsersInDomain.Name,
            context => Rpc.CallAsync(
                EnumerateUsersInDomain, (domain.Value, context, (uint)filter, PreferredLength), cancellationToken));
    }

    /// <summary>The (global) groups of a domain, with <see cref="DomainAccess.ListAccounts"/>.</summary>
    public Task<IReadOnlyList<SamEntry>> GetGroupsAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        EnumerateAsync(EnumerateGroupsInDomain, domain, cancellationToken);

    /// <summary>The aliases (local groups) of a domain, with <see cref="DomainAccess.ListAccounts"/>.</summary>
    public Task<IReadOnlyList<SamEntry>> GetAliasesAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        EnumerateAsync(EnumerateAliasesInDomain, domain, cancellationToken);

    /// <summary>
    /// The users of a domain with their full names and descriptions, by name and without the accounts of computers,
    /// with <see cref="DomainAccess.ListAccounts"/>. The pages are read as the loop goes on.
    /// </summary>
    public IAsyncEnumerable<DisplayUser> GetDisplayUsersAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        EnumerateDisplayAsync(
            domain,
            DisplayInfoBuffer.UsersClass,
            buffer => (buffer as DisplayInfoBuffer.Users)?.Entries,
            user => user.Index,
            cancellationToken);

    /// <summary>
    /// The (global) groups of a domain with their descriptions, by name, with
    /// <see cref="DomainAccess.ListAccounts"/>. The pages are read as the loop goes on.
    /// </summary>
    public IAsyncEnumerable<DisplayGroup> GetDisplayGroupsAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        EnumerateDisplayAsync(
            domain,
            DisplayInfoBuffer.GroupsClass,
            buffer => (buffer as DisplayInfoBuffer.Groups)?.Entries,
            group => group.Index,
            cancellationToken);

    /// <summary>
    /// Finds the accounts of the server, in its account domain and in <c>Builtin</c>, by a part of their names.
    /// </summary>
    /// <remarks>
    /// This is for the accounts of one computer: it reads all the names. A domain with many accounts is for LDAP.
    /// <para>
    /// Accounts of computers are left out. What the server refuses to a caller is in
    /// <see cref="AccountSearch.Failures"/>, next to what was found; only a server that does not even name its domains
    /// is an error.
    /// </para>
    /// </remarks>
    /// <param name="text">
    /// A part of the name or of the full name, in any case; empty for every account. <c>DOMAIN\part</c> looks in that
    /// domain of the server only. A SID, or <c>DOMAIN\name</c> with a domain that is not of the server, finds that
    /// one account.
    /// </param>
    /// <param name="kinds">What to look for.</param>
    /// <param name="limit">The most accounts to return.</param>
    /// <param name="policy">
    /// A client of MS-LSAT on the same server, on a connection of its own, for the SIDs and the names of other domains.
    /// Without it they are a failure.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public Task<AccountSearch> FindAccountsAsync(
        string text,
        AccountKinds kinds = AccountKinds.All,
        int limit = 100,
        LsaClient? policy = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        return new AccountFinder(this, policy, kinds, limit).FindAsync(text.Trim(), cancellationToken);
    }

    /// <summary>
    /// Finds accounts by name, with <see cref="DomainAccess.Lookup"/>: one result for each name, in order.
    /// </summary>
    public async Task<IReadOnlyList<SamLookup>> LookupNamesAsync(
        SamHandle domain, IReadOnlyList<string> names, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(names);
        var found = new List<SamLookup>(names.Count);
        foreach (var batch in names.Chunk(MaxLookup))
        {
            var (rids, uses, status) = await Rpc.CallAsync(
                LookupNamesInDomain,
                (domain.Value, (uint)batch.Length, new ConformantVaryingArray<string?>(batch, MaxLookup)),
                cancellationToken).ConfigureAwait(false);
            CheckLookup(LookupNamesInDomain.Name, status);

            // Nothing comes back when no name was found.
            var count = Math.Min(rids.Length, uses.Length);
            found.AddRange(batch.Select((name, i) => i < count
                ? new SamLookup(rids[i], name, (SidNameUse)uses[i])
                : new SamLookup(0, name, SidNameUse.Unknown)));
        }

        return found;
    }

    /// <summary>
    /// Finds accounts by RID, with <see cref="DomainAccess.Lookup"/>: one result for each RID, in order.
    /// </summary>
    public async Task<IReadOnlyList<SamLookup>> LookupRidsAsync(
        SamHandle domain, IReadOnlyList<uint> rids, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(rids);
        var found = new List<SamLookup>(rids.Count);
        foreach (var batch in rids.Chunk(MaxLookup))
        {
            var (names, uses, status) = await Rpc.CallAsync(
                LookupIdsInDomain,
                (domain.Value, (uint)batch.Length, new ConformantVaryingArray<uint>(batch, MaxLookup)),
                cancellationToken).ConfigureAwait(false);
            CheckLookup(LookupIdsInDomain.Name, status);
            var count = Math.Min(names.Length, uses.Length);
            found.AddRange(batch.Select((rid, i) => i < count
                ? new SamLookup(rid, names[i] ?? "", (SidNameUse)uses[i])
                : new SamLookup(rid, "", SidNameUse.Unknown)));
        }

        return found;
    }

    /// <summary>
    /// The password policy of a domain, with <see cref="DomainAccess.ReadPasswordParameters"/>.
    /// </summary>
    public async Task<DomainPasswordPolicy> GetPasswordPolicyAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        (await QueryDomainAsync<DomainInfoBuffer.Password>(domain, DomainInfoBuffer.PasswordClass, cancellationToken)
            .ConfigureAwait(false)).Value;

    /// <summary>
    /// The lockout policy of a domain, with <see cref="DomainAccess.ReadPasswordParameters"/>.
    /// </summary>
    public async Task<DomainLockoutPolicy> GetLockoutPolicyAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        (await QueryDomainAsync<DomainInfoBuffer.Lockout>(domain, DomainInfoBuffer.LockoutClass, cancellationToken)
            .ConfigureAwait(false)).Value;

    /// <summary>
    /// The name of a domain and how many accounts it has, with <see cref="DomainAccess.ReadOtherParameters"/>.
    /// </summary>
    public async Task<DomainInformation> GetDomainInformationAsync(
        SamHandle domain, CancellationToken cancellationToken = default) =>
        (await QueryDomainAsync<DomainInfoBuffer.General>(domain, DomainInfoBuffer.GeneralClass, cancellationToken)
            .ConfigureAwait(false)).Value;

    public Task<SamHandle> OpenUserAsync(
        SamHandle domain, uint rid, UserAccess access, CancellationToken cancellationToken = default) =>
        OpenAsync(OpenUser, domain, rid, (uint)access, cancellationToken);

    public Task<SamHandle> OpenGroupAsync(
        SamHandle domain, uint rid, GroupAccess access, CancellationToken cancellationToken = default) =>
        OpenAsync(OpenGroup, domain, rid, (uint)access, cancellationToken);

    public Task<SamHandle> OpenAliasAsync(
        SamHandle domain, uint rid, AliasAccess access, CancellationToken cancellationToken = default) =>
        OpenAsync(OpenAlias, domain, rid, (uint)access, cancellationToken);

    /// <summary>
    /// What the access of the handle lets the caller read of a user: <see cref="UserAccess.ReadGeneral"/>,
    /// <see cref="UserAccess.ReadPreferences"/>, <see cref="UserAccess.ReadLogon"/>,
    /// <see cref="UserAccess.ReadAccount"/>.
    /// </summary>
    public async Task<UserInformation> GetUserInformationAsync(
        SamHandle user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        var (buffer, status) = await Rpc
            .CallAsync(QueryInformationUser2, (user.Value, UserInfoBuffer.AllClass), cancellationToken)
            .ConfigureAwait(false);
        return Returned<UserInfoBuffer.All>(QueryInformationUser2.Name, buffer, status).Value;
    }

    /// <summary>The (global) groups that a user is a member of, with <see cref="UserAccess.ListGroups"/>.</summary>
    public async Task<IReadOnlyList<GroupMembership>> GetUserGroupsAsync(
        SamHandle user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        var (groups, status) = await Rpc.CallAsync(GetGroupsForUser, user.Value, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetGroupsForUser.Name, status);
        return groups ?? [];
    }

    /// <summary>A group, with <see cref="GroupAccess.ReadInformation"/>.</summary>
    public async Task<GroupInformation> GetGroupInformationAsync(
        SamHandle group, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        var (buffer, status) = await Rpc
            .CallAsync(QueryInformationGroup, (group.Value, GroupInfoBuffer.GeneralClass), cancellationToken)
            .ConfigureAwait(false);
        return Returned<GroupInfoBuffer.General>(QueryInformationGroup.Name, buffer, status).Value;
    }

    /// <summary>
    /// The members of a group, which are accounts of its domain, with <see cref="GroupAccess.ListMembers"/>.
    /// </summary>
    public async Task<IReadOnlyList<GroupMembership>> GetGroupMembersAsync(
        SamHandle group, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        var (members, status) = await Rpc.CallAsync(GetMembersInGroup, group.Value, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetMembersInGroup.Name, status);
        var attributes = members?.Attributes ?? [];
        return
        [
            .. (members?.Rids ?? []).Select((rid, i) => new GroupMembership
            {
                Rid = rid,
                Attributes = i < attributes.Length ? (GroupAttributes)attributes[i] : GroupAttributes.None,
            }),
        ];
    }

    /// <summary>An alias, with <see cref="AliasAccess.ReadInformation"/>.</summary>
    public async Task<AliasInformation> GetAliasInformationAsync(
        SamHandle alias, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alias);
        var (buffer, status) = await Rpc
            .CallAsync(QueryInformationAlias, (alias.Value, AliasInfoBuffer.GeneralClass), cancellationToken)
            .ConfigureAwait(false);
        return Returned<AliasInfoBuffer.General>(QueryInformationAlias.Name, buffer, status).Value;
    }

    /// <summary>
    /// The members of an alias, which can be from any domain, with <see cref="AliasAccess.ListMembers"/>.
    /// </summary>
    public async Task<IReadOnlyList<RpcSid>> GetAliasMembersAsync(
        SamHandle alias, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alias);
        var (members, status) = await Rpc.CallAsync(GetMembersInAlias, alias.Value, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetMembersInAlias.Name, status);
        return [.. members.OfType<RpcSid>()];
    }

    /// <summary>
    /// The RIDs of the aliases of a domain that hold any of <paramref name="sids"/> directly, with
    /// <see cref="DomainAccess.GetAliasMembership"/>.
    /// </summary>
    public async Task<IReadOnlyList<uint>> GetAliasMembershipAsync(
        SamHandle domain, IReadOnlyCollection<RpcSid> sids, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(sids);
        var (rids, status) = await Rpc.CallAsync(GetAliasMembership, (domain.Value, [.. sids]), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetAliasMembership.Name, status);
        return rids;
    }

    /// <summary>
    /// Creates a user account, disabled and without a password, with <see cref="DomainAccess.CreateUser"/>.
    /// </summary>
    /// <param name="domain">The domain.</param>
    /// <param name="name">The name of the account.</param>
    /// <param name="access">What the returned handle allows.</param>
    /// <param name="accountType">The kind of account.</param>
    /// <param name="cancellationToken">Cancels the call; the account may have been created.</param>
    public async Task<(SamHandle User, uint Rid)> CreateUserAsync(
        SamHandle domain,
        string name,
        UserAccess access,
        UserAccountControl accountType = UserAccountControl.NormalAccount,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(name);
        var (user, _, rid, status) = await Rpc
            .CallAsync(CreateUser2InDomain, (domain.Value, name, (uint)accountType, (uint)access), cancellationToken)
            .ConfigureAwait(false);
        return (Opened(CreateUser2InDomain.Name, user, status), rid);
    }

    /// <summary>
    /// Creates a (global) group, with <see cref="DomainAccess.CreateGroup"/>. Only domain controllers allow it.
    /// </summary>
    public Task<(SamHandle Group, uint Rid)> CreateGroupAsync(
        SamHandle domain, string name, GroupAccess access, CancellationToken cancellationToken = default) =>
        CreateAsync(CreateGroupInDomain, domain, name, (uint)access, cancellationToken);

    /// <summary>
    /// Creates an alias, which is a domain-local group on a domain controller, with
    /// <see cref="DomainAccess.CreateAlias"/>.
    /// </summary>
    public Task<(SamHandle Alias, uint Rid)> CreateAliasAsync(
        SamHandle domain, string name, AliasAccess access, CancellationToken cancellationToken = default) =>
        CreateAsync(CreateAliasInDomain, domain, name, (uint)access, cancellationToken);

    /// <summary>Deletes a user account and closes its handle, with <see cref="UserAccess.Delete"/>.</summary>
    public Task DeleteUserAsync(SamHandle user, CancellationToken cancellationToken = default) =>
        DeleteAsync(DeleteUser, user, cancellationToken);

    /// <summary>
    /// Deletes a group, which must have no members, and closes its handle, with <see cref="GroupAccess.Delete"/>.
    /// </summary>
    public Task DeleteGroupAsync(SamHandle group, CancellationToken cancellationToken = default) =>
        DeleteAsync(DeleteGroup, group, cancellationToken);

    /// <summary>Deletes an alias and closes its handle, with <see cref="AliasAccess.Delete"/>.</summary>
    public Task DeleteAliasAsync(SamHandle alias, CancellationToken cancellationToken = default) =>
        DeleteAsync(DeleteAlias, alias, cancellationToken);

    /// <summary>Changes the full name of a user, with <see cref="UserAccess.WriteAccount"/>.</summary>
    public Task SetUserFullNameAsync(
        SamHandle user, string fullName, CancellationToken cancellationToken = default) =>
        SetUserAsync(user, new UserInfoBuffer.FullName(NotNull(fullName)), cancellationToken);

    /// <summary>Changes the description of a user, with <see cref="UserAccess.WriteAccount"/>.</summary>
    public Task SetUserDescriptionAsync(
        SamHandle user, string description, CancellationToken cancellationToken = default) =>
        SetUserAsync(user, new UserInfoBuffer.AdminComment(NotNull(description)), cancellationToken);

    /// <summary>
    /// Replaces all the bits of a user account, with <see cref="UserAccess.WriteAccount"/>: change those that
    /// <see cref="UserInformation.AccountControl"/> gives.
    /// </summary>
    public Task SetUserAccountControlAsync(
        SamHandle user, UserAccountControl accountControl, CancellationToken cancellationToken = default) =>
        SetUserAsync(user, new UserInfoBuffer.Control(accountControl), cancellationToken);

    /// <summary>
    /// Sets the password of a user, without the old one, with <see cref="UserAccess.ForcePasswordChange"/>.
    /// </summary>
    /// <remarks>
    /// The password is encrypted with the session key of SMB, so the connection has to be a named pipe, in an SMB session
    /// that is neither anonymous nor a guest's. The server needs the AES encryption of passwords, which Windows has since
    /// its updates of July 2021; an older one answers <c>STATUS_INVALID_INFO_CLASS</c>.
    /// </remarks>
    /// <param name="user">The user.</param>
    /// <param name="password">The password, of <see cref="EncryptedPassword.MaxLength"/> characters at most.</param>
    /// <param name="isExpired">Whether the user has to change it at the next logon.</param>
    /// <param name="cancellationToken">Cancels the call; the password may have changed then.</param>
    /// <exception cref="InvalidOperationException">The connection has no session key. Nothing is sent.</exception>
    public Task SetUserPasswordAsync(
        SamHandle user, string password, bool isExpired = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(password);
        var key = Rpc.GetSessionKey()
            ?? throw new InvalidOperationException(
                "a password is only set over a named pipe, whose SMB session has a session key");
        UserPassword encrypted;
        try
        {
            encrypted = new UserPassword { Password = EncryptedPassword.Encrypt(password, key), IsExpired = isExpired };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return SetUserAsync(user, new UserInfoBuffer.Password(encrypted), cancellationToken);
    }

    /// <summary>Renames an alias, with <see cref="AliasAccess.WriteAccount"/>.</summary>
    public Task SetAliasNameAsync(SamHandle alias, string name, CancellationToken cancellationToken = default) =>
        SetAliasAsync(alias, new AliasInfoBuffer.AliasName(NotNull(name)), cancellationToken);

    /// <summary>Changes the description of an alias, with <see cref="AliasAccess.WriteAccount"/>.</summary>
    public Task SetAliasDescriptionAsync(
        SamHandle alias, string description, CancellationToken cancellationToken = default) =>
        SetAliasAsync(alias, new AliasInfoBuffer.AdminComment(NotNull(description)), cancellationToken);

    /// <summary>Adds an account of the domain of a group to it, with <see cref="GroupAccess.AddMember"/>.</summary>
    public Task AddGroupMemberAsync(
        SamHandle group,
        uint rid,
        GroupAttributes attributes =
            GroupAttributes.Mandatory | GroupAttributes.EnabledByDefault | GroupAttributes.Enabled,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        return ActAsync(AddMemberToGroup, (group.Value, rid, (uint)attributes), cancellationToken);
    }

    /// <summary>With <see cref="GroupAccess.RemoveMember"/>.</summary>
    public Task RemoveGroupMemberAsync(SamHandle group, uint rid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        return ActAsync(RemoveMemberFromGroup, (group.Value, rid), cancellationToken);
    }

    /// <summary>With <see cref="AliasAccess.AddMember"/>.</summary>
    public Task AddAliasMemberAsync(SamHandle alias, RpcSid member, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alias);
        ArgumentNullException.ThrowIfNull(member);
        return ActAsync(AddMemberToAlias, (alias.Value, member), cancellationToken);
    }

    /// <summary>With <see cref="AliasAccess.RemoveMember"/>.</summary>
    public Task RemoveAliasMemberAsync(SamHandle alias, RpcSid member, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alias);
        ArgumentNullException.ThrowIfNull(member);
        return ActAsync(RemoveMemberFromAlias, (alias.Value, member), cancellationToken);
    }

    /// <summary>Lookups succeed when entries are not found: their <see cref="SidNameUse"/> says so.</summary>
    private static void CheckLookup(string operation, uint status)
    {
        if (status is not (SamStatus.SomeNotMapped or SamStatus.NoneMapped))
        {
            RpcException.ThrowIfFailed(operation, status);
        }
    }

    private static T NotNull<T>(T value)
        where T : class => value ?? throw new ArgumentNullException(nameof(value));

    /// <summary>What an operation that succeeded must return.</summary>
    private static T Returned<T>(string operation, object? value, uint status)
        where T : class
    {
        RpcException.ThrowIfFailed(operation, status);
        return value as T ?? throw new WireFormatException($"{operation} did not return what it was asked for");
    }

    private static T Returned<T>(string operation, T? value, uint status)
        where T : class => Returned<T>(operation, (object?)value, status);

    private SamHandle Opened(string operation, ContextHandle handle, uint status)
    {
        RpcException.ThrowIfFailed(operation, status);
        return new SamHandle(Rpc, handle);
    }

    private Task<IReadOnlyList<SamEntry>> EnumerateAsync(
        RpcOperation<
            (ContextHandle, uint, uint), (uint Context, SamEntry[]? Entries, uint Count, uint Status)> operation,
        SamHandle handle,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return EnumerateAsync(
            operation.Name,
            context => Rpc.CallAsync(operation, (handle.Value, context, PreferredLength), cancellationToken));
    }

    /// <summary>All the entries, page by page.</summary>
    private static async Task<IReadOnlyList<SamEntry>> EnumerateAsync(
        string operation, Func<uint, Task<(uint Context, SamEntry[]? Entries, uint Count, uint Status)>> getPage)
    {
        var entries = new List<SamEntry>();
        var context = 0u;
        while (true)
        {
            var page = await getPage(context).ConfigureAwait(false);
            entries.AddRange(page.Entries ?? []);
            if (entries.Count > MaxEntries)
            {
                throw new WireFormatException($"{operation} did not end after {MaxEntries} entries");
            }

            // Without entries or a new context, the server would send the same page for ever.
            var hasProgressed = page.Entries is { Length: > 0 } && page.Context != context;
            if (page.Status != SamStatus.MoreEntries || !hasProgressed)
            {
                RpcException.ThrowIfFailed(operation, page.Status);
                return entries;
            }

            context = page.Context;
        }
    }

    /// <summary>
    /// All the accounts, page by page. Each page starts after the index of the last account of the one before.
    /// </summary>
    private async IAsyncEnumerable<T> EnumerateDisplayAsync<T>(
        SamHandle domain,
        ushort level,
        Func<DisplayInfoBuffer, T[]?> getEntries,
        Func<T, uint> getIndex,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domain);
        var index = 0u;
        for (var count = 1; ; count++)
        {
            var (_, _, buffer, status) = await Rpc.CallAsync(
                QueryDisplayInformation3,
                (domain.Value, level, index, DisplayPage, PreferredLength),
                cancellationToken).ConfigureAwait(false);
            if (status == SamStatus.NoMoreEntries)
            {
                yield break;
            }

            if (status != SamStatus.MoreEntries)
            {
                RpcException.ThrowIfFailed(QueryDisplayInformation3.Name, status);
            }

            var entries = getEntries(buffer)
                ?? throw new WireFormatException($"{QueryDisplayInformation3.Name} returned another kind of account");
            foreach (var entry in entries)
            {
                yield return entry;
            }

            if (status == 0)
            {
                yield break;
            }

            // Without entries or a new index, the server would send the same page for ever.
            var next = entries.Length > 0 ? getIndex(entries[^1]) : index;
            if (next == index || count == MaxDisplayPages)
            {
                RpcException.ThrowIfFailed(QueryDisplayInformation3.Name, status);
            }

            index = next;
        }
    }

    private async Task<T> QueryDomainAsync<T>(SamHandle domain, ushort level, CancellationToken cancellationToken)
        where T : DomainInfoBuffer
    {
        ArgumentNullException.ThrowIfNull(domain);
        var (buffer, status) = await Rpc.CallAsync(QueryInformationDomain2, (domain.Value, level), cancellationToken)
            .ConfigureAwait(false);
        return Returned<T>(QueryInformationDomain2.Name, buffer, status);
    }

    private async Task<SamHandle> OpenAsync(
        RpcOperation<(ContextHandle, uint, uint), (ContextHandle Handle, uint Status)> operation,
        SamHandle domain,
        uint rid,
        uint access,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domain);
        var (handle, status) = await Rpc.CallAsync(operation, (domain.Value, access, rid), cancellationToken)
            .ConfigureAwait(false);
        return Opened(operation.Name, handle, status);
    }

    private async Task<(SamHandle Handle, uint Rid)> CreateAsync(
        RpcOperation<(ContextHandle, string?, uint), (ContextHandle Handle, uint Rid, uint Status)> operation,
        SamHandle domain,
        string name,
        uint access,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(name);
        var (handle, rid, status) = await Rpc.CallAsync(operation, (domain.Value, name, access), cancellationToken)
            .ConfigureAwait(false);
        return (Opened(operation.Name, handle, status), rid);
    }

    private async Task DeleteAsync(
        RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> operation,
        SamHandle handle,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(handle);
        var (_, status) = await Rpc.CallAsync(operation, handle.Value, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
        handle.SetClosed();
    }

    private Task SetUserAsync(SamHandle user, UserInfoBuffer buffer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        var level = (ushort)UserInfoBuffer.Ndr.DiscriminantOf(buffer);
        return ActAsync(SetInformationUser2, (user.Value, level, buffer), cancellationToken);
    }

    private Task SetAliasAsync(SamHandle alias, AliasInfoBuffer buffer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(alias);
        var level = (ushort)AliasInfoBuffer.Ndr.DiscriminantOf(buffer);
        return ActAsync(SetInformationAlias, (alias.Value, level, buffer), cancellationToken);
    }

    private async Task ActAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
    {
        var status = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
    }
}
