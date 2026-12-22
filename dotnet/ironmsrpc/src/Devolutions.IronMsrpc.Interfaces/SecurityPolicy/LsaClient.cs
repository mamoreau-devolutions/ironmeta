using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using Lsa = Devolutions.IronMsrpc.Interfaces.SecurityPolicy.LocalSecurityAuthority;

namespace Devolutions.IronMsrpc.Interfaces.SecurityPolicy;

/// <summary>
/// The names, SIDs, rights and trusts that a server knows, on a connection bound to
/// <see cref="LocalSecurityAuthority.Interface"/>. Open the policy with the access that the calls on it need, and
/// dispose its handle. Windows takes these calls on the named pipe <see cref="LocalSecurityAuthority.Pipe"/> only, and
/// denies them over TCP. A failed call throws an <see cref="RpcException"/> with its NTSTATUS
/// (<see cref="LsaStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class LsaClient(RpcClient rpc)
{
    /// <summary>How many bytes a page of an enumeration should have.</summary>
    private const uint PreferredLength = 0x1_0000;

    /// <summary>Far more entries than a server has: one that returns more would never stop.</summary>
    private const int MaxEntries = 1 << 20;

    /// <summary>The most parts that a SID has after its authority.</summary>
    private const int MaxSubAuthorities = 15;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>Opens the policy of the server. The default access is enough for lookups and all that reads.</summary>
    public async Task<LsaHandle> OpenPolicyAsync(
        PolicyAccess access = PolicyAccess.ViewLocalInformation | PolicyAccess.LookupNames,
        CancellationToken cancellationToken = default)
    {
        var (policy, status) = await Rpc
            .CallAsync(Lsa.OpenPolicy2, (null, new ObjectAttributes(), (uint)access), cancellationToken)
            .ConfigureAwait(false);
        return Opened(Lsa.OpenPolicy2.Name, policy, status);
    }

    /// <summary>
    /// Names the owners of SIDs, however many: one result for each SID, in order. Those that the server does not know
    /// are not an error (<see cref="AccountTranslation.IsMapped"/>). With <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    /// <param name="policy">The policy.</param>
    /// <param name="sids">The SIDs.</param>
    /// <param name="level">Where to look.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public Task<IReadOnlyList<AccountTranslation>> LookupSidsAsync(
        LsaHandle policy,
        IReadOnlyCollection<RpcSid> sids,
        LookupLevel level = LookupLevel.Workstation,
        CancellationToken cancellationToken = default) => LookupAsync(
        policy,
        sids,
        batch => Rpc.CallAsync(
            Lsa.LookupSids2,
            (policy.Value, batch, null, (ushort)level, 0, 0, Lsa.ClientRevision),
            cancellationToken),
        Lsa.LookupSids2.Name,
        Translate);

    /// <summary>
    /// The same with <c>LsarLookupSids</c>, for servers that lack <c>LsarLookupSids2</c>.
    /// </summary>
    public Task<IReadOnlyList<AccountTranslation>> LookupSidsV1Async(
        LsaHandle policy,
        IReadOnlyCollection<RpcSid> sids,
        LookupLevel level = LookupLevel.Workstation,
        CancellationToken cancellationToken = default) => LookupAsync(
        policy,
        sids,
        batch => Rpc.CallAsync(
            Lsa.LookupSids, (policy.Value, batch, null, (ushort)level, 0), cancellationToken),
        Lsa.LookupSids.Name,
        Translate);

    /// <summary>
    /// Finds accounts, groups and domains by name, however many: one result for each name, in order. Those that the
    /// server does not know are not an error (<see cref="AccountTranslation.IsMapped"/>). With
    /// <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    /// <param name="policy">The policy.</param>
    /// <param name="names">As <c>name</c>, <c>DOMAIN\name</c> or <c>name@domain</c>.</param>
    /// <param name="level">Where to look.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public Task<IReadOnlyList<AccountTranslation>> LookupNamesAsync(
        LsaHandle policy,
        IReadOnlyCollection<string> names,
        LookupLevel level = LookupLevel.Workstation,
        CancellationToken cancellationToken = default) => LookupAsync(
        policy,
        names,
        batch => Rpc.CallAsync(
            Lsa.LookupNames3,
            (policy.Value, (uint)batch.Length, batch, null, (ushort)level, 0, 0, Lsa.ClientRevision),
            cancellationToken),
        Lsa.LookupNames3.Name,
        Translate);

    /// <summary>
    /// The same with <c>LsarLookupNames</c>, for servers that lack <c>LsarLookupNames3</c>. The SIDs are made of those
    /// of the domains and of RIDs.
    /// </summary>
    public Task<IReadOnlyList<AccountTranslation>> LookupNamesV1Async(
        LsaHandle policy,
        IReadOnlyCollection<string> names,
        LookupLevel level = LookupLevel.Workstation,
        CancellationToken cancellationToken = default) => LookupAsync(
        policy,
        names,
        batch => Rpc.CallAsync(
            Lsa.LookupNames,
            (policy.Value, (uint)batch.Length, batch, null, (ushort)level, 0),
            cancellationToken),
        Lsa.LookupNames.Name,
        Translate);

    /// <summary>The names of the caller and of its domain, as the server sees them.</summary>
    public async Task<(string UserName, string? Domain)> GetUserNameAsync(CancellationToken cancellationToken = default)
    {
        var (user, domain, status) = await Rpc
            .CallAsync(Lsa.GetUserName, (null, null, new NamePointer()), cancellationToken).ConfigureAwait(false);
        return (Returned(Lsa.GetUserName.Name, user, status), domain?.Name);
    }

    /// <summary>
    /// The domain or workgroup that the server is a member of, with <see cref="PolicyAccess.ViewLocalInformation"/>.
    /// </summary>
    public async Task<PolicyDomain> GetPrimaryDomainAsync(
        LsaHandle policy, CancellationToken cancellationToken = default) =>
        (await QueryAsync<PolicyInformation.PrimaryDomain>(
            policy, PolicyInformation.PrimaryDomainClass, cancellationToken).ConfigureAwait(false)).Value;

    /// <summary>
    /// The domain of the server's own accounts: itself, or the domain for a domain controller. With
    /// <see cref="PolicyAccess.ViewLocalInformation"/>.
    /// </summary>
    public async Task<PolicyDomain> GetAccountDomainAsync(
        LsaHandle policy, CancellationToken cancellationToken = default) =>
        (await QueryAsync<PolicyInformation.AccountDomain>(
            policy, PolicyInformation.AccountDomainClass, cancellationToken).ConfigureAwait(false)).Value;

    /// <summary>
    /// The Active Directory domain that the server is a member of, with
    /// <see cref="PolicyAccess.ViewLocalInformation"/>.
    /// </summary>
    public async Task<PolicyDnsDomain> GetDnsDomainAsync(
        LsaHandle policy, CancellationToken cancellationToken = default) =>
        (await QueryAsync<PolicyInformation.DnsDomain>(
            policy, PolicyInformation.DnsDomainClass, cancellationToken).ConfigureAwait(false)).Value;

    /// <summary>
    /// The accounts that hold a privilege (<c>SeBackupPrivilege</c>) or a logon right
    /// (<c>SeRemoteInteractiveLogonRight</c>), with <see cref="PolicyAccess.ViewLocalInformation"/> and
    /// <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    public async Task<IReadOnlyList<RpcSid>> GetAccountsWithRightAsync(
        LsaHandle policy, string right, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(right);
        var (accounts, status) = await Rpc
            .CallAsync(Lsa.EnumerateAccountsWithUserRight, (policy.Value, right), cancellationToken)
            .ConfigureAwait(false);
        if (status == LsaStatus.NoMoreEntries)
        {
            return [];
        }

        RpcException.ThrowIfFailed(Lsa.EnumerateAccountsWithUserRight.Name, status);
        return [.. accounts.OfType<RpcSid>()];
    }

    /// <summary>
    /// The privileges and logon rights given to a SID itself, not through its groups, with
    /// <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    public async Task<IReadOnlyList<string>> GetAccountRightsAsync(
        LsaHandle policy, RpcSid sid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sid);
        var (rights, status) = await Rpc
            .CallAsync(Lsa.EnumerateAccountRights, (policy.Value, sid), cancellationToken).ConfigureAwait(false);
        if (status == LsaStatus.ObjectNameNotFound)
        {
            return [];
        }

        RpcException.ThrowIfFailed(Lsa.EnumerateAccountRights.Name, status);
        return [.. rights.OfType<string>()];
    }

    /// <summary>
    /// Gives privileges and logon rights to a SID, and creates its account object, with
    /// <see cref="PolicyAccess.LookupNames"/> and <see cref="PolicyAccess.CreateAccount"/>.
    /// </summary>
    public Task AddAccountRightsAsync(
        LsaHandle policy, RpcSid sid, IReadOnlyCollection<string> rights, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sid);
        return ActAsync(Lsa.AddAccountRights, (policy.Value, sid, NotNull(rights)), cancellationToken);
    }

    /// <summary>
    /// Takes privileges and logon rights from a SID, with <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    public Task RemoveAccountRightsAsync(
        LsaHandle policy, RpcSid sid, IReadOnlyCollection<string> rights, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sid);
        return ActAsync(Lsa.RemoveAccountRights, (policy.Value, sid, false, NotNull(rights)), cancellationToken);
    }

    /// <summary>Takes every privilege and logon right from a SID, and deletes its account object.</summary>
    public Task RemoveAllAccountRightsAsync(
        LsaHandle policy, RpcSid sid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sid);
        return ActAsync(Lsa.RemoveAccountRights, (policy.Value, sid, true, []), cancellationToken);
    }

    /// <summary>
    /// The SIDs of all the account objects, those that were given privileges or rights, with
    /// <see cref="PolicyAccess.ViewLocalInformation"/>.
    /// </summary>
    public async Task<IReadOnlyList<RpcSid>> GetAccountsAsync(
        LsaHandle policy, CancellationToken cancellationToken = default) =>
        [.. (await EnumerateAsync(Lsa.EnumerateAccounts, policy, cancellationToken).ConfigureAwait(false))
            .OfType<RpcSid>()];

    /// <summary>
    /// The domains that this one trusts or that trust it, with <see cref="PolicyAccess.ViewLocalInformation"/>.
    /// </summary>
    public Task<IReadOnlyList<TrustedDomain>> GetTrustedDomainsAsync(
        LsaHandle policy, CancellationToken cancellationToken = default) =>
        EnumerateAsync(Lsa.EnumerateTrustedDomainsEx, policy, cancellationToken);

    /// <summary>
    /// Creates the account object of a SID, which holds its privileges and logon rights, with
    /// <see cref="PolicyAccess.CreateAccount"/>.
    /// </summary>
    public Task<LsaHandle> CreateAccountAsync(
        LsaHandle policy, RpcSid sid, LsaAccountAccess access, CancellationToken cancellationToken = default) =>
        OpenAsync(Lsa.CreateAccount, policy, sid, access, cancellationToken);

    /// <summary>
    /// Opens the account object of a SID. Fails with <see cref="LsaStatus.ObjectNameNotFound"/> if it was given
    /// nothing.
    /// </summary>
    public Task<LsaHandle> OpenAccountAsync(
        LsaHandle policy, RpcSid sid, LsaAccountAccess access, CancellationToken cancellationToken = default) =>
        OpenAsync(Lsa.OpenAccount, policy, sid, access, cancellationToken);

    /// <summary>The privileges of an account object, with <see cref="LsaAccountAccess.View"/>.</summary>
    public async Task<IReadOnlyList<AccountPrivilege>> GetAccountPrivilegesAsync(
        LsaHandle account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        var (set, status) = await Rpc
            .CallAsync(Lsa.EnumeratePrivilegesAccount, account.Value, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Lsa.EnumeratePrivilegesAccount.Name, status);
        return set?.Privileges ?? [];
    }

    /// <summary>The logon rights of an account object, with <see cref="LsaAccountAccess.View"/>.</summary>
    public async Task<SystemAccess> GetSystemAccessAsync(
        LsaHandle account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        var (access, status) = await Rpc
            .CallAsync(Lsa.GetSystemAccessAccount, account.Value, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Lsa.GetSystemAccessAccount.Name, status);
        return (SystemAccess)access;
    }

    /// <summary>
    /// Replaces the logon rights of an account object, with <see cref="LsaAccountAccess.AdjustSystemAccess"/>.
    /// </summary>
    public Task SetSystemAccessAsync(
        LsaHandle account, SystemAccess access, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        return ActAsync(Lsa.SetSystemAccessAccount, (account.Value, (uint)access), cancellationToken);
    }

    /// <summary>
    /// Deletes an account object, with its privileges and rights, and closes its handle, with
    /// <see cref="LsaAccountAccess.Delete"/>. The user or group that it is about stays.
    /// </summary>
    public async Task DeleteAccountAsync(LsaHandle account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        var (_, status) = await Rpc.CallAsync(Lsa.DeleteObject, account.Value, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(Lsa.DeleteObject.Name, status);
        account.SetClosed();
    }

    /// <summary>
    /// The number of a privilege (<c>SeShutdownPrivilege</c>) on this server, with
    /// <see cref="PolicyAccess.LookupNames"/>.
    /// </summary>
    public async Task<Luid> GetPrivilegeValueAsync(
        LsaHandle policy, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(name);
        var (value, status) = await Rpc
            .CallAsync(Lsa.LookupPrivilegeValue, (policy.Value, name), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Lsa.LookupPrivilegeValue.Name, status);
        return value;
    }

    /// <summary>The name of a privilege, with <see cref="PolicyAccess.LookupNames"/>.</summary>
    public async Task<string> GetPrivilegeNameAsync(
        LsaHandle policy, Luid value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var (name, status) = await Rpc
            .CallAsync(Lsa.LookupPrivilegeName, (policy.Value, value), cancellationToken).ConfigureAwait(false);
        return Returned(Lsa.LookupPrivilegeName.Name, name, status);
    }

    private static AccountTranslation Translate(RpcSid sid, TranslatedName? found, PolicyDomain? domain) =>
        found is null
            ? new(SidNameUse.Unknown, "", null, sid)
            : new(found.Use, found.Name ?? "", domain?.Name, sid);

    private static AccountTranslation Translate(string name, TranslatedSid? found, PolicyDomain? domain) =>
        found is null
            ? new(SidNameUse.Unknown, WithoutDomain(name), null, null)
            : new(found.Use, WithoutDomain(name), domain?.Name, found.Sid);

    private static AccountTranslation Translate(string name, TranslatedRid? found, PolicyDomain? domain)
    {
        var sid = found?.Use switch
        {
            // A name that its domain does not know comes with the domain, and no RID.
            null or SidNameUse.Unknown or SidNameUse.Invalid => null,

            // The SID of a domain is the domain's own.
            SidNameUse.Domain => domain?.Sid,
            _ => domain?.Sid is { } domainSid ? Append(domainSid, found.Rid) : null,
        };
        return new(found?.Use ?? SidNameUse.Unknown, WithoutDomain(name), domain?.Name, sid);
    }

    private static RpcSid Append(RpcSid domain, uint rid) =>
        domain.SubAuthorityCount < MaxSubAuthorities && domain.SubAuthority.Length < MaxSubAuthorities
            ? domain.WithRid(rid)
            : throw new WireFormatException("the SID of a domain is too long");

    private static string WithoutDomain(string name) => name[(name.LastIndexOf('\\') + 1)..];

    private static T[] NotNull<T>(IReadOnlyCollection<T> values)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(values);
        return values.All(v => v is not null)
            ? [.. values]
            : throw new ArgumentException("a value is null", nameof(values));
    }

    /// <summary>What an operation that succeeded must return.</summary>
    private static T Returned<T>(string operation, T? value, uint status)
        where T : class
    {
        RpcException.ThrowIfFailed(operation, status);
        return value ?? throw new WireFormatException($"{operation} did not return what it was asked for");
    }

    private LsaHandle Opened(string operation, ContextHandle handle, uint status)
    {
        RpcException.ThrowIfFailed(operation, status);
        return new LsaHandle(Rpc, handle);
    }

    /// <summary>
    /// Looks up everything, in as many calls as it takes. Lookups succeed when some entries, or all, are not found, and
    /// may then return nothing for them.
    /// </summary>
    private static async Task<IReadOnlyList<AccountTranslation>> LookupAsync<TKey, TFound>(
        LsaHandle policy,
        IReadOnlyCollection<TKey> keys,
        Func<TKey[], Task<(ReferencedDomains? Domains, TFound[]? Found, uint MappedCount, uint Status)>> lookup,
        string operation,
        Func<TKey, TFound?, PolicyDomain?, AccountTranslation> translate)
        where TKey : class
        where TFound : class
    {
        ArgumentNullException.ThrowIfNull(policy);
        var translations = new List<AccountTranslation>();
        foreach (var batch in NotNull(keys).Chunk(Lsa.MaxLookup))
        {
            var (list, found, _, status) = await lookup(batch).ConfigureAwait(false);
            if (status is not (LsaStatus.SomeNotMapped or LsaStatus.NoneMapped))
            {
                RpcException.ThrowIfFailed(operation, status);
            }

            var domains = list?.Domains ?? [];
            for (var i = 0; i < batch.Length; i++)
            {
                var entry = i < found?.Length ? found[i] : null;
                var index = DomainIndex(entry);
                var domain = (uint)index < (uint)domains.Length ? domains[index] : null;
                translations.Add(translate(batch[i], entry, domain));
            }
        }

        return translations;
    }

    private static int DomainIndex(object? found) => found switch
    {
        TranslatedName name => name.DomainIndex,
        TranslatedSid sid => sid.DomainIndex,
        TranslatedRid rid => rid.DomainIndex,
        _ => -1,
    };

    private async Task<T> QueryAsync<T>(LsaHandle policy, ushort level, CancellationToken cancellationToken)
        where T : PolicyInformation
    {
        ArgumentNullException.ThrowIfNull(policy);
        var (information, status) = await Rpc
            .CallAsync(Lsa.QueryInformationPolicy, (policy.Value, level), cancellationToken).ConfigureAwait(false);
        return Returned(Lsa.QueryInformationPolicy.Name, information as T, status);
    }

    /// <summary>All the entries, page by page, until <see cref="LsaStatus.NoMoreEntries"/>.</summary>
    private async Task<IReadOnlyList<T>> EnumerateAsync<T>(
        RpcOperation<(ContextHandle, uint, uint), (uint Context, T[] Entries, uint Status)> operation,
        LsaHandle policy,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var entries = new List<T>();
        var context = 0u;
        while (true)
        {
            var page = await Rpc
                .CallAsync(operation, (policy.Value, context, PreferredLength), cancellationToken)
                .ConfigureAwait(false);
            entries.AddRange(page.Entries);
            if (entries.Count > MaxEntries)
            {
                throw new WireFormatException($"{operation.Name} did not end after {MaxEntries} entries");
            }

            if (page.Status == LsaStatus.NoMoreEntries)
            {
                return entries;
            }

            // Without entries or a new context, the server would send the same page for ever.
            var hasProgressed = page.Entries.Length > 0 && page.Context != context;
            if (page.Status is not (0 or LsaStatus.MoreEntries) || !hasProgressed)
            {
                RpcException.ThrowIfFailed(operation.Name, page.Status);
                return entries;
            }

            context = page.Context;
        }
    }

    private async Task<LsaHandle> OpenAsync(
        RpcOperation<(ContextHandle, RpcSid, uint), (ContextHandle Handle, uint Status)> operation,
        LsaHandle policy,
        RpcSid sid,
        LsaAccountAccess access,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sid);
        var (handle, status) = await Rpc.CallAsync(operation, (policy.Value, sid, (uint)access), cancellationToken)
            .ConfigureAwait(false);
        return Opened(operation.Name, handle, status);
    }

    private async Task ActAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
    {
        var status = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
    }
}
