using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Adws;

/// <content>The custom actions.</content>
public sealed partial class AdwsClient
{
    /// <summary>Runs a custom action and gives its answer.</summary>
    /// <exception cref="AdwsFaultException">The server refused: <see cref="SoapFault.ActionError"/> says why.</exception>
    /// <exception cref="AdwsLogonException">The server refused the credentials.</exception>
    public async Task<TResponse> RunAsync<TResponse>(
        AdwsAction<TResponse> action,
        CancellationToken cancellationToken = default)
        where TResponse : AdwsContract, new()
    {
        ArgumentNullException.ThrowIfNull(action);
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        var slot = action.Service == AdwsService.TopologyManagement ? _topology : _accounts;
        var request = action.ToMessage(slot.Address, NewId(), _options.DirectoryPort);
        var (response, _, _) = await slot.ExchangeAsync(request, null, cancellationToken).ConfigureAwait(false);
        return action.ReadResponse(response);
    }

    /// <summary>
    /// The members of a group: users, computers and groups, also those that have it as primary group. A domain controller
    /// gives no more than 5000.
    /// </summary>
    /// <param name="partition">The DN of the naming context that the group is in.</param>
    /// <param name="group">The DN of the group.</param>
    /// <param name="isRecursive">The members of the groups in it too, instead of these groups.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<AdwsPrincipal>> GetGroupMembersAsync(
        string partition,
        string group,
        bool isRecursive = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        ArgumentException.ThrowIfNullOrEmpty(group);
        var action = new GroupMembersAction { Partition = partition, Group = group, IsRecursive = isRecursive };
        return (await RunAsync(action, cancellationToken).ConfigureAwait(false)).Members;
    }

    /// <summary>The groups that an account is a direct member of, with its primary group.</summary>
    /// <param name="partition">The DN of the naming context that the account is in.</param>
    /// <param name="principal">The DN of the account.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<AdwsGroup>> GetDirectGroupsAsync(
        string partition,
        string principal,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        ArgumentException.ThrowIfNullOrEmpty(principal);
        var action = new DirectGroupsAction { Partition = partition, Principal = principal };
        return (await RunAsync(action, cancellationToken).ConfigureAwait(false)).Groups;
    }

    /// <summary>The security groups that an account is a member of, directly or through others.</summary>
    /// <param name="partition">The DN of the naming context that the account is in.</param>
    /// <param name="principal">The DN of the account.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<AdwsGroup>> GetAuthorizationGroupsAsync(
        string partition,
        string principal,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        ArgumentException.ThrowIfNullOrEmpty(principal);
        var action = new AuthorizationGroupsAction { Partition = partition, Principal = principal };
        return (await RunAsync(action, cancellationToken).ConfigureAwait(false)).Groups;
    }

    /// <summary>Gives names in another form, one result for each, in the same order.</summary>
    /// <remarks>
    /// A domain controller makes the canonical name of a DN without a look at whether the object exists.
    /// </remarks>
    /// <param name="names">The names.</param>
    /// <param name="offered">Their form.</param>
    /// <param name="desired">The form to give.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<AdwsTranslatedName>> TranslateNamesAsync(
        IReadOnlyList<string> names,
        AdwsNameFormat offered,
        AdwsNameFormat desired,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(names);
        var action = new TranslateNamesAction { Names = [.. names], Offered = offered, Desired = desired };
        var results = (await RunAsync(action, cancellationToken).ConfigureAwait(false)).Results;
        return results.Count == action.Names.Count
            ? results
            : throw new LdapProtocolException("a name has no translation");
    }

    /// <summary>The domain of the server.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<AdwsDomain> GetDomainAsync(CancellationToken cancellationToken = default) =>
        (await RunAsync(new DomainAction(), cancellationToken).ConfigureAwait(false)).Domain;

    /// <summary>The forest of the server.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<AdwsForest> GetForestAsync(CancellationToken cancellationToken = default) =>
        (await RunAsync(new ForestAction(), cancellationToken).ConfigureAwait(false)).Forest;

    /// <summary>The domain controllers of the domain of the server.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<AdwsDomainController>> GetDomainControllersAsync(
        CancellationToken cancellationToken = default)
    {
        var (domain, configuration) = await ReadContextsAsync(cancellationToken).ConfigureAwait(false);
        var ofDomain = Filter.AllOf(
            Filter.Equal("objectClass", "nTDSDSA"), Filter.Equal("msDS-HasDomainNCs", domain));
        var search = new SearchRequest($"CN=Sites,{configuration}", SearchScope.WholeSubtree, ofDomain, "cn");
        var found = await SearchAsync(search, cancellationToken: cancellationToken).ConfigureAwait(false);
        var action = new DomainControllersAction { Settings = [.. found.Select(o => o.Entry.ObjectName)] };
        return (await RunAsync(action, cancellationToken).ConfigureAwait(false)).Controllers;
    }

    /// <summary>The optional features of the forest, and where they are enabled.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<IReadOnlyList<OptionalFeature>> GetOptionalFeaturesAsync(
        CancellationToken cancellationToken = default)
    {
        var (_, configuration) = await ReadContextsAsync(cancellationToken).ConfigureAwait(false);
        var found = await SearchAsync(OptionalFeature.Request(configuration), cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return [.. found.Select(o => OptionalFeature.FromEntry(o.Entry)).OfType<OptionalFeature>()];
    }

    /// <summary>Gives an account another password, without the old one. The session is always encrypted.</summary>
    /// <param name="partition">The DN of the naming context that the account is in.</param>
    /// <param name="account">The DN of the account.</param>
    /// <param name="newPassword">The password.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task SetPasswordAsync(
        string partition,
        string account,
        string newPassword,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        ArgumentException.ThrowIfNullOrEmpty(account);
        ArgumentNullException.ThrowIfNull(newPassword);
        return RunAsync(
            new SetPasswordAction { Partition = partition, Account = account, NewPassword = newPassword },
            cancellationToken);
    }

    /// <summary>Changes the password of an account, with the old one.</summary>
    /// <param name="partition">The DN of the naming context that the account is in.</param>
    /// <param name="account">The DN of the account.</param>
    /// <param name="oldPassword">The password that it has.</param>
    /// <param name="newPassword">The password to give it.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task ChangePasswordAsync(
        string partition,
        string account,
        string oldPassword,
        string newPassword,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(partition);
        ArgumentException.ThrowIfNullOrEmpty(account);
        ArgumentNullException.ThrowIfNull(oldPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        var action = new ChangePasswordAction
        {
            Partition = partition,
            Account = account,
            OldPassword = oldPassword,
            NewPassword = newPassword,
        };
        return RunAsync(action, cancellationToken);
    }

    /// <summary>
    /// Moves a role to the domain controller that this client is connected to. Its holder gives it, or the call fails.
    /// </summary>
    /// <remarks>
    /// The whole domain, or forest, then depends on this domain controller for it. Nothing moves the role back but another
    /// transfer.
    /// </remarks>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task TransferOperationMasterRoleForGoodAsync(
        OperationMasterRole role,
        CancellationToken cancellationToken = default) =>
        RunAsync(new MoveOperationMasterRoleAction { Role = role }, cancellationToken);

    /// <summary>
    /// Moves a role to the domain controller that this client is connected to, also when its holder does not answer: gives
    /// whether it was taken without the holder.
    /// </summary>
    /// <remarks>
    /// This cannot be undone. A holder whose role was taken must never come back on the network.
    /// </remarks>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<bool> SeizeOperationMasterRoleForGoodAsync(
        OperationMasterRole role,
        CancellationToken cancellationToken = default)
    {
        var action = new MoveOperationMasterRoleAction { Role = role, Seize = true };
        return (await RunAsync(action, cancellationToken).ConfigureAwait(false)).WasSeized;
    }

    /// <summary>
    /// Enables an optional feature. Most, such as the recycle bin, can never be disabled again
    /// (<see cref="OptionalFeatureScopes.Disablable"/>).
    /// </summary>
    /// <param name="scope">
    /// The DN of what it is for: <c>CN=Partitions</c> of the configuration for a forest.
    /// </param>
    /// <param name="feature">Its GUID.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task EnableOptionalFeatureForGoodAsync(
        string scope,
        Guid feature,
        CancellationToken cancellationToken = default) =>
        ChangeOptionalFeatureAsync(scope, feature, enable: true, cancellationToken);

    /// <summary>Disables an optional feature, when it is one that can be.</summary>
    /// <param name="scope">As for <see cref="EnableOptionalFeatureForGoodAsync"/>.</param>
    /// <param name="feature">Its GUID.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task DisableOptionalFeatureAsync(
        string scope,
        Guid feature,
        CancellationToken cancellationToken = default) =>
        ChangeOptionalFeatureAsync(scope, feature, enable: false, cancellationToken);

    private Task ChangeOptionalFeatureAsync(string scope, Guid feature, bool enable, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(scope);
        return RunAsync(
            new ChangeOptionalFeatureAction { Scope = scope, Feature = feature.ToString(), Enable = enable },
            cancellationToken);
    }

    private async Task<(string Domain, string Configuration)> ReadContextsAsync(CancellationToken cancellationToken)
    {
        string[] names = ["defaultNamingContext", "configurationNamingContext"];
        var root = (await GetAsync("", names, cancellationToken: cancellationToken).ConfigureAwait(false)).Entry;
        return (root.FirstText(names[0]), root.FirstText(names[1])) is ({ } domain, { } configuration)
            ? (domain, configuration)
            : throw new LdapProtocolException("the server has no domain");
    }
}
