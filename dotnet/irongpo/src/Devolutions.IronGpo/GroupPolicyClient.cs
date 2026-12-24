using System.Net;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;

using DistinguishedName = Devolutions.IronGpo.Pdu.DistinguishedName;

namespace Devolutions.IronGpo;

/// <summary>
/// A connection to a domain controller, to its directory and to its SYSVOL. It changes something only in
/// <see cref="ApplyAsync"/> and <see cref="ResumeAsync"/>.
/// <para>
/// Both halves come from the same one on purpose: each domain controller has a copy of its own of both, and after a change they
/// differ until it has gone everywhere.
/// </para>
/// </summary>
public sealed partial class GroupPolicyClient : IAsyncDisposable
{
    /// <summary>How many <c>gpt.ini</c> files are read at the same time.</summary>
    private const int AtOnce = 16;
    private const int MaxGptIni = 1024 * 1024;

    private readonly PolicyDirectory _directory;
    private readonly SmbTree _tree;

    /// <summary>What to close, the last one first.</summary>
    private readonly Stack<object> _owned;

    private GroupPolicyClient(
        PolicyDirectory directory, SmbTree tree, PolicyController controller, Stack<object> owned)
    {
        _directory = directory;
        _tree = tree;
        _owned = owned;
        Controller = controller;
    }

    public PolicyController Controller { get; }

    /// <summary>
    /// The connection to the directory, such as to find the names of the accounts in <see cref="PolicyPermissions"/>.
    /// </summary>
    public LdapClient Ldap => _directory.Client;

    /// <summary>The distinguished name of the domain, the first of its containers.</summary>
    public string DomainName => _directory.DomainName;

    /// <summary>Connects to the directory first, and then to SYSVOL on the same domain controller.</summary>
    /// <exception cref="GroupPolicyException">The domain controller has no SYSVOL, or does not say who it is.</exception>
    public static async Task<GroupPolicyClient> ConnectAsync(
        GroupPolicyClientOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.UseCurrentUser == options.Credential is not null)
        {
            throw new ArgumentException("Either an account or the current user is needed.", nameof(options));
        }

        var owned = new Stack<object>();
        try
        {
            // First of all, while this is still the thread of the caller, who may impersonate a user.
            CapturedUser? user = null;
            if (options.UseCurrentUser && OperatingSystem.IsWindows())
            {
                owned.Push(user = CapturedUser.Capture());
            }

            var ldap = await (options.Locator is { } locator
                ? locator.ConnectAsync(options.ToLdap(), cancellationToken)
                : LdapClient.ConnectAsync(options.ToLdap(), cancellationToken)).ConfigureAwait(false);
            owned.Push(ldap);
            var root = await ldap.ReadRootDseAsync(cancellationToken).ConfigureAwait(false);
            var domainName = root.DefaultNamingContext ?? throw Missing("domain");
            var domain = DistinguishedName.DomainOf(domainName) ?? throw Missing("domain");
            var name = root.DnsHostName ?? throw Missing("name");

            var smb = await SmbClient.ConnectAsync(name, options.ToSmb(), cancellationToken).ConfigureAwait(false);
            owned.Push(smb);
            var session = await smb.AuthenticateAsync(options.ToSmbCredential(user), cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            owned.Push(session);
            var tree = await PolicyShare.ConnectAsync(session, name, domain, cancellationToken).ConfigureAwait(false);
            owned.Push(tree);
            return new GroupPolicyClient(
                new PolicyDirectory(ldap, domainName, root.ConfigurationNamingContext),
                tree,
                new PolicyController(name, domain, tree.Path),
                owned);
        }
        catch
        {
            await CloseAsync(owned).ConfigureAwait(false);
            throw;
        }

        static GroupPolicyException Missing(string what) =>
            new(GroupPolicyError.Controller, $"The domain controller does not say its {what}.");
    }

    /// <summary>The distinguished name of a policy of this domain.</summary>
    public string PolicyName(Guid id) => $"CN={id.ToString("B").ToUpperInvariant()},{_directory.PoliciesName}";

    /// <summary>All policies of the domain.</summary>
    public async Task<DomainPolicies> ListPoliciesAsync(CancellationToken cancellationToken = default)
    {
        var containers = new List<GroupPolicyContainer>();
        var malformed = new List<(string, WireFormatException)>();
        foreach (var entry in await _directory.ListPoliciesAsync(cancellationToken).ConfigureAwait(false))
        {
            try
            {
                containers.Add(ToContainer(entry));
            }
            catch (WireFormatException e)
            {
                malformed.Add((entry.ObjectName, e));
            }
        }

        containers.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.DisplayName, b.DisplayName));
        return new DomainPolicies(await WithSysvolAsync(containers, cancellationToken).ConfigureAwait(false), malformed);
    }

    /// <summary>One policy of the domain, without its settings.</summary>
    /// <exception cref="GroupPolicyException">There is no such policy.</exception>
    public async Task<DomainPolicy> GetPolicyAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var container = await FindContainerAsync(PolicyName(id), cancellationToken).ConfigureAwait(false)
            ?? throw NoPolicy(id);
        return new DomainPolicy(container, await ReadStateAsync(container, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>All files of a policy, with their settings.</summary>
    /// <exception cref="GroupPolicyException">
    /// They are not where the policies of the domain are, or are too large.
    /// </exception>
    public Task<PolicyFiles> ReadFilesAsync(GroupPolicyContainer policy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return Folder(policy) is { } folder
            ? PolicyShare.ReadFolderAsync(_tree, folder, cancellationToken)
            : throw Elsewhere();
    }

    /// <summary>The links of a site, a domain or an organizational unit, by its distinguished name.</summary>
    /// <exception cref="GroupPolicyException">There is no such container.</exception>
    public async Task<PolicyScope> GetLinksAsync(string container, CancellationToken cancellationToken = default) =>
        await _directory.FindScopeAsync(container, cancellationToken).ConfigureAwait(false)
            ?? throw new GroupPolicyException(
                GroupPolicyError.NotFound, $"The directory has no container '{container}'.");

    /// <summary>The links of a site, by its name.</summary>
    /// <exception cref="GroupPolicyException">There is no such site.</exception>
    public async Task<PolicyScope> GetSiteLinksAsync(string site, CancellationToken cancellationToken = default) =>
        await GetLinksAsync(_directory.SiteName(site), cancellationToken).ConfigureAwait(false);

    /// <summary>All containers of the domain that have links, and all sites of the forest that do.</summary>
    public Task<IReadOnlyList<PolicyScope>> ListLinksAsync(CancellationToken cancellationToken = default) =>
        _directory.ListLinkedScopesAsync(cancellationToken);

    /// <summary>
    /// The distinguished name of the site that an address is in, by the subnets of the forest. Null when it is in none.
    /// </summary>
    public Task<string?> FindSiteAsync(IPAddress address, CancellationToken cancellationToken = default) =>
        _directory.FindSiteAsync(address, cancellationToken);

    /// <summary>
    /// Reads a policy with everything that it has, and where it is linked. <see cref="BackupFolder"/> puts it into a folder.
    /// <see cref="PolicyBackup.Versions"/> says whether the two halves belong together.
    /// </summary>
    /// <exception cref="GroupPolicyException">
    /// There is no such policy, its files cannot be read, or it was changed while it was read.
    /// </exception>
    public async Task<PolicyBackup> BackUpAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var name = PolicyName(id);
        var entry = await _directory.FindAsync(
            name, PolicyDirectory.PolicyClass, ["*", "nTSecurityDescriptor"], true, cancellationToken).ConfigureAwait(false)
            ?? throw NoPolicy(id);
        var container = ToContainer(entry);
        var files = await ReadFilesAsync(container, cancellationToken).ConfigureAwait(false);

        // Someone may have changed the policy since: then the halves do not belong together.
        var now = await FindContainerAsync(name, cancellationToken).ConfigureAwait(false);
        if (now?.Version != container.Version)
        {
            throw new GroupPolicyException(GroupPolicyError.NoFiles, "The policy was changed while it was read.");
        }

        var scopes = await ListLinksAsync(cancellationToken).ConfigureAwait(false);
        return new PolicyBackup
        {
            DistinguishedName = entry.ObjectName,
            Domain = Controller.Domain,
            Controller = Controller.Name,
            Created = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
            Attributes = [.. PolicyDirectory.Values(entry)],
            Links =
            [
                .. from scope in scopes
                   from item in scope.Links.ByOrder()
                   where DistinguishedName.AreSame(item.Link.Gpo, name)
                   select new BackupLink(scope.DistinguishedName, item.Order, item.Link.Options),
            ],
            Files = files,
        };
    }

    public ValueTask DisposeAsync() => CloseAsync(_owned);

    private static async ValueTask CloseAsync(Stack<object> owned)
    {
        while (owned.TryPop(out var item))
        {
            if (item is IAsyncDisposable connection)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                ((IDisposable)item).Dispose();
            }
        }
    }

    internal static GroupPolicyException Elsewhere() =>
        new(GroupPolicyError.NoFiles, "The files of the policy are not where the policies of the domain are.");

    internal static GroupPolicyException NoPolicy(Guid id) =>
        new(GroupPolicyError.NotFound, $"The directory has no policy {id:B}.");

    private static GroupPolicyContainer ToContainer(SearchResultEntry entry) =>
        GroupPolicyContainer.FromAttributes(entry.ObjectName, PolicyDirectory.Values(entry));

    internal async Task<GroupPolicyContainer?> FindContainerAsync(string name, CancellationToken cancellationToken)
    {
        var entry = await _directory.FindAsync(
            name, PolicyDirectory.PolicyClass, GroupPolicyContainer.Attributes, true, cancellationToken).ConfigureAwait(false);
        return entry is null ? null : ToContainer(entry);
    }

    /// <summary>The folder of a policy below the share, when it is where it should be.</summary>
    internal string? Folder(GroupPolicyContainer policy) =>
        policy is { Path: { } path, Id: { } id } && path.IsInDomain(Controller.Domain, id) ? path.Folder : null;

    private async Task<IReadOnlyList<DomainPolicy>> WithSysvolAsync(
        IReadOnlyList<GroupPolicyContainer> containers, CancellationToken cancellationToken)
    {
        using var turns = new SemaphoreSlim(AtOnce);
        return await Task.WhenAll(containers.Select(ReadAsync)).ConfigureAwait(false);

        async Task<DomainPolicy> ReadAsync(GroupPolicyContainer container)
        {
            await turns.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return new DomainPolicy(container, await ReadStateAsync(container, cancellationToken).ConfigureAwait(false));
            }
            finally
            {
                turns.Release();
            }
        }
    }

    private async Task<SysvolState> ReadStateAsync(GroupPolicyContainer policy, CancellationToken cancellationToken)
    {
        if (Folder(policy) is not { } folder)
        {
            return new SysvolState.Elsewhere();
        }

        try
        {
            var data = await PolicyShare.ReadFileAsync(
                _tree, $@"{folder}\{GpoFiles.GptIni}", MaxGptIni, cancellationToken).ConfigureAwait(false);
            return new SysvolState.Found(GptIni.Parse(data));
        }
        catch (SmbStatusException e) when (e.IsNotFound)
        {
            return new SysvolState.Missing();
        }
        catch (Exception e) when (e is IOException or WireFormatException)
        {
            return new SysvolState.NotReadable(e);
        }
    }
}
