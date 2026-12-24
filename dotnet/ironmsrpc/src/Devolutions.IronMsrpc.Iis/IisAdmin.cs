using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;

namespace Devolutions.IronMsrpc.Iis;

/// <summary>The IIS of a server: its application pools, its sites, and the accounts that they use.</summary>
/// <remarks>
/// Changes are kept by the server until <see cref="CommitAsync"/>, and lost if it is not called; starting, stopping and
/// recycling happen at once. When a change fails, some of it may wait already: dispose this instead of committing.
/// Passwords are sent, and no result or exception holds one.
/// </remarks>
public sealed class IisAdmin : IAsyncDisposable
{
    private IisAdmin(AppHostManager manager) => Manager = manager;

    public AppHostManager Manager { get; }

    /// <summary>
    /// Administers the server of <paramref name="dcom"/>, whose account must be an administrator of it.
    /// </summary>
    public static async Task<IisAdmin> OpenAsync(DcomClient dcom, CancellationToken cancellationToken = default)
    {
        var manager = await AppHostManager.OpenWritableAsync(dcom, cancellationToken).ConfigureAwait(false);
        try
        {
            await manager.SetCommitPathAsync(AppHostPath.Server, cancellationToken).ConfigureAwait(false);
            return new(manager);
        }
        catch
        {
            await manager.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Reads, starts, stops and recycles; changing the configuration fails.</summary>
    public static async Task<IisAdmin> OpenReadOnlyAsync(
        DcomClient dcom, CancellationToken cancellationToken = default) =>
        new(await AppHostManager.OpenReadOnlyAsync(dcom, cancellationToken).ConfigureAwait(false));

    public ValueTask DisposeAsync() => Manager.DisposeAsync();

    /// <summary>Writes the changes.</summary>
    public Task CommitAsync(CancellationToken cancellationToken = default) =>
        Manager.CommitChangesAsync(cancellationToken);

    public Task<IReadOnlyList<ApplicationPool>> GetApplicationPoolsAsync(
        CancellationToken cancellationToken = default) =>
        ReadSectionAsync(AppHostPath.ApplicationPools, ReadPoolAsync, cancellationToken);

    public Task<IReadOnlyList<Site>> GetSitesAsync(CancellationToken cancellationToken = default) =>
        ReadSectionAsync(AppHostPath.Sites, ReadSiteAsync, cancellationToken);

    /// <summary>The virtual directories of every application of every site.</summary>
    public async Task<IReadOnlyList<VirtualDirectory>> GetVirtualDirectoriesAsync(
        CancellationToken cancellationToken = default)
    {
        var sites = await ReadSectionAsync(AppHostPath.Sites, ReadDirectoriesAsync, cancellationToken)
            .ConfigureAwait(false);
        return [.. sites.SelectMany(directories => directories)];
    }

    /// <summary>Every account that the application pools, the virtual directories and their defaults use.</summary>
    public async Task<IReadOnlyList<IdentityUse>> GetIdentitiesAsync(CancellationToken cancellationToken = default)
    {
        var uses = new List<IdentityUse>();
        foreach (var pool in await GetApplicationPoolsAsync(cancellationToken).ConfigureAwait(false))
        {
            uses.Add(new(new IdentityPlace.Pool(pool.Name), pool.UserName ?? ""));
        }

        foreach (var directory in await GetVirtualDirectoriesAsync(cancellationToken).ConfigureAwait(false))
        {
            var place = new IdentityPlace.Directory(directory.Site, directory.Application, directory.Path);
            uses.Add(new(place, directory.UserName));
        }

        foreach (var place in new IdentityPlace[] { new IdentityPlace.PoolDefaults(), new IdentityPlace.DirectoryDefaults() })
        {
            var holder = await GetHolderAsync(place, cancellationToken).ConfigureAwait(false);
            await using (holder.ConfigureAwait(false))
            {
                // The name stays there when the defaults change to an account of the system.
                if (place is IdentityPlace.PoolDefaults
                    && await ReadAsync(holder, "identityType", cancellationToken).ConfigureAwait(false)
                        != nameof(PoolIdentityType.SpecificUser))
                {
                    continue;
                }

                uses.Add(new(place, await ReadAsync(holder, "userName", cancellationToken).ConfigureAwait(false)));
            }
        }

        return [.. uses.Where(used => used.UserName.Length > 0)];
    }

    /// <summary>
    /// Sets the password of the account that <paramref name="place"/> uses. <see cref="CommitAsync"/> writes it; a pool that
    /// runs takes it when it starts new processes, as after <see cref="RecyclePoolAsync"/>.
    /// </summary>
    public async Task SetPasswordAsync(
        IdentityPlace place, string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(place);
        ArgumentNullException.ThrowIfNull(password);
        var holder = await GetHolderAsync(place, cancellationToken).ConfigureAwait(false);
        await using (holder.ConfigureAwait(false))
        {
            await WriteAsync(holder, "password", password, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Makes <paramref name="place"/> use an account. <see cref="CommitAsync"/> writes it.
    /// </summary>
    /// <param name="place">Where.</param>
    /// <param name="userName">The account.</param>
    /// <param name="password">Its password, empty for a group-managed service account.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task SetIdentityAsync(
        IdentityPlace place, string userName, string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(place);
        ArgumentNullException.ThrowIfNull(userName);
        ArgumentNullException.ThrowIfNull(password);
        var holder = await GetHolderAsync(place, cancellationToken).ConfigureAwait(false);
        await using (holder.ConfigureAwait(false))
        {
            if (place is IdentityPlace.Pool or IdentityPlace.PoolDefaults)
            {
                await WriteAsync(holder, "identityType", nameof(PoolIdentityType.SpecificUser), cancellationToken)
                    .ConfigureAwait(false);
            }

            await WriteAsync(holder, "userName", userName, cancellationToken).ConfigureAwait(false);
            await WriteAsync(holder, "password", password, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Makes an application pool run as an account of the system, without a name or password.
    /// <see cref="CommitAsync"/> writes it.
    /// </summary>
    public async Task SetSystemIdentityAsync(
        string pool, PoolIdentityType identity, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pool);
        if (identity is PoolIdentityType.SpecificUser or PoolIdentityType.Other || !Enum.IsDefined(identity))
        {
            throw new ArgumentException("not an account of the system", nameof(identity));
        }

        var process = await GetHolderAsync(new IdentityPlace.Pool(pool), cancellationToken).ConfigureAwait(false);
        await using (process.ConfigureAwait(false))
        {
            await WriteAsync(process, "identityType", identity.ToString(), cancellationToken).ConfigureAwait(false);
            await WriteAsync(process, "userName", null, cancellationToken).ConfigureAwait(false);
            await WriteAsync(process, "password", null, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Starts an application pool, which fails for one that runs.</summary>
    public Task StartPoolAsync(string name, CancellationToken cancellationToken = default) =>
        RunAsync(AppHostPath.ApplicationPools, name, "Start", cancellationToken);

    /// <summary>Stops an application pool, which fails for one that is stopped.</summary>
    public Task StopPoolAsync(string name, CancellationToken cancellationToken = default) =>
        RunAsync(AppHostPath.ApplicationPools, name, "Stop", cancellationToken);

    /// <summary>Replaces the processes of an application pool, which fails for one that is stopped.</summary>
    public Task RecyclePoolAsync(string name, CancellationToken cancellationToken = default) =>
        RunAsync(AppHostPath.ApplicationPools, name, "Recycle", cancellationToken);

    public Task StartSiteAsync(string name, CancellationToken cancellationToken = default) =>
        RunAsync(AppHostPath.Sites, name, "Start", cancellationToken);

    public Task StopSiteAsync(string name, CancellationToken cancellationToken = default) =>
        RunAsync(AppHostPath.Sites, name, "Stop", cancellationToken);

    private static async Task<string> ReadAsync(
        AppHostElement element, string name, CancellationToken cancellationToken)
    {
        var property = await element.GetPropertyAsync(name, cancellationToken).ConfigureAwait(false);
        await using (property.ConfigureAwait(false))
        {
            return await property.GetStringValueAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<AppHostValue> ReadValueAsync(
        AppHostElement element, string name, CancellationToken cancellationToken)
    {
        var property = await element.GetPropertyAsync(name, cancellationToken).ConfigureAwait(false);
        await using (property.ConfigureAwait(false))
        {
            return await property.GetValueAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sets a property, or clears it for null.</summary>
    private static async Task WriteAsync(
        AppHostElement element, string name, string? value, CancellationToken cancellationToken)
    {
        var property = await element.GetPropertyAsync(name, cancellationToken).ConfigureAwait(false);
        await using (property.ConfigureAwait(false))
        {
            await (value is null
                ? property.ClearAsync(cancellationToken)
                : property.SetValueAsync(value, cancellationToken)).ConfigureAwait(false);
        }
    }

    private static async Task<IisState> ReadStateAsync(AppHostElement element, CancellationToken cancellationToken)
    {
        try
        {
            var state = await ReadAsync(element, "state", cancellationToken).ConfigureAwait(false);
            return Enum.TryParse<IisState>(state, out var known) && Enum.IsDefined(known) ? known : IisState.Unknown;
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            // The server computes this one, and fails when its services do not run.
            return IisState.Unknown;
        }
    }

    /// <summary>Reads each item of the collection of an element.</summary>
    private static async Task<IReadOnlyList<T>> ReadItemsAsync<T>(
        AppHostElement element,
        Func<AppHostElement, CancellationToken, Task<T>> read,
        CancellationToken cancellationToken)
    {
        var collection = await element.GetCollectionAsync(cancellationToken).ConfigureAwait(false);
        if (collection is null)
        {
            return [];
        }

        await using (collection.ConfigureAwait(false))
        {
            var results = new List<T>();
            var count = await collection.GetCountAsync(cancellationToken).ConfigureAwait(false);
            for (uint i = 0; i < count; i++)
            {
                var item = await collection.GetItemAsync(i, cancellationToken).ConfigureAwait(false);
                await using (item.ConfigureAwait(false))
                {
                    results.Add(await read(item, cancellationToken).ConfigureAwait(false));
                }
            }

            return results;
        }
    }

    /// <summary>
    /// The item of the collection of an element whose <paramref name="key"/> is <paramref name="value"/>, without regard to
    /// case.
    /// </summary>
    private static async Task<AppHostElement> FindAsync(
        AppHostElement element, string key, string value, string what, CancellationToken cancellationToken)
    {
        var collection = await element.GetCollectionAsync(cancellationToken).ConfigureAwait(false);
        if (collection is not null)
        {
            await using (collection.ConfigureAwait(false))
            {
                var count = await collection.GetCountAsync(cancellationToken).ConfigureAwait(false);
                for (uint i = 0; i < count; i++)
                {
                    var item = await collection.GetItemAsync(i, cancellationToken).ConfigureAwait(false);
                    var isFound = false;
                    try
                    {
                        var name = await ReadAsync(item, key, cancellationToken).ConfigureAwait(false);
                        isFound = string.Equals(name, value, StringComparison.OrdinalIgnoreCase);
                        if (isFound)
                        {
                            return item;
                        }
                    }
                    finally
                    {
                        if (!isFound)
                        {
                            await item.DisposeAsync().ConfigureAwait(false);
                        }
                    }
                }
            }
        }

        // As the server says for a name it lacks.
        throw new RpcException(RpcError.Status, $"no {what} has this name", AppHostError.InvalidIndex);
    }

    private static async Task<ApplicationPool> ReadPoolAsync(AppHostElement pool, CancellationToken cancellationToken)
    {
        var process = await pool.GetElementAsync("processModel", cancellationToken).ConfigureAwait(false);
        await using (process.ConfigureAwait(false))
        {
            var kind = await ReadAsync(process, "identityType", cancellationToken).ConfigureAwait(false);
            var identity = Enum.TryParse<PoolIdentityType>(kind, out var known) && Enum.IsDefined(known)
                ? known
                : PoolIdentityType.Other;
            return new()
            {
                Name = await ReadAsync(pool, "name", cancellationToken).ConfigureAwait(false),
                State = await ReadStateAsync(pool, cancellationToken).ConfigureAwait(false),
                AutoStart = (await ReadValueAsync(pool, "autoStart", cancellationToken).ConfigureAwait(false)).Content is true,
                PipelineMode = await ReadAsync(pool, "managedPipelineMode", cancellationToken).ConfigureAwait(false),
                RuntimeVersion = await ReadAsync(pool, "managedRuntimeVersion", cancellationToken).ConfigureAwait(false),
                IdentityType = identity,
                UserName = identity == PoolIdentityType.SpecificUser
                    ? await ReadAsync(process, "userName", cancellationToken).ConfigureAwait(false)
                    : null,
            };
        }
    }

    private static async Task<Site> ReadSiteAsync(AppHostElement site, CancellationToken cancellationToken)
    {
        var bindings = await site.GetElementAsync("bindings", cancellationToken).ConfigureAwait(false);
        await using (bindings.ConfigureAwait(false))
        {
            return new()
            {
                Name = await ReadAsync(site, "name", cancellationToken).ConfigureAwait(false),
                Id = (await ReadValueAsync(site, "id", cancellationToken).ConfigureAwait(false)).Integer ?? 0,
                State = await ReadStateAsync(site, cancellationToken).ConfigureAwait(false),
                AutoStart =
                    (await ReadValueAsync(site, "serverAutoStart", cancellationToken).ConfigureAwait(false)).Content is true,
                Bindings = await ReadItemsAsync(
                    bindings,
                    async (binding, ct) => new SiteBinding(
                        await ReadAsync(binding, "protocol", ct).ConfigureAwait(false),
                        await ReadAsync(binding, "bindingInformation", ct).ConfigureAwait(false)),
                    cancellationToken).ConfigureAwait(false),
            };
        }
    }

    private static async Task<IReadOnlyList<VirtualDirectory>> ReadDirectoriesAsync(
        AppHostElement site, CancellationToken cancellationToken)
    {
        var name = await ReadAsync(site, "name", cancellationToken).ConfigureAwait(false);
        var applications = await ReadItemsAsync(
            site,
            async (application, ct) =>
            {
                var path = await ReadAsync(application, "path", ct).ConfigureAwait(false);
                var pool = await ReadAsync(application, "applicationPool", ct).ConfigureAwait(false);
                return await ReadItemsAsync(
                    application,
                    async (directory, ct) => new VirtualDirectory
                    {
                        Site = name,
                        Application = path,
                        ApplicationPool = pool,
                        Path = await ReadAsync(directory, "path", ct).ConfigureAwait(false),
                        PhysicalPath = await ReadAsync(directory, "physicalPath", ct).ConfigureAwait(false),
                        UserName = await ReadAsync(directory, "userName", ct).ConfigureAwait(false),
                    },
                    ct).ConfigureAwait(false);
            },
            cancellationToken).ConfigureAwait(false);
        return [.. applications.SelectMany(directories => directories)];
    }

    private async Task<IReadOnlyList<T>> ReadSectionAsync<T>(
        string section, Func<AppHostElement, CancellationToken, Task<T>> read, CancellationToken cancellationToken)
    {
        var element = await Manager.GetSectionAsync(section, cancellationToken: cancellationToken).ConfigureAwait(false);
        await using (element.ConfigureAwait(false))
        {
            return await ReadItemsAsync(element, read, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The application pool or the site of this name.</summary>
    private async Task<AppHostElement> FindAsync(string section, string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        var element = await Manager.GetSectionAsync(section, cancellationToken: cancellationToken).ConfigureAwait(false);
        await using (element.ConfigureAwait(false))
        {
            var what = section == AppHostPath.Sites ? "site" : "application pool";
            return await FindAsync(element, "name", name, what, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The element whose <c>userName</c> and <c>password</c> are those of a place.</summary>
    private async Task<AppHostElement> GetHolderAsync(IdentityPlace place, CancellationToken cancellationToken)
    {
        switch (place)
        {
            case IdentityPlace.Pool(var name):
                var pool = await FindAsync(AppHostPath.ApplicationPools, name, cancellationToken).ConfigureAwait(false);
                return await DescendAsync(pool, ["processModel"], cancellationToken).ConfigureAwait(false);
            case IdentityPlace.Directory(var siteName, var applicationPath, var path):
                var site = await FindAsync(AppHostPath.Sites, siteName, cancellationToken).ConfigureAwait(false);
                await using (site.ConfigureAwait(false))
                {
                    var application = await FindAsync(site, "path", applicationPath, "application", cancellationToken)
                        .ConfigureAwait(false);
                    await using (application.ConfigureAwait(false))
                    {
                        return await FindAsync(application, "path", path, "virtual directory", cancellationToken)
                            .ConfigureAwait(false);
                    }
                }

            default:
                var isPool = place is IdentityPlace.PoolDefaults;
                var section = await Manager.GetSectionAsync(
                    isPool ? AppHostPath.ApplicationPools : AppHostPath.Sites, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                return await DescendAsync(
                    section,
                    isPool ? ["applicationPoolDefaults", "processModel"] : ["virtualDirectoryDefaults"],
                    cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The element under <paramref name="element"/>, which is released with those between.</summary>
    private static async Task<AppHostElement> DescendAsync(
        AppHostElement element, string[] names, CancellationToken cancellationToken)
    {
        foreach (var name in names)
        {
            await using (element.ConfigureAwait(false))
            {
                element = await element.GetElementAsync(name, cancellationToken).ConfigureAwait(false);
            }
        }

        return element;
    }

    private async Task RunAsync(string section, string name, string method, CancellationToken cancellationToken)
    {
        var element = await FindAsync(section, name, cancellationToken).ConfigureAwait(false);
        await using (element.ConfigureAwait(false))
        {
            var found = await element.GetMethodAsync(method, cancellationToken).ConfigureAwait(false);
            await using (found.ConfigureAwait(false))
            {
                var output = await found.ExecuteAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
                if (output is not null)
                {
                    await output.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }
}
