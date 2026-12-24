using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;

namespace Devolutions.IronMsrpc.Iis.Tests;

/// <summary>
/// The IIS of a Windows server, with the environment variables of the Rust tests: <c>IRONMSRPC_TEST_IIS_SERVER</c>,
/// <c>IRONMSRPC_TEST_USER</c> (<c>DOMAIN\user</c>, an administrator) and <c>IRONMSRPC_TEST_PASSWORD</c>.
/// </summary>
public class IisLiveTests
{
    [SkippableFact]
    public async Task ReadAServer()
    {
        await using var dcom = Connect();
        await using var iis = await IisAdmin.OpenReadOnlyAsync(dcom);
        var pools = await iis.GetApplicationPoolsAsync();
        Assert.NotEmpty(pools);
        Assert.Contains(pools, pool => pool.State != IisState.Unknown);
        Assert.DoesNotContain(pools, pool => pool.IdentityType == PoolIdentityType.Other);
        Assert.All(await iis.GetSitesAsync(), site => Assert.True(site.Id > 0));
        Assert.All(await iis.GetVirtualDirectoriesAsync(), directory => Assert.StartsWith("/", directory.Path));
        Assert.All(await iis.GetIdentitiesAsync(), used => Assert.NotEmpty(used.UserName));
    }

    /// <summary>
    /// Changes a section in the memory of the server, to see that the calls are taken, and never commits: only with
    /// <c>IRONMSRPC_TEST_IIS_CHANGES=1</c>.
    /// </summary>
    [SkippableFact]
    public async Task ChangeWithoutACommit()
    {
        Skip.If(Environment.GetEnvironmentVariable("IRONMSRPC_TEST_IIS_CHANGES") != "1", "changes nothing");
        await using var dcom = Connect();
        await using var iis = await AppHostManager.OpenWritableAsync(dcom);
        await using var documents = await iis.GetSectionAsync("system.webServer/defaultDocument");
        await using var enabled = await documents.GetPropertyAsync("enabled");
        var before = Assert.IsType<bool>((await enabled.GetValueAsync()).Content);
        await enabled.SetValueAsync(!before);
        Assert.Equal(!before, (await enabled.GetValueAsync()).Content);

        await using var element = await documents.GetElementAsync("files");
        await using var files = await element.GetCollectionAsync();
        var count = await files!.GetCountAsync();
        await using var file = await files.CreateAsync("add");
        await using (var name = await file.GetPropertyAsync("value"))
        {
            await name.SetValueAsync("ironmsrpc-test.htm");
        }

        await files.AddAsync(file, 0);
        Assert.Equal(count + 1, await files.GetCountAsync());
        await using (var first = await files.GetItemAsync(0))
        await using (var name = await first.GetPropertyAsync("value"))
        {
            Assert.Equal("ironmsrpc-test.htm", await name.GetStringValueAsync());
        }

        await files.DeleteAsync(0);
        Assert.Equal(count, await files.GetCountAsync());
    }

    /// <summary>
    /// With <c>IRONMSRPC_TEST_IIS_POOL</c>, a name that starts with <c>ironwmi-test-</c> and that no pool has: creates an
    /// application pool of that name, commits, changes, starts, recycles and stops it, and removes it, also when something fails.
    /// </summary>
    [SkippableFact]
    public async Task APoolThatTheTestCreatesAndRemoves()
    {
        var name = Require("IRONMSRPC_TEST_IIS_POOL");
        Assert.StartsWith("ironwmi-test-", name, StringComparison.Ordinal);
        await using var dcom = Connect();
        Assert.True(await FindPoolAsync(dcom, name) is null, "the pool exists already");
        var before = await ReadAllAsync(dcom);
        try
        {
            await UsePoolAsync(dcom, name);
        }
        finally
        {
            for (var i = 0; ; i++)
            {
                try
                {
                    await RemovePoolAsync(dcom, name);
                    break;
                }
                catch (Exception) when (i < 3)
                {
                    await Task.Delay(TimeSpan.FromSeconds(2));
                }
            }

            Assert.True(await FindPoolAsync(dcom, name) is null, "THE POOL OF THE TEST IS LEFT");
        }

        Assert.True(before == await ReadAllAsync(dcom), "the pools and sites are not as before");
    }

    private static async Task UsePoolAsync(DcomClient dcom, string name)
    {
        await using (var iis = await IisAdmin.OpenAsync(dcom))
        {
            await using var section = await iis.Manager.GetSectionAsync(AppHostPath.ApplicationPools);
            await using var pools = await section.GetCollectionAsync();
            await using var pool = await pools!.CreateAsync("add");
            await SetAsync(pool, "name", name);

            // It stays stopped until the test starts it.
            await SetAsync(pool, "autoStart", false);
            await pools.AddAsync(pool);
            Assert.Null(await FindPoolAsync(dcom, name));
            await iis.CommitAsync();
        }

        var created = await WaitForAsync(dcom, name, IisState.Stopped);
        Assert.Equal((false, PoolIdentityType.ApplicationPoolIdentity), (created.AutoStart, created.IdentityType));

        // An account that does not exist, for a pool that does not run.
        var place = new IdentityPlace.Pool(name);
        const string User = "ironwmi-test-nobody";
        foreach (var isNew in (bool[])[true, false])
        {
            var password = RandomNumberGenerator.GetHexString(32);
            await using (var iis = await IisAdmin.OpenAsync(dcom))
            {
                await (isNew ? iis.SetIdentityAsync(place, User, password) : iis.SetPasswordAsync(place, password));
                await iis.CommitAsync();
            }

            var changed = await WaitForAsync(dcom, name, IisState.Stopped);
            Assert.Equal((PoolIdentityType.SpecificUser, User), (changed.IdentityType, changed.UserName));
            await using var reader = await IisAdmin.OpenAsync(dcom);
            Assert.Contains(new IdentityUse(place, User), await reader.GetIdentitiesAsync());
            await using var section = await reader.Manager.GetSectionAsync(AppHostPath.ApplicationPools);
            await using var pools = await section.GetCollectionAsync();
            await using var pool = await pools!.GetItemAsync((await IndexOfAsync(pools, name))!.Value);
            await using var process = await pool.GetElementAsync("processModel");
            await using var written = await process.GetPropertyAsync("password");
            Assert.True(await written.GetStringValueAsync() == password, "another password was written");
        }

        await using (var iis = await IisAdmin.OpenAsync(dcom))
        {
            await iis.SetSystemIdentityAsync(name, PoolIdentityType.ApplicationPoolIdentity);
            await iis.CommitAsync();
        }

        var restored = await WaitForAsync(dcom, name, IisState.Stopped);
        Assert.Equal((PoolIdentityType.ApplicationPoolIdentity, ""), (restored.IdentityType, restored.UserName ?? ""));

        await using var runner = await IisAdmin.OpenReadOnlyAsync(dcom);
        await runner.StartPoolAsync(name);
        await WaitForAsync(dcom, name, IisState.Started);
        await runner.RecyclePoolAsync(name);
        await WaitForAsync(dcom, name, IisState.Started);
        await runner.StopPoolAsync(name);
        await WaitForAsync(dcom, name, IisState.Stopped);
        await Assert.ThrowsAnyAsync<Exception>(() => runner.RecyclePoolAsync(name));
    }

    private static async Task RemovePoolAsync(DcomClient dcom, string name)
    {
        if (await FindPoolAsync(dcom, name) is not { } found)
        {
            return;
        }

        await using var iis = await IisAdmin.OpenAsync(dcom);
        if (found.State == IisState.Started)
        {
            await iis.StopPoolAsync(name);
        }

        await using var section = await iis.Manager.GetSectionAsync(AppHostPath.ApplicationPools);
        await using var pools = await section.GetCollectionAsync();
        if (await IndexOfAsync(pools!, name) is { } index)
        {
            await pools!.DeleteAsync(index);
            await iis.CommitAsync();
        }
    }

    private static async Task<uint?> IndexOfAsync(AppHostElementCollection pools, string name)
    {
        var count = await pools.GetCountAsync();
        for (var i = 0u; i < count; i++)
        {
            await using var pool = await pools.GetItemAsync(i);
            await using var property = await pool.GetPropertyAsync("name");
            if (string.Equals(await property.GetStringValueAsync(), name, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return null;
    }

    private static async Task SetAsync(AppHostElement element, string name, AppHostValue value)
    {
        await using var property = await element.GetPropertyAsync(name);
        await property.SetValueAsync(value);
    }

    private static async Task<ApplicationPool?> FindPoolAsync(DcomClient dcom, string name)
    {
        await using var iis = await IisAdmin.OpenReadOnlyAsync(dcom);
        var pools = await iis.GetApplicationPoolsAsync();
        return pools.SingleOrDefault(pool => string.Equals(pool.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Waits until the service has taken what was committed or asked.</summary>
    private static async Task<ApplicationPool> WaitForAsync(DcomClient dcom, string name, IisState state)
    {
        ApplicationPool? last = null;
        for (var i = 0; i < 40; i++)
        {
            last = await FindPoolAsync(dcom, name);
            if (last?.State == state)
            {
                return last;
            }

            await Task.Delay(500);
        }

        throw new TimeoutException($"the pool did not become {state}: {last}");
    }

    /// <summary>Everything about the pools, the sites and the accounts, to compare.</summary>
    private static async Task<string> ReadAllAsync(DcomClient dcom)
    {
        await using var iis = await IisAdmin.OpenReadOnlyAsync(dcom);
        return JsonSerializer.Serialize(new object[]
        {
            await iis.GetApplicationPoolsAsync(),
            await iis.GetSitesAsync(),
            await iis.GetVirtualDirectoriesAsync(),
            (await iis.GetIdentitiesAsync()).Select(used => used.ToString()),
        });
    }

    private static DcomClient Connect() => new(
        Require("IRONMSRPC_TEST_IIS_SERVER"),
        new RpcConnectionOptions
        {
            Credential = new NetworkCredential(Require("IRONMSRPC_TEST_USER"), Require("IRONMSRPC_TEST_PASSWORD")),
            Package = SecurityPackage.Ntlm,
        });

    private static string Require(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }
}
