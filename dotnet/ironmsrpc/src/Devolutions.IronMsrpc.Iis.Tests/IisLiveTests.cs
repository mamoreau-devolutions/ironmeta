using System.Net;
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
