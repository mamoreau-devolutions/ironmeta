using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Iis.Server;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests;

namespace Devolutions.IronMsrpc.Iis.Tests;

/// <summary>The client against the test server, in memory with NTLM at packet privacy.</summary>
public class IisAdminTests
{
    private const string Documents = "system.webServer/defaultDocument";
    private static readonly NetworkCredential Alice = new("alice", "Passw0rd!", "EXAMPLE");

    [Fact]
    public async Task PoolsAndSites()
    {
        await using var dcom = Serve(CreateStore());
        await using var iis = await IisAdmin.OpenReadOnlyAsync(dcom);
        var pools = await iis.GetApplicationPoolsAsync();
        Assert.Equal(
            [
                new ApplicationPool
                {
                    Name = "DefaultAppPool",
                    State = IisState.Started,
                    AutoStart = true,
                    PipelineMode = "Integrated",
                    RuntimeVersion = "v4.0",
                    IdentityType = PoolIdentityType.ApplicationPoolIdentity,
                },
                new ApplicationPool
                {
                    Name = "Intranet",
                    State = IisState.Started,
                    AutoStart = true,
                    PipelineMode = "Integrated",
                    RuntimeVersion = "v4.0",
                    IdentityType = PoolIdentityType.SpecificUser,
                    UserName = @"EXAMPLE\svc-web",
                },
            ],
            pools);

        var site = Assert.Single(await iis.GetSitesAsync());
        Assert.Equal(("Default Web Site", 1, IisState.Started), (site.Name, site.Id, site.State));
        Assert.Equal([new SiteBinding("http", "*:80:")], site.Bindings);

        var directories = await iis.GetVirtualDirectoriesAsync();
        Assert.Equal(2, directories.Count);
        Assert.Equal(
            (@"\\files\web", "DefaultAppPool"), (directories[1].PhysicalPath, directories[1].ApplicationPool));

        // The read-only manager changes nothing.
        await FailsAsync(
            AppHostError.LockViolation, iis.SetPasswordAsync(new IdentityPlace.Pool("Intranet"), "new secret"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => iis.CommitAsync());
    }

    [Fact]
    public async Task ThePasswordOfAnAccount()
    {
        var store = CreateStore();
        await using var dcom = Serve(store);
        await using var iis = await IisAdmin.OpenAsync(dcom);
        Assert.Equal(AppHostPath.Server, await iis.Manager.GetCommitPathAsync());
        var uses = await iis.GetIdentitiesAsync();
        Assert.Equal(
            [
                new(new IdentityPlace.Pool("Intranet"), @"EXAMPLE\svc-web"),
                new(new IdentityPlace.Directory("Default Web Site", "/", "/files"), "svc-web@example.com"),
            ],
            uses);
        foreach (var used in uses)
        {
            await iis.SetPasswordAsync(used.Place, "new secret");
        }

        object? PoolPassword() => store.GetSection(AppHostPath.ApplicationPools, AppHostPath.Server)!
            .GetItem("name", "Intranet")!.GetChild("processModel")!.GetValue("password")?.Content;
        Assert.Equal("old secret", PoolPassword());
        await iis.CommitAsync();
        Assert.Equal("new secret", PoolPassword());
        var files = store.GetSection(AppHostPath.Sites, AppHostPath.Server)!
            .GetItem("name", "Default Web Site")!.GetItem("path", "/")!.GetItem("path", "/files")!;
        Assert.Equal("new secret", files.GetValue("password")?.Content);

        // Another account, then none.
        await iis.SetIdentityAsync(new IdentityPlace.Pool("defaultapppool"), @"EXAMPLE\other", "another");
        var pool = (await iis.GetApplicationPoolsAsync())[0];
        Assert.Equal((PoolIdentityType.SpecificUser, @"EXAMPLE\other"), (pool.IdentityType, pool.UserName));
        await iis.SetSystemIdentityAsync("DefaultAppPool", PoolIdentityType.NetworkService);
        pool = (await iis.GetApplicationPoolsAsync())[0];
        Assert.Equal((PoolIdentityType.NetworkService, null), (pool.IdentityType, pool.UserName));
        await Assert.ThrowsAsync<ArgumentException>(
            () => iis.SetSystemIdentityAsync("DefaultAppPool", PoolIdentityType.SpecificUser));

        await iis.SetIdentityAsync(new IdentityPlace.PoolDefaults(), "defaults", "x");
        await iis.SetIdentityAsync(new IdentityPlace.DirectoryDefaults(), "defaults", "x");
        Assert.Equal(4, (await iis.GetIdentitiesAsync()).Count);

        // The defaults use an account only as long as they are of a specific user: its name may stay there after that.
        await using (var pools = await iis.Manager.GetSectionAsync(AppHostPath.ApplicationPools))
        {
            await using var defaults = await pools.GetElementAsync("applicationPoolDefaults");
            await using var process = await defaults.GetElementAsync("processModel");
            await using var kind = await process.GetPropertyAsync("identityType");
            await kind.SetValueAsync(nameof(PoolIdentityType.ApplicationPoolIdentity));
        }

        uses = await iis.GetIdentitiesAsync();
        Assert.Equal(3, uses.Count);
        Assert.DoesNotContain(uses, used => used.Place is IdentityPlace.PoolDefaults);
        await FailsAsync(
            AppHostError.InvalidIndex,
            iis.SetPasswordAsync(new IdentityPlace.Directory("Default Web Site", "/", "/missing"), "new secret"));
    }

    [Fact]
    public async Task APasswordIsNeverShown()
    {
        await using var dcom = Serve(CreateStore());
        await using var iis = await IisAdmin.OpenAsync(dcom);
        await using var pools = await iis.Manager.GetSectionAsync(AppHostPath.ApplicationPools);
        await using var items = await pools.GetCollectionAsync();
        await using var pool = await items!.GetItemAsync(1);
        await using var process = await pool.GetElementAsync("processModel");
        await using var password = await process.GetPropertyAsync("password");
        var value = await password.GetValueAsync();
        Assert.Equal("old secret", value);
        Assert.Equal(true, await password.GetMetadataAsync("isPropertyEncrypted"));

        // A value that the server refuses is not in the error either.
        await using var kind = await process.GetPropertyAsync("identityType");
        var error = await Assert.ThrowsAsync<RpcException>(() => kind.SetValueAsync("old secret"));
        Assert.Equal(AppHostError.InvalidData, error.Status);
        Assert.DoesNotContain("secret", $"{value} {error}", StringComparison.Ordinal);
    }

    [Fact]
    public async Task StartStopAndRecycle()
    {
        var store = CreateStore();
        await using var dcom = Serve(store);
        await using var iis = await IisAdmin.OpenAsync(dcom);
        await iis.RecyclePoolAsync("intranet");
        await FailsAsync(AppHostError.AlreadyRunning, iis.StartPoolAsync("Intranet"));
        await iis.StopPoolAsync("Intranet");
        Assert.Equal(IisState.Stopped, (await iis.GetApplicationPoolsAsync())[1].State);
        await using (var other = await IisAdmin.OpenReadOnlyAsync(dcom))
        {
            Assert.Equal(IisState.Stopped, (await other.GetApplicationPoolsAsync())[1].State);
        }

        await FailsAsync(AppHostError.NotActive, iis.RecyclePoolAsync("Intranet"));
        await iis.StartPoolAsync("Intranet");
        await iis.StopSiteAsync("Default Web Site");
        Assert.Equal(IisState.Stopped, (await iis.GetSitesAsync())[0].State);
        await iis.StartSiteAsync("Default Web Site");
        await FailsAsync(AppHostError.InvalidIndex, iis.RecyclePoolAsync("Missing"));
        Assert.Equal(["Recycle", "Stop", "Start", "Stop", "Start"], store.Executed.Select(run => run.Method));
        Assert.Equal("Intranet", store.Executed[0].Name);
    }

    [Fact]
    public async Task AnySection()
    {
        const string site = "MACHINE/WEBROOT/APPHOST/Default Web Site";
        var store = CreateStore();
        await using var dcom = Serve(store);
        await using var iis = await AppHostManager.OpenWritableAsync(dcom);
        await using var documents = await iis.GetSectionAsync(Documents, site);
        Assert.Equal("defaultDocument", await documents.GetNameAsync());
        await using var enabled = await documents.GetPropertyAsync("enabled");
        Assert.Equal(true, await enabled.GetMetadataAsync("isDefaultValue"));
        await enabled.SetValueAsync(false);
        Assert.Equal("false", await enabled.GetStringValueAsync());
        await FailsAsync(AppHostError.InvalidData, enabled.SetValueAsync("perhaps"));
        await FailsAsync(AppHostError.FileCheckedOut, iis.SetCommitPathAsync(site));

        var properties = await documents.GetPropertiesAsync();
        Assert.Equal("enabled", await Assert.Single(properties).GetNameAsync());
        await AppHostObject.DisposeAllAsync(properties);
        Assert.Null(await documents.GetCollectionAsync());
        Assert.Empty(await documents.GetMethodsAsync());
        await using var child = Assert.Single(await documents.GetChildElementsAsync());
        await using var files = await child.GetCollectionAsync();
        await using var file = await files!.CreateAsync("add");
        await using (var name = await file.GetPropertyAsync("value"))
        {
            await name.SetValueAsync("index.htm");
        }

        await files.AddAsync(file, 0);
        await FailsAsync(AppHostError.AlreadyExists, files.AddAsync(file));
        Assert.Equal(2u, await files.GetCountAsync());
        await files.DeleteAsync(1);
        await FailsAsync(AppHostError.InvalidIndex, files.GetItemAsync(1));
        await iis.CommitChangesAsync();

        // Only that site has it.
        var committed = store.GetSection(Documents, site)!;
        Assert.Equal(false, committed.GetValue("enabled")?.Content);
        var item = Assert.Single(committed.GetChild("files")!.Items!);
        Assert.Equal("index.htm", item.GetValue("value")?.Content);
        Assert.Equal(true, store.GetSection(Documents, AppHostPath.Server)!.GetValue("enabled")?.Content);

        var sections = (await iis.GetMetadataAsync("availableSections")).Content as string;
        Assert.Contains("system.applicationhost/applicationpools", sections, StringComparison.Ordinal);
        await FailsAsync(AppHostError.FileNotFound, iis.GetSectionAsync("missing"));
    }

    private static async Task FailsAsync(uint status, Task call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(() => call)).Status);

    private static IisStore CreateStore()
    {
        var store = new IisStore();
        store.SetSection(
            AppHostPath.ApplicationPools,
            AppHostPath.Server,
            IisNode.ApplicationPools()
                .Add("add", pool => pool.Set("name", "DefaultAppPool"))
                .Add("add", pool => pool.Set("name", "Intranet").Edit("processModel", process => process
                    .Set("identityType", "SpecificUser")
                    .Set("userName", @"EXAMPLE\svc-web")
                    .Set("password", "old secret"))));
        store.SetSection(
            AppHostPath.Sites,
            AppHostPath.Server,
            IisNode.Sites().Add("site", site => site
                .Set("name", "Default Web Site")
                .Set("id", 1u)
                .Edit("bindings", bindings => bindings.Add("binding", binding => binding
                    .Set("protocol", "http")
                    .Set("bindingInformation", "*:80:")))
                .Add("application", application => application
                    .Set("path", "/")
                    .Set("applicationPool", "DefaultAppPool")
                    .Add("virtualDirectory", directory => directory
                        .Set("path", "/")
                        .Set("physicalPath", @"C:\inetpub\wwwroot"))
                    .Add("virtualDirectory", directory => directory
                        .Set("path", "/files")
                        .Set("physicalPath", @"\\files\web")
                        .Set("userName", "svc-web@example.com")
                        .Set("password", "old secret")))));
        store.SetSection(
            Documents,
            AppHostPath.Server,
            new IisNode("defaultDocument").With("enabled", true).WithChild(new IisNode("files")
                .WithItems(new IisNode("add").With("value", ""))
                .Add("add", file => file.Set("value", "default.htm"))));
        return store;
    }

    /// <summary>A client of a server of <paramref name="store"/>.</summary>
    private static DcomClient Serve(IisStore store)
    {
        var dcom = store.CreateServer();
        dcom.SetEndpoint("server", 49152);
        return new("server", new RpcConnectionOptions
        {
            Connector = new Network(new RpcServer(
                dcom.CreateServices(),
                new RpcServerOptions
                {
                    Accounts = [Alice],
                    SecurityContextFactory = SspiSecurityContextFactory.Instance,
                })),
            Credential = Alice,
            Package = SecurityPackage.Ntlm,
        });
    }

    /// <summary>Connections in memory to a server, whatever the port.</summary>
    private sealed class Network(RpcServer server) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, other) = DuplexStream.Create();
            _ = ServeAsync(new StreamTransport(other));
            return new(new ConnectedStream(client));
        }

        private async Task ServeAsync(IRpcTransport transport)
        {
            try
            {
                await server.ServeAsync(transport, CancellationToken.None);
            }
            catch (Exception)
            {
                // The client sees it.
            }
        }
    }
}
