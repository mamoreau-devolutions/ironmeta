using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP: the firewall of Windows blocks it unless its rule "Remote Service Management (RPC)" is enabled. Set
/// <c>IRONMSRPC_TEST_SCMR_TCP</c> for these tests, as for that of the Rust crate <c>ironmsrpc-scmr</c>.
/// Those that create a service also need <c>IRONMSRPC_TEST_CREATE_SERVICES</c> to be 1.
/// </summary>
public class ServicesLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsServices(SecurityPackage package)
    {
        await using var rpc = await ConnectAsync(package);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync();
        var services = await manager.GetServicesAsync();
        Assert.True(services.Count > 50, $"only {services.Count} services");

        // The endpoint mapper runs on every Windows host.
        var entry = Assert.Single(services, s => s.ServiceName.Equals("RpcSs", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(ServiceState.Running, entry.Status.State);

        await using var service = await manager.OpenServiceAsync(
            "RpcSs", ServiceAccess.QueryStatus | ServiceAccess.QueryConfiguration | ServiceAccess.EnumerateDependents);
        Assert.Equal(ServiceState.Running, (await service.GetStatusAsync()).State);
        var process = await service.GetProcessStatusAsync();
        Assert.Equal(ServiceState.Running, process.Status.State);
        Assert.NotEqual(0u, process.ProcessId);
        var configuration = await service.GetConfigurationAsync();
        Assert.Contains("svchost", configuration.BinaryPath, StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(configuration.Dependencies);
        Assert.Equal(entry.DisplayName, configuration.DisplayName);
        Assert.True((await service.GetDescriptionAsync())?.Length > 20);
        Assert.False(await service.IsDelayedAutoStartAsync());
        Assert.NotEmpty(await service.GetDependentServicesAsync(ServiceStateFilter.Active));

        var displayName = await manager.GetDisplayNameAsync("RpcSs");
        Assert.Equal(configuration.DisplayName, displayName);
        Assert.Equal("RpcSs", await manager.GetServiceNameAsync(displayName), ignoreCase: true);
        await FailsAsync(
            ServiceError.ServiceDoesNotExist,
            () => manager.OpenServiceAsync("NoSuchService", ServiceAccess.QueryStatus));
    }

    /// <summary>The server pages with a small buffer: the resume index only grows, and no service is missed.</summary>
    [SkippableFact]
    public async Task ListsServicesByPages()
    {
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync();
        var expected = (await manager.GetServicesAsync()).Select(s => s.ServiceName).ToList();
        var names = new List<string>();
        var resume = 0u;
        var pages = 0;
        while (true)
        {
            var page = await rpc.CallAsync(
                ServiceControl.EnumServicesStatus,
                (manager.Handle, (uint)ServiceType.Win32, (uint)ServiceStateFilter.All, 4096u, resume));
            names.AddRange(ServiceEntry.DecodeAll(page.Buffer, page.Count).Select(s => s.ServiceName));
            pages++;
            if (page.Error == 0)
            {
                break;
            }

            Assert.Equal(ServiceError.MoreData, page.Error);
            Assert.True(page.ResumeIndex > resume);
            resume = page.ResumeIndex.Value;
        }

        Assert.True(pages > 2);
        Assert.Equal(expected, names);
    }

    /// <summary>
    /// Creates a service that never runs, changes and deletes it. Its account and password are not changed: that is
    /// only tested offline.
    /// </summary>
    [SkippableFact]
    public async Task CreatesChangesAndDeletes()
    {
        LiveServer.RequireOne("IRONMSRPC_TEST_CREATE_SERVICES");
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync(
            ServiceManagerAccess.Connect | ServiceManagerAccess.CreateService);

        // Starting a service that runs, and interrogating it, change nothing.
        await using (var running = await manager.OpenServiceAsync(
            "RpcSs", ServiceAccess.Start | ServiceAccess.Interrogate))
        {
            await FailsAsync(ServiceError.ServiceAlreadyRunning, () => running.StartAsync());
            Assert.Equal(ServiceState.Running, (await running.ControlAsync(ServiceControlCode.Interrogate)).State);
        }

        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        await using (var service = await manager.CreateServiceAsync(
            new NewService
            {
                ServiceName = name,
                DisplayName = $"{name} (created)",
                ErrorControl = ServiceErrorControl.Ignore,
                BinaryPath = @"%SystemRoot%\System32\cmd.exe /c exit 0",
            },
            ServiceAccess.QueryConfiguration | ServiceAccess.ChangeConfiguration | ServiceAccess.QueryStatus
                | ServiceAccess.ReadControl | ServiceAccess.WriteDac | ServiceAccess.Delete))
        {
            try
            {
                Assert.Null(await service.GetDescriptionAsync());
                await service.ChangeConfigurationAsync(new ServiceConfigurationChange
                {
                    DisplayName = $"{name} (changed)",
                    StartType = ServiceStartType.Disabled,
                });
                await service.SetDescriptionAsync("Created by a test; safe to delete.");
                var configuration = await service.GetConfigurationAsync();
                Assert.Equal($"{name} (changed)", configuration.DisplayName);
                Assert.Equal(ServiceStartType.Disabled, configuration.StartType);
                Assert.Equal(
                    (ServiceType.Win32OwnProcess, ServiceErrorControl.Ignore, "LocalSystem"),
                    (configuration.ServiceType, configuration.ErrorControl, configuration.AccountName));
                Assert.EndsWith("cmd.exe /c exit 0", configuration.BinaryPath);
                Assert.Equal("Created by a test; safe to delete.", await service.GetDescriptionAsync());
                Assert.Equal(ServiceState.Stopped, (await service.GetStatusAsync()).State);
                await service.SetDescriptionAsync(null);
                Assert.True(string.IsNullOrEmpty(await service.GetDescriptionAsync()));

                await service.ChangeConfigurationAsync(
                    new ServiceConfigurationChange { StartType = ServiceStartType.Automatic });
                await service.SetDelayedAutoStartAsync(true);
                Assert.True(await service.IsDelayedAutoStartAsync());
                await service.ChangeConfigurationAsync(
                    new ServiceConfigurationChange { StartType = ServiceStartType.Manual });

                // The DACL, read, written back as it is, and read again: SE_SELF_RELATIVE and SE_DACL_PRESENT.
                var dacl = await service.GetSecurityAsync(ServiceSecurityInformation.Dacl);
                Assert.Equal(1, dacl[0]);
                Assert.Equal(0x8004, BitConverter.ToUInt16(dacl, 2) & 0x8004);
                await service.SetSecurityAsync(ServiceSecurityInformation.Dacl, dacl);
                Assert.Equal(dacl, await service.GetSecurityAsync(ServiceSecurityInformation.Dacl));
            }
            finally
            {
                await service.DeleteAsync();
            }
        }

        await FailsAsync(
            ServiceError.ServiceDoesNotExist, () => manager.OpenServiceAsync(name, ServiceAccess.QueryStatus));
    }

    /// <summary>
    /// Creates a service whose program is no service, tries to restart it, and deletes it: the service manager starts
    /// the program, which ends at once.
    /// </summary>
    [SkippableFact]
    public async Task RestartsAServiceThatFails()
    {
        LiveServer.RequireOne("IRONMSRPC_TEST_CREATE_SERVICES");
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync(
            ServiceManagerAccess.Connect | ServiceManagerAccess.CreateService);
        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        await using var service = await manager.CreateServiceAsync(
            new NewService
            {
                ServiceName = name,
                ErrorControl = ServiceErrorControl.Ignore,
                BinaryPath = @"%SystemRoot%\System32\cmd.exe /c exit 0",
            },
            ServiceAccess.QueryStatus | ServiceAccess.Delete);
        try
        {
            Assert.Empty(await manager.StopServiceAsync(name, TimeSpan.FromSeconds(30)));
            var status = await service.WaitForStateAsync(ServiceState.Stopped, TimeSpan.FromSeconds(5));
            Assert.Equal(ServiceState.Stopped, status.State);

            // The start itself fails, or the service is seen to have stopped.
            var error = await Assert.ThrowsAnyAsync<RpcException>(
                () => manager.RestartServiceAsync(name, TimeSpan.FromSeconds(60)));
            Assert.Equal(RpcError.Status, error.Error);
            var late = await Assert.ThrowsAsync<TimeoutException>(
                () => service.WaitForStateAsync(ServiceState.Running, TimeSpan.FromSeconds(1)));
            Assert.Contains(name, late.Message, StringComparison.Ordinal);
        }
        finally
        {
            await service.DeleteAsync();
        }
    }

    /// <summary>
    /// Has the service <c>IRONMSRPC_TEST_SERVICE</c>, which is there for nothing else, run as the local account
    /// <c>IRONMSRPC_TEST_ACCOUNT</c>, whose password is <c>IRONMSRPC_TEST_ACCOUNT_PASSWORD</c> and which may log on as a service.
    /// Its program is no service, so it never runs: the error of the start tells whether the account logged on, which makes a
    /// profile of it on the server. Then the service is that of the system again.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RunsAsAnAccount(bool overTcp)
    {
        var name = LiveServer.Require("IRONMSRPC_TEST_SERVICE");
        var account = $@".\{LiveServer.Require("IRONMSRPC_TEST_ACCOUNT")}";
        var password = LiveServer.Require("IRONMSRPC_TEST_ACCOUNT_PASSWORD");
        await using var rpc = overTcp
            ? await ConnectAsync(SecurityPackage.Ntlm)
            : await LiveServer.ConnectEncryptedPipeAsync(ServiceControl.Pipe, ServiceControl.Interface);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync(ServiceManagerAccess.Connect);
        await using var service = await manager.OpenServiceAsync(
            name,
            ServiceAccess.QueryConfiguration | ServiceAccess.ChangeConfiguration | ServiceAccess.QueryStatus
                | ServiceAccess.Start);
        var before = await service.GetConfigurationAsync();
        Assert.Equal("LocalSystem", before.AccountName);
        try
        {
            await ChangeAsync(account, password);
            Assert.Equal(account, (await service.GetConfigurationAsync()).AccountName, ignoreCase: true);
            await FailsAsync(ServiceError.ServiceRequestTimeout, () => service.StartAsync());

            // With one character more: Windows takes it, and the account cannot log on.
            await ChangeAsync(account, password + "x");
            await FailsAsync(ServiceError.ServiceLogonFailed, () => service.StartAsync());
        }
        finally
        {
            await ChangeAsync("LocalSystem", "");
        }

        var after = await service.GetConfigurationAsync();
        Assert.Equal(
            (before.AccountName, before.BinaryPath, before.StartType, before.DisplayName),
            (after.AccountName, after.BinaryPath, after.StartType, after.DisplayName));

        Task ChangeAsync(string account, string password) => service.ChangeConfigurationAsync(
            new ServiceConfigurationChange { AccountName = account, Password = password });
    }

    private static async Task<RpcClient> ConnectAsync(SecurityPackage package)
    {
        var (host, options) = (LiveServer.Host, LiveServer.OptionsFor(package));
        LiveServer.Require("IRONMSRPC_TEST_SCMR_TCP");
        return await RpcConnection.ConnectAsync(host, ServiceControl.Interface, options);
    }

    private static async Task FailsAsync(uint status, Func<Task> call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(call)).Status);
}
