using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Registry;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>The interfaces that Windows serves on named pipes only, and the endpoint mapper on its own.</summary>
public class PipeLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.None)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    public async Task AsksTheEndpointMapper(SecurityPackage package, AuthLevel level)
    {
        await using var client = await LiveServer.ConnectPipeAsync("epmapper", Epm.Interface, level, package);
        Assert.Equal(level, client.AuthLevel);
        var directoryReplication = new SyntaxId("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0);
        var ports = await Task.WhenAll(
            RpcConnection.MapTcpAsync(client, directoryReplication),
            RpcConnection.MapTcpAsync(client, directoryReplication));
        Assert.Equal(ports[0], ports[1]);
        Assert.True(ports[0] > 1024);
    }

    /// <summary>
    /// Writes to a volatile key of its own only, <c>HKLM\SOFTWARE\ironmsrpc-test-&lt;guid&gt;</c>, and deletes it.
    /// </summary>
    [SkippableFact]
    public async Task ReadsAndWritesTheRegistry()
    {
        // The service starts when its pipe is opened.
        await using var rpc = await LiveServer.ConnectPipeAsync(RemoteRegistry.Pipe, RemoteRegistry.Interface);
        var registry = new RegistryClient(rpc);
        await using var machine = await registry.OpenRootAsync(RegistryRoot.LocalMachine, RegistryAccess.MaximumAllowed);
        Assert.True(await registry.GetVersionAsync(machine) >= 5);
        await using (var key = await registry.OpenKeyAsync(machine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
        {
            var product = (await registry.GetValueAsync(key, "ProductName")).AsString();
            Assert.StartsWith("Windows", product);
            Assert.True(uint.TryParse((await registry.GetValueAsync(key, "CurrentBuildNumber")).AsString(), out _));
            await FailsAsync(RegistryStatus.FileNotFound, () => registry.GetValueAsync(key, "NoSuchValue-ironmsrpc"));
            var values = await registry.GetValuesAsync(key);
            Assert.Equal((int)(await registry.GetInformationAsync(key)).ValueCount, values.Count);
            Assert.Equal(product, values.Single(v => v.Name == "ProductName").Value.AsString());

            // Larger than the first buffer: DigitalProductId.
            Assert.Contains(values, v => v.Value.Type == RegistryValueType.Binary && v.Value.Data.Length > 128);
        }

        await using var software = await registry.OpenKeyAsync(
            machine, "SOFTWARE", RegistryAccess.Read | RegistryAccess.CreateSubKey);
        var keys = await registry.GetSubKeysAsync(software);
        Assert.Equal((int)(await registry.GetInformationAsync(software)).SubKeyCount, keys.Count);
        Assert.Contains(keys, k => k.Name == "Microsoft");
        var descriptor = await registry.GetSecurityAsync(software);
        Assert.Equal(1, descriptor[0]);

        // SE_SELF_RELATIVE and SE_DACL_PRESENT.
        Assert.Equal(0x8004, BitConverter.ToUInt16(descriptor, 2) & 0x8004);

        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        var (created, isNew) = await registry.CreateKeyAsync(software, name, options: RegistryKeyOptions.Volatile);
        try
        {
            await using (created)
            {
                Assert.True(isNew);
                var written = new Dictionary<string, RegistryValue>
                {
                    [""] = RegistryValue.FromString("default"),
                    ["Text"] = RegistryValue.FromString("héllo"),
                    ["Path"] = RegistryValue.FromExpandString(@"%SystemRoot%\Temp"),
                    ["List"] = RegistryValue.FromStrings(["a", "bc"]),
                    ["Number"] = RegistryValue.FromUInt32(0xDEAD_BEEF),
                    ["Big"] = RegistryValue.FromUInt64(1UL << 40),
                    ["Bytes"] = RegistryValue.FromBinary([0, 1, 2, 255]),
                };
                foreach (var (value, data) in written)
                {
                    await registry.SetValueAsync(created, value, data);
                }

                await registry.FlushKeyAsync(created);
                var read = await registry.GetValuesAsync(created);
                Assert.Equal(written.Count, read.Count);
                Assert.All(read, v =>
                {
                    Assert.Equal(written[v.Name].Type, v.Value.Type);
                    Assert.Equal(written[v.Name].Data, v.Value.Data);
                });
                await registry.DeleteValueAsync(created, "Text");
                await FailsAsync(RegistryStatus.FileNotFound, () => registry.GetValueAsync(created, "Text"));
            }
        }
        finally
        {
            await registry.DeleteKeyAsync(software, name);
        }

        await FailsAsync(RegistryStatus.FileNotFound, () => registry.OpenKeyAsync(software, name));
    }

    /// <summary>
    /// In a volatile key of its own, <c>HKLM\SOFTWARE\ironmsrpc-test-&lt;guid&gt;</c>: values that are renamed, and the
    /// deletion of all of it. Without a symbolic link, which nothing could delete afterwards over this protocol.
    /// </summary>
    [SkippableFact]
    public async Task DeletesARegistryTree()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(RemoteRegistry.Pipe, RemoteRegistry.Interface);
        var registry = new RegistryClient(rpc);
        await using var machine = await registry.OpenRootAsync(
            RegistryRoot.LocalMachine, RegistryAccess.MaximumAllowed);
        await using var software = await registry.OpenKeyAsync(
            machine, "SOFTWARE", RegistryAccess.Read | RegistryAccess.CreateSubKey);
        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        await CreateAsync(name, RegistryKeyOptions.Volatile);
        try
        {
            await CreateAsync($@"{name}\Kept\Child", RegistryKeyOptions.Volatile);
            await CreateAsync($@"{name}\Tree\A\B", RegistryKeyOptions.Volatile);
            await CreateAsync($@"{name}\Tree\C", RegistryKeyOptions.Volatile);
            await using (var tree = await registry.OpenKeyAsync(
                software, $@"{name}\Tree", RegistryAccess.QueryValue | RegistryAccess.SetValue))
            {
                await registry.SetValueAsync(tree, "Old", RegistryValue.FromString("text"));
                await registry.SetValueAsync(tree, "Other", RegistryValue.FromString("other"));
                await FailsAsync(RegistryStatus.AlreadyExists, () => registry.RenameValueAsync(tree, "Old", "other"));
                await registry.RenameValueAsync(tree, "Old", "New");
                await registry.RenameValueAsync(tree, "New", "NEW");
                var values = await registry.GetValuesAsync(tree);
                Assert.Equal(["NEW", "Other"], values.Select(v => v.Name).Order(StringComparer.Ordinal));
                Assert.Equal("text", values.Single(v => v.Name == "NEW").Value.AsString());
            }

            await registry.DeleteTreeAsync(software, $@"{name}\Tree");
            await FailsAsync(RegistryStatus.FileNotFound, () => registry.OpenKeyAsync(software, $@"{name}\Tree"));
            await using var kept = await registry.OpenKeyAsync(software, $@"{name}\Kept");
            Assert.Equal("Child", Assert.Single(await registry.GetSubKeysAsync(kept)).Name);
        }
        finally
        {
            await registry.DeleteTreeAsync(software, name);
        }

        await FailsAsync(RegistryStatus.FileNotFound, () => registry.OpenKeyAsync(software, name));

        async Task CreateAsync(string path, RegistryKeyOptions options)
        {
            var (key, _) = await registry.CreateKeyAsync(software, path, options: options);
            await key.DisposeAsync();
        }
    }

    /// <summary>
    /// Shares <c>C:\Windows\Temp</c> under a name of its own, which nobody can use, and deletes the share.
    /// </summary>
    [SkippableFact]
    public async Task ChangesTheLimitAndPermissionsOfAShare()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(ServerService.Pipe, ServerService.Interface);
        var server = new ServerServiceClient(rpc);
        Assert.Contains(await server.GetDiskSharesAsync(), s => s is { Name: "ADMIN$", IsSpecial: true });
        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";

        // An empty DACL, then one that lets BUILTIN\Administrators read.
        byte[] nobody = [1, 0, 4, 0x80, .. new byte[12], 20, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0];
        byte[] administrators =
        [
            1, 0, 4, 0x80, .. new byte[12], 20, 0, 0, 0, 2, 0, 32, 0, 1, 0, 0, 0,
            0, 0, 24, 0, 0xA9, 0, 0x12, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0,
        ];
        await server.AddShareAsync(name, @"C:\Windows\Temp", "ironmsrpc live test", 5, nobody);
        try
        {
            var share = await server.GetShareWithSecurityAsync(name);
            Assert.Equal((5u, @"C:\Windows\Temp"), (share.MaxUses, share.Path));
            Assert.Equal(0, AceCount(share.SecurityDescriptor!));
            await server.SetShareMaxUsesAsync(name, ShareInformation.Unlimited);
            await server.SetShareSecurityAsync(name, administrators);
            share = await server.GetShareWithSecurityAsync(name);
            Assert.Equal(ShareInformation.Unlimited, share.MaxUses);
            Assert.Equal(1, AceCount(share.SecurityDescriptor!));
        }
        finally
        {
            await server.DeleteShareAsync(name);
        }

        static int AceCount(byte[] descriptor) =>
            BitConverter.ToUInt16(descriptor, (int)BitConverter.ToUInt32(descriptor, 16) + 4);
    }

    /// <summary>Shares <c>C:\Windows\Temp</c> under a name of its own, and deletes the share.</summary>
    [SkippableFact]
    public async Task ReadsAndWritesShares()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(ServerService.Pipe, ServerService.Interface);
        var server = new ServerServiceClient(rpc);
        var shares = await server.GetSharesAsync(withDetails: true);
        Assert.True(Assert.Single(shares, s => s.Name == "IPC$").IsSpecial);
        Assert.EndsWith(
            "windows", Assert.Single(shares, s => s.Name == "ADMIN$").Path, StringComparison.OrdinalIgnoreCase);
        await FailsAsync(ServerStatus.ShareNotFound, () => server.GetShareAsync("no-such-share"));

        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        await server.AddShareAsync(name, @"C:\Windows\Temp", "ironmsrpc live test");
        try
        {
            await FailsAsync(
                ServerStatus.DuplicateShare, () => server.AddShareAsync(name, @"C:\Windows\Temp", "again"));
            await server.SetShareRemarkAsync(name, "changed remark");
            var share = await server.GetShareAsync(name, withDetails: true);
            Assert.Equal(("changed remark", @"C:\Windows\Temp"), (share.Remark, share.Path));
        }
        finally
        {
            await server.DeleteShareAsync(name);
        }

        await FailsAsync(ServerStatus.ShareNotFound, () => server.GetShareAsync(name));

        var information = await server.GetServerInformationAsync();
        Assert.Equal(500u, information.PlatformId);
        Assert.True(information.MajorVersion >= 6);
        var time = await server.GetTimeAsync();
        Assert.InRange(time.UtcTime, DateTime.UtcNow.AddMinutes(-10), DateTime.UtcNow.AddMinutes(10));

        // This SMB session, its connection to IPC$, and this very pipe, which SMB2 names without \PIPE.
        var user = LiveServer.Credential.UserName.Split('\\')[^1];
        var sessions = await server.GetSessionsAsync(user: user);
        Assert.NotEmpty(sessions);
        Assert.All(sessions, s => Assert.Equal(user, s.User, ignoreCase: true));
        Assert.Contains(
            await server.GetConnectionsAsync("IPC$"), c => user.Equals(c.User, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(
            await server.GetOpenFilesAsync(user: user),
            f => @"\srvsvc".Equals(f.Path, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Only reads. Windows refuses these calls without RPC authentication.</summary>
    [SkippableFact]
    public async Task ReadsSessionsAndProcesses()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            LocalSessionManager.Pipe,
            LocalSessionManager.EnumerationInterface,
            AuthLevel.PacketPrivacy,
            others: LocalSessionManager.SessionInterface);
        var client = new TerminalServicesClient(rpc);
        var sessions = await client.GetSessionsAsync();
        Assert.Equal("Services", Assert.Single(sessions, s => s.Id == 0).Name, ignoreCase: true);
        foreach (var session in sessions)
        {
            Assert.Equal(session.State, await client.GetStateAsync(session.Id));
            _ = await client.IsDesktopLockedAsync(session.Id);
        }

        Assert.Equal(SessionType.Services, await client.GetSessionTypeAsync(0));
        Assert.Equal("", (await client.GetSessionInformationAsync(0)).UserName ?? "");
        Assert.All(await client.GetUserSessionsAsync(), s => Assert.NotNull(s.Information.LogonTime));

        await using var stations = await LiveServer.ConnectPipeAsync(WinStation.Pipe, WinStation.Interface, AuthLevel.PacketPrivacy);
        var processes = await new WinStationClient(stations).GetProcessesAsync();
        Assert.Contains(
            processes, p => "lsass.exe".Equals(p.Information?.ImageName, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(processes, p => p.UserSid is { Length: >= 12 });
    }

    /// <summary>Only reads. A disconnected session keeps the name of its client; a session has to exist.</summary>
    [SkippableFact]
    public async Task ReadsTheClientsOfSessions()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            LocalSessionManager.Pipe,
            LocalSessionManager.EnumerationInterface,
            AuthLevel.PacketPrivacy,
            others: LocalSessionManager.SessionInterface);
        var sessions = await new TerminalServicesClient(rpc).GetUserSessionsAsync();
        Skip.If(sessions.Count == 0, "no user is logged on to the server");
        await using var manager = await LiveServer.ConnectPipeAsync(
            RemoteConnectionManager.Pipe, RemoteConnectionManager.Interface, AuthLevel.PacketPrivacy);
        var client = new RemoteConnectionClient(manager);
        foreach (var session in sessions)
        {
            var details = await client.GetSessionClientAsync(session.Session.Id);
            Assert.DoesNotContain('\0', details.ComputerName);
            Assert.DoesNotContain('\0', details.UserName);
            if (session.Session.State == SessionState.Active)
            {
                _ = await client.GetLastInputTimeAsync(session.Session.Id);
                Assert.NotEmpty(details.ComputerName);
                Assert.NotEmpty(details.Address);
                Assert.NotEqual(IPAddress.Any, (await client.GetRemoteAddressAsync(session.Session.Id)).Address);
            }
        }
    }

    [SkippableFact]
    public async Task ReadsServices()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(ServiceControl.Pipe, ServiceControl.Interface);
        await using var manager = await new ServiceControlClient(rpc).OpenManagerAsync();
        Assert.Contains(await manager.GetServicesAsync(), s => s.ServiceName.Equals("RpcSs", StringComparison.OrdinalIgnoreCase));
    }

    private static async Task FailsAsync(uint status, Func<Task> action) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(action)).Status);
}
