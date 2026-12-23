using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>
/// The client against Windows, with the variables of the Rust tests: <c>IRONWMI_TEST_SERVER</c> (the full name for the
/// Kerberos tests), <c>IRONWMI_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONWMI_TEST_PASSWORD</c>, <c>IRONWMI_TEST_KDC</c>
/// (<c>tcp://</c> or the URL of a KDC proxy).
/// </summary>
public class WmiClientLiveTests
{
    /// <summary>A program that does nothing, for a minute.</summary>
    private const string Command = "cmd.exe /c ping -n 60 127.0.0.1 > nul";

    private const string EnvironmentClass = "Win32_Environment";

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static WmiClientOptions Options(string ns = "root\\cimv2")
    {
        var user = Variable("IRONWMI_TEST_USER").Split('\\', 2);
        return new WmiClientOptions
        {
            ServerName = Variable("IRONWMI_TEST_SERVER"),
            Credential = new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""),
            Namespace = ns,
        };
    }

    private static CimValue Text(string value) => new CimValue.String(value);

    private static string Name(InstanceType instance) => Assert.IsType<CimValue.String>(instance.Get("Name")).Value;

    private static async Task FailsAsync(WbemStatus status, Func<Task> action) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<WmiException>(action)).Status);

    private static async Task<uint> StartProcessAsync(WmiClient client)
    {
        var output = await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text(Command))]);
        Assert.Equal(new CimValue.Uint32(0), output!.Get("ReturnValue"));
        return Assert.IsType<CimValue.Uint32>(output.Get("ProcessId")).Value;
    }

    private static async Task CheckOperatingSystemAsync(WmiClient client)
    {
        var os = Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.IsType<CimValue.String>(os.Get("Caption"));
        Assert.IsType<CimValue.DateTime>(os.Get("LastBootUpTime"));
        Assert.IsType<CimValue.Uint32>(os.Get("NumberOfUsers"));
        Assert.IsType<CimValue.Array>(os.Get("MUILanguages"));
        Assert.Equal("Win32_OperatingSystem=@", os.RelativePath());
    }

    /// <summary>The SSPI of Windows, with the account, or as a current user who has it for the network.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task WithTheSspiOfWindows(SecurityPackage package, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var options = Options() with { Authentication = package, Backend = SecurityBackend.System };

        var account = options.Credential!;
        if (isCurrentUser)
        {
            await NetworkUser.RunAsync(account, () => RunAsync(options with { Credential = null, UseCurrentUser = true }));
            return;
        }

        // Outside of the domain, Windows finds no KDC for its short name.
        var domain = options.ServerName.Split('.', 2)[^1];
        await RunAsync(options with { Credential = new NetworkCredential(account.UserName, account.Password, domain) });

        static async Task RunAsync(WmiClientOptions options)
        {
            await using var client = await WmiClient.ConnectAsync(options);
            await CheckOperatingSystemAsync(client);
        }
    }

    /// <summary>Calls that are signed and not encrypted, and a language.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task PacketIntegrity(SecurityPackage package)
    {
        await using var client = await WmiClient.ConnectAsync(Options() with
        {
            Authentication = package,
            KdcUrl = package == SecurityPackage.Kerberos ? new Uri(Variable("IRONWMI_TEST_KDC")) : null,
            AuthenticationLevel = AuthLevel.PacketIntegrity,
            Locale = "MS_409",
        });
        await CheckOperatingSystemAsync(client);
    }

    /// <summary>Reads only: a test does not restart a server that others use.</summary>
    [SkippableFact]
    public async Task Registry()
    {
        const RegistryHive Hive = RegistryHive.LocalMachine;
        const string Windows = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
        await using var client = await WmiClient.ConnectAsync(Options());
        var registry = client.OpenRegistry();
        Assert.Contains("Windows NT", await registry.GetKeysAsync(Hive, @"SOFTWARE\Microsoft"));
        var values = (await registry.GetValuesAsync(Hive, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            .ToDictionary(v => v.Name, v => v.Value);
        Assert.StartsWith("Windows", Assert.IsType<string>(values["ProductName"]));
        Assert.Equal(10u, values["CurrentMajorVersionNumber"]);
        Assert.NotEmpty(Assert.IsType<byte[]>(values["DigitalProductId"]));
        Assert.NotEqual(0ul, Assert.IsType<ulong>(values["InstallTime"]));
        var temp = await registry.GetValueAsync(
            Hive, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "TEMP", RegistryValueType.ExpandedText);
        Assert.Contains(@":\", Assert.IsType<string>(temp));
        Assert.IsType<string[]>(await registry.GetValueAsync(
            Hive, @"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages", RegistryValueType.MultiText));

        // The two views of a 64-bit server.
        Assert.NotEqual(
            await registry.GetValueAsync(Hive, Windows, "ProgramFilesDir", RegistryValueType.Text),
            await client.OpenRegistry(32).GetValueAsync(Hive, Windows, "ProgramFilesDir", RegistryValueType.Text));
        var error = await Assert.ThrowsAsync<WmiMethodException>(() => registry.GetKeysAsync(Hive, @"IronWmi\Nowhere"));
        Assert.Equal(unchecked((int)0x8007_0002), WmiError.HResultOf(error));
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task Query(SecurityPackage package)
    {
        await using var client = await WmiClient.ConnectAsync(Options() with { Authentication = package });
        await CheckOperatingSystemAsync(client);
        await FailsAsync(
            WbemStatus.InvalidClass, async () => await client.QueryAsync("SELECT * FROM Ironwmi_None").ToListAsync());
        await FailsAsync(WbemStatus.InvalidQuery, async () => await client.QueryAsync("SELEKT").ToListAsync());
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task Kerberos(SecurityPackage package)
    {
        var options = Options() with { Authentication = package, KdcUrl = new Uri(Variable("IRONWMI_TEST_KDC")) };
        await using var client = await WmiClient.ConnectAsync(options);
        await CheckOperatingSystemAsync(client);
    }

    [SkippableFact]
    public async Task RefusedCredentials()
    {
        var options = Options();
        options = options with { Credential = new("ironwmi-nobody", "wrong", options.Credential!.Domain) };
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => WmiClient.ConnectAsync(options));
        Assert.Equal(SecurityError.LogonDenied, error.Error);
        Assert.Equal(WmiError.AccessDenied, WmiError.HResultOf(error));
    }

    /// <summary>From a service to those that it needs, and back.</summary>
    [SkippableFact]
    public async Task Associations()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        var service = await client.GetAsync("Win32_Service.Name=\"Winmgmt\"");
        var filter = new AssociationFilter { AssociationClass = "Win32_DependentService", ResultClass = "Win32_BaseService" };
        var related = await client.AssociatorsAsync(service, filter).ToListAsync();
        var rpc = related.Single(o => IsNamed(o, "RpcSs"));
        Assert.Contains(await client.AssociatorsAsync(rpc, filter).ToListAsync(), o => IsNamed(o, "Winmgmt"));
        var links = new AssociationFilter { ResultClass = "Win32_DependentService" };
        Assert.True(await client.ReferencesAsync(service, links).CountAsync() >= related.Count);

        // Two associations away: the computer of the service, then its operating system.
        var computer = (await client.AssociatorsAsync(service).ToListAsync()).Single(o => o.ClassName == "Win32_ComputerSystem");
        filter = new AssociationFilter { AssociationClass = "Win32_SystemOperatingSystem" };
        Assert.Single(await client.AssociatorsAsync(computer, filter).ToListAsync());

        static bool IsNamed(InstanceType instance, string name) =>
            string.Equals(Name(instance), name, StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public async Task ObjectsAndClasses()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        const string path = "Win32_Service.Name=\"Winmgmt\"";
        var service = await client.GetAsync(path);
        Assert.Equal(path, service.RelativePath());
        Assert.Equal(Text("Running"), service.Get("State"));
        await FailsAsync(WbemStatus.NotFound, () => client.GetAsync("Win32_Service.Name=\"ironwmi-none\""));

        var process = await client.GetClassAsync("Win32_Process", includeAmended: true);
        Assert.Contains(process.Method("Create")!.InputParameters()!.Class.Properties, p => p.Name == "CommandLine");
        Assert.Contains(process.Current.Class.Qualifiers, q => q.Name == "Description");

        // Calls on one client go on at the same time.
        var os = client.GetAsync("Win32_OperatingSystem=@");
        var services = client.QueryAsync("SELECT Name FROM Win32_Service").ToListAsync().AsTask();
        var plain = client.GetClassAsync("Win32_Process");
        Assert.NotNull((await os).Get("Caption"));
        Assert.True((await services).Count > 10);
        Assert.NotNull((await plain).Method("Terminate"));
    }

    [SkippableFact]
    public async Task ProcessCreateAndTerminate()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        var id = await StartProcessAsync(client);
        var path = $"Win32_Process.Handle=\"{id}\"";
        var process = await client.GetAsync(path);
        Assert.Equal("cmd.exe", Name(process));
        Assert.Equal(new CimValue.Uint32(id), process.Get("ProcessId"));
        var output = await client.InvokeAsync(path, "GetOwner");
        Assert.IsType<CimValue.String>(output!.Get("User"));

        output = await client.InvokeAsync(path, "Terminate", [("Reason", new CimValue.Uint32(0))]);
        Assert.Equal(new CimValue.Uint32(0), output!.Get("ReturnValue"));
        for (var i = 0; ; i++)
        {
            try
            {
                await client.GetAsync(path);
            }
            catch (WmiException e) when (e.Status == WbemStatus.NotFound)
            {
                break;
            }

            Assert.True(i < 20, "the process is still there");
            await Task.Delay(250);
        }
    }

    private static async Task<InstanceType> NewVariableAsync(WmiClient client, string name, string value)
    {
        var variable = (await client.GetClassAsync(EnvironmentClass)).SpawnInstance();
        variable.Set("Name", Text(name));
        variable.Set("UserName", Text("<SYSTEM>"));
        variable.Set("VariableValue", Text(value));
        return variable;
    }

    [SkippableFact]
    public async Task PutAndDelete()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        var name = $"IRONWMI_TEST_CS_{Environment.ProcessId}";
        var path = $"{EnvironmentClass}.Name=\"{name}\",UserName=\"<SYSTEM>\"";
        await client.PutAsync(await NewVariableAsync(client, name, "ironwmi"));
        Assert.Equal(Text("ironwmi"), (await client.GetAsync(path)).Get("VariableValue"));
        await client.DeleteAsync(path);
        await FailsAsync(WbemStatus.NotFound, () => client.GetAsync(path));
    }

    [SkippableFact]
    public async Task SemisynchronousCalls()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        var name = $"IRONWMI_SEMISYNC_CS_{Environment.ProcessId}";
        var path = $"{EnvironmentClass}.Name=\"{name}\",UserName=\"<SYSTEM>\"";
        await using (var put = await client.StartPutAsync(await NewVariableAsync(client, name, "semisync")))
        {
            Assert.Equal(path, await put.GetResultAsync());
        }

        await using (var get = await client.StartGetAsync(path))
        {
            Assert.Equal(Text("semisync"), (await get.GetResultAsync())!.Object.AsInstance()!.Get("VariableValue"));
        }

        await using (var delete = await client.StartDeleteAsync(path))
        {
            Assert.True((await delete.WaitAsync(TimeSpan.FromSeconds(30))).IsReady);
        }

        await using var missing = await client.StartGetAsync(path);
        await FailsAsync(WbemStatus.NotFound, () => missing.GetResultAsync());
    }

    /// <summary>
    /// Several hundred instances in small pages: both enumerators return the same ones, those of the network-optimized one
    /// without their class but in the first page.
    /// </summary>
    [SkippableFact]
    public async Task Paging()
    {
        var names = new List<string[]>();
        foreach (var isSmart in new[] { true, false })
        {
            await using var client = await WmiClient.ConnectAsync(
                Options() with { BatchSize = 25, UseSmartEnumerator = isSmart });
            await using var results = await client.OpenQueryAsync("SELECT Name, State FROM Win32_Service");
            Assert.Equal(isSmart, results.IsSmart);
            var pages = 0;
            var found = new List<string>();
            while (!results.IsDone)
            {
                var page = await results.NextPageAsync();
                Assert.InRange(page.Count, 0, 25);
                pages++;
                foreach (var instance in page.Select(unit => unit.Object.AsInstance()!))
                {
                    Assert.IsType<CimValue.String>(instance.Get("State"));
                    found.Add(Name(instance));
                }
            }

            Assert.True(pages > 4 && found.Count > 100, $"{found.Count} services in {pages} pages");

            // In no fixed order.
            names.Add([.. found.Order(StringComparer.Ordinal)]);
            await client.QueryAsync("SELECT * FROM Win32_Service").FirstAsync();
            await CheckOperatingSystemAsync(client);
        }

        Assert.Equal(names[0], names[1]);
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ResetSkipAndClone(bool isSmart)
    {
        await using var client = await WmiClient.ConnectAsync(
            Options() with { BatchSize = 5, UseSmartEnumerator = isSmart });
        static async Task<string[]> NamesAsync(WmiQueryResults results) =>
            [.. (await results.NextPageAsync()).Select(unit => Name(unit.Object.AsInstance()!))];
        const string query = "SELECT Name FROM Win32_Service";
        await using var results = await client.OpenQueryAsync(query, isForwardOnly: false);
        Assert.Equal(isSmart, results.IsSmart);
        var first = await NamesAsync(results);
        Assert.Equal(5, first.Length);
        Assert.True(await results.SkipAsync(3));
        await using (var copy = await results.CloneAsync())
        {
            Assert.Equal(await NamesAsync(results), await NamesAsync(copy));
        }

        await results.ResetAsync();
        Assert.Equal(first, await NamesAsync(results));
        await using var forward = await client.OpenQueryAsync(query);
        await Assert.ThrowsAsync<WmiException>(() => forward.ResetAsync());
        await Assert.ThrowsAsync<WmiException>(() => forward.CloneAsync());
    }

    /// <summary>
    /// With a context that asks for the 32-bit registry provider, a key created under <c>SOFTWARE</c> is in the 32-bit view
    /// of a 64-bit server.
    /// </summary>
    [SkippableFact]
    public async Task RegistryView()
    {
        await using var client = await WmiClient.ConnectAsync(Options() with { Context = WbemContext.ForArchitecture(32) });
        await using var plain = client.WithContext(null);
        static async Task<InstanceType> CallAsync(WmiClient client, string method, string key)
        {
            var output = await client.InvokeAsync(
                "StdRegProv",
                method,
                [("hDefKey", new CimValue.Uint32(0x8000_0002)), ("sSubKeyName", Text(key))]);
            Assert.Equal(new CimValue.Uint32(0), output!.Get("ReturnValue"));
            return output;
        }

        static async Task<bool> ContainsAsync(WmiClient client, string key, string name) =>
            ((CimValue.Array)(await CallAsync(client, "EnumKey", key)).Get("sNames")!).Items.Contains(Text(name));

        var name = $"IronWmiTestCs{Environment.ProcessId}";
        await CallAsync(client, "CreateKey", $"SOFTWARE\\{name}");
        try
        {
            Assert.True(await ContainsAsync(client, "SOFTWARE", name));
            Assert.True(await ContainsAsync(plain, "SOFTWARE\\WOW6432Node", name));
            Assert.False(await ContainsAsync(plain, "SOFTWARE", name));
        }
        finally
        {
            await CallAsync(client, "DeleteKey", $"SOFTWARE\\{name}");
        }
    }

    [SkippableFact]
    public async Task NamespacesAndClasses()
    {
        await using var root = await WmiClient.ConnectAsync(Options("root"));
        await using (var cimv2 = await root.OpenNamespaceAsync("cimv2"))
        {
            var classes = await cimv2.EnumerateClassesAsync("CIM_LogicalDisk").ToListAsync();
            Assert.Contains(classes, c => c.Name == "Win32_LogicalDisk");
        }

        await using (var pending = await root.StartOpenNamespaceAsync("cimv2"))
        {
            await using var cimv2 = await pending.GetResultAsync();
            await CheckOperatingSystemAsync(cimv2!);
        }

        await FailsAsync(
            WbemStatus.InvalidNamespace, () => WmiClient.ConnectAsync(Options("root\\ironwmiNowhere")));

        // A namespace, a class in it and an instance.
        var name = $"IronWmiTestCs{Environment.ProcessId}";
        var ns = (await root.GetClassAsync("__NAMESPACE")).SpawnInstance();
        ns.Set("Name", Text(name));
        await root.PutAsync(ns);
        try
        {
            await using var client = await root.OpenNamespaceAsync(name);
            await client.PutClassAsync(WmiClientInteropTests.NewClass("IronWmi_Thing"));
            var thing = (await client.GetClassAsync("IronWmi_Thing")).SpawnInstance();
            thing.Set("Name", Text("a"));
            thing.Set("Value", new CimValue.Uint64(3));
            await client.PutAsync(thing);
            Assert.Equal(new CimValue.Uint64(3), (await client.GetAsync("IronWmi_Thing.Name=\"a\"")).Get("Value"));

            // Strings that the dictionary has, which is not for values.
            foreach (var text in new[] { "", "key", "read" })
            {
                thing.Set("Name", Text(text));
                await client.PutAsync(thing);
                Assert.Equal(Text(text), (await client.GetAsync($"IronWmi_Thing.Name=\"{text}\"")).Get("Name"));
            }

            await client.DeleteClassAsync("IronWmi_Thing");
            await FailsAsync(WbemStatus.NotFound, () => client.GetClassAsync("IronWmi_Thing"));
        }
        finally
        {
            await root.DeleteAsync($"__NAMESPACE.Name=\"{name}\"");
        }
    }

    /// <summary>
    /// The event of a new process, whose <c>TargetInstance</c> is an embedded object, after a wait without events longer than
    /// one call.
    /// </summary>
    [SkippableFact]
    public async Task ProcessCreationEvent()
    {
        await using var client = await WmiClient.ConnectAsync(Options() with { RequestTimeout = TimeSpan.FromSeconds(10) });
        await using var quiet = await client.SubscribeAsync(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 "
            + "WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'ironwmi-none.exe'");
        Assert.Empty(await quiet.NextAsync(TimeSpan.FromSeconds(12)));
        Assert.False(quiet.IsEnded);

        await using var events = await client.SubscribeAsync(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 "
            + "WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'");
        var id = await StartProcessAsync(client);
        try
        {
            using var source = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            await foreach (var instance in events.ReadAllAsync(source.Token))
            {
                Assert.Equal("__InstanceCreationEvent", instance.ClassName);
                var target = Assert.IsType<CimValue.Object>(instance.Get("TargetInstance")).Value.AsInstance()!;
                if (Equals(target.Get("ProcessId"), new CimValue.Uint32(id)))
                {
                    return;
                }
            }

            Assert.Fail("the server ended the subscription");
        }
        finally
        {
            await client.InvokeAsync($"Win32_Process.Handle=\"{id}\"", "Terminate");
        }
    }

    /// <summary>Counters that the server refreshes, and a class that the client reads.</summary>
    [SkippableFact]
    public async Task Refresher()
    {
        await using var client = await WmiClient.ConnectAsync(Options());
        await using var refresher = await client.CreateRefresherAsync();
        var processors = await refresher.AddEnumerationAsync("Win32_PerfRawData_PerfOS_Processor");
        var memory = await refresher.AddAsync("Win32_PerfRawData_PerfOS_Memory=@");
        var os = await refresher.AddEnumerationAsync("Win32_OperatingSystem");
        Assert.Equal((true, true, false), (processors.IsRemote, memory.IsRemote, os.IsRemote));

        ulong Total(IReadOnlyList<Refreshed> refreshed) => Assert.IsType<CimValue.Uint64>(refreshed
            .Single(r => r.Id == processors.Id).Instances.Single(i => Name(i) == "_Total")
            .Get("PercentProcessorTime")).Value;
        var first = await refresher.RefreshAsync();
        Assert.Equal(3, first.Count);
        var bytes = Assert.Single(first.Single(r => r.Id == memory.Id).Instances).Get("AvailableBytes");
        Assert.True(Assert.IsType<CimValue.Uint64>(bytes).Value > 0);
        Assert.IsType<CimValue.String>(first.Single(r => r.Id == os.Id).Instances[0].Get("Caption"));
        await Task.Delay(1100);
        Assert.True(Total(await refresher.RefreshAsync()) > Total(first));

        await refresher.RemoveAsync(processors.Id);
        Assert.DoesNotContain(await refresher.RefreshAsync(), r => r.Id == processors.Id);
    }
}
