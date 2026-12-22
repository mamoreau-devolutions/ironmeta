using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Interop;

/// <summary>
/// WMI over DCOM with others: the Rust command-line client (<c>IRONWMI_TEST_RUST_CLI</c>) against the C# server and proxy,
/// and the C# proxy in front of the Rust server (<c>IRONWMI_TEST_RUST_SERVER</c>) and of Windows
/// (<c>IRONWMI_TEST_SERVER</c>, <c>IRONWMI_TEST_USER</c>, <c>IRONWMI_TEST_PASSWORD</c>).
/// </summary>
public class DcomInteropTests
{
    private const string Variable = "Win32_Environment.Name=\"A\",UserName=\"<SYSTEM>\"";

    private static string Setting(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static Process Start(string address, NetworkCredential account, params string[] arguments)
    {
        string[] options = ["-u", $"TEST\\{account.UserName}", "-t", "dcom", "--auth", "ntlm"];
        var start = new ProcessStartInfo(
            Setting("IRONWMI_TEST_RUST_CLI"), [arguments[0], address, .. arguments[1..], .. options])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONWMI_PASSWORD"] = account.Password;
        return Process.Start(start)!;
    }

    private static async Task<(int Code, string Output)> EndAsync(Process process)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output + await error);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
    }

    /// <summary>Every command of the client that DCOM has.</summary>
    private static async Task CommandsAsync(string address, NetworkCredential account, Repository repository)
    {
        async Task<(int Code, string Output)> TryAsync(params string[] arguments)
        {
            using var process = Start(address, account, arguments);
            return await EndAsync(process);
        }

        async Task ContainsAsync(string expected, params string[] arguments)
        {
            var (code, output) = await TryAsync(arguments);
            Assert.True(code == 0, output);
            Assert.Contains(expected, output, StringComparison.Ordinal);
        }

        await ContainsAsync("ironwmi test OS", "query", "SELECT * FROM Win32_OperatingSystem");
        await ContainsAsync("p249.exe", "query", "SELECT * FROM Win32_Process");
        await ContainsAsync("p3.exe", "get", "Win32_Process.Handle=\"1003\"");
        await ContainsAsync("owner-of-p3.exe", "call", "Win32_Process.Handle=\"1003\"", "GetOwner");
        await ContainsAsync("4242", "call", "Win32_Process", "Create", "CommandLine=notepad.exe", "--context", "Tag=x");

        await ContainsAsync("created", "create", "Win32_Environment", "Name=A", "UserName=<SYSTEM>", "VariableValue=one");
        await ContainsAsync("updated", "set", Variable, "VariableValue=two");
        await ContainsAsync("two", "get", Variable);
        await ContainsAsync("deleted", "delete", Variable);
        var (code, _) = await TryAsync("get", Variable);
        Assert.NotEqual(0, code);

        await ContainsAsync("GetOwner", "class", "Win32_Process");
        await ContainsAsync("Win32_OperatingSystem", "classes");
        await ContainsAsync("Test_Runs", "references", "Win32_Process.Handle=\"1003\"");
        await ContainsAsync("ironwmi test OS", "associators", "Win32_Process.Handle=\"1003\"");

        // It ends after one event: more are raised until it subscribed and got one.
        using var watch = Start(
            address,
            account,
            "watch",
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
            "--count",
            "1");
        var watching = EndAsync(watch);
        while (!watching.IsCompleted)
        {
            repository.RaiseEvent(TestRepository.Namespace, Instance.New("__InstanceCreationEvent", "")
                .With("TargetInstance", new Value.InstanceValue(TestRepository.Process("started.exe", "5000"))));
            await Task.WhenAny(watching, Task.Delay(200));
        }

        var (ended, events) = await watching;
        Assert.True(ended == 0, events);
        Assert.Contains("TargetInstance", events, StringComparison.Ordinal);

        using var refused = Start(
            address, new NetworkCredential(account.UserName, "wrong"), "query", "SELECT * FROM Win32_OperatingSystem");
        Assert.NotEqual(0, (await EndAsync(refused)).Code);
    }

    /// <summary>The data of the Rust server, and an association.</summary>
    private static Repository CreateRepository()
    {
        const string environment = """
            <CLASS NAME="Win32_Environment">
            <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="UserName" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="VariableValue" TYPE="string"></PROPERTY>
            </CLASS>
            """;
        var repository = TestRepository.Create();
        repository.AddClass(TestRepository.Namespace, environment);
        repository.Add(TestRepository.Namespace, Instance.New("Test_Runs", "")
            .With("Process", Refer("Win32_Process", ("Handle", "1003")))
            .With("System", Refer("Win32_OperatingSystem")));
        return repository;

        static Value.ReferenceValue Refer(string name, params (string, string)[] keys) =>
            new(Reference.New(TestRepository.Namespace, name, keys));
    }

    [SkippableFact]
    public async Task TheRustClientWithTheServer()
    {
        Setting("IRONWMI_TEST_RUST_CLI");
        await using var host = new DcomHost(CreateRepository());
        await CommandsAsync($"127.0.0.1:{host.Port}", DcomHost.Account, host.Repository);

        // The client that the server answered with an error left without a release.
        Assert.InRange(host.Server.LiveObjects, 0, 1);
    }

    [SkippableFact]
    public async Task TheRustClientWithTheProxy()
    {
        Setting("IRONWMI_TEST_RUST_CLI");
        await using var host = new DcomHost(CreateRepository());
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host.Port), new DeniedClassesPolicy("Win32_Share"));
        var address = $"{proxy.Listen(host.Port)}:{host.Port}";
        host.Server.SetEndpoint("127.0.0.2", host.Port);
        await CommandsAsync(address, DcomProxyHost.Bob, host.Repository);
        Assert.Empty(proxy.Denials);

        using var process = Start(address, DcomProxyHost.Bob, "query", "SELECT * FROM Win32_Share");
        var (code, output) = await EndAsync(process);
        Assert.NotEqual(0, code);
        Assert.Contains("denied", output, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("access to Win32_Share is denied", Assert.Single(proxy.Denials).Reason);
    }

    [SkippableFact]
    public async Task TheProxyToTheRustServer()
    {
        using var rust = await RustServer.StartAsync();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(rust.DcomPort), new ReadOnlyPolicy());
        await using var client = await WmiClient.ConnectAsync(proxy.Client(rust.DcomPort));
        Assert.Equal(250, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        Assert.NotNull((await client.GetClassAsync("Win32_Process")).Method("Create"));
        await DeniedAsync(() => client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner"));
        await DeniedAsync(() => client.DeleteAsync("Win32_Process.Handle=\"1003\""));
        await using var refresher = await client.CreateRefresherAsync();
        await refresher.AddEnumerationAsync("Win32_OperatingSystem");
        Assert.Single(Assert.Single(await refresher.RefreshAsync()).Instances);
        Assert.Empty(proxy.Failures);
    }

    /// <summary>The client knows bob's password only, and the proxy that of an account of Windows.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TheProxyToWindows(SecurityPackage package)
    {
        var user = Setting("IRONWMI_TEST_USER").Split('\\', 2);
        var upstream = new DcomUpstream(Setting("IRONWMI_TEST_SERVER"), new()
        {
            Credential = new NetworkCredential(user[^1], Setting("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""),
            Package = package,
        });
        await using var proxy = new DcomProxyHost(
            upstream, new DcomPolicyChain(new ReadOnlyPolicy(), new DeniedClassesPolicy("Win32_Share")));
        await using var client = await WmiClient.ConnectAsync(proxy.Client(WmiDcomProxy.ResolverPort));
        Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.True(await client.QueryAsync("SELECT Name, State FROM Win32_Service").CountAsync() > 20);
        Assert.NotNull(await client.GetAsync("Win32_Service.Name=\"Winmgmt\""));
        await using (var refresher = await client.CreateRefresherAsync())
        {
            await refresher.AddEnumerationAsync("Win32_PerfRawData_PerfOS_System");
            Assert.Single(Assert.Single(await refresher.RefreshAsync()).Instances);
        }

        await DeniedAsync(async () => await client.QueryAsync("SELECT * FROM Win32_Share").ToListAsync());
        await DeniedAsync(() => client.InvokeAsync("Win32_Service.Name=\"Winmgmt\"", "InterrogateService"));
        Assert.Equal(2, proxy.Denials.Count);
        Assert.Empty(proxy.Failures);

        // The resolver, and the endpoints of the login and of the refresher, that Windows has in different processes.
        Assert.Contains(WmiDcomProxy.ResolverPort, proxy.Ports);
        Assert.InRange(proxy.Ports.Distinct().Count(), 2, 3);
    }

    private static async Task DeniedAsync(Func<Task> action) =>
        Assert.Equal(RpcStatus.ErrorAccessDenied, (await Assert.ThrowsAsync<RpcException>(action)).Status);
}
