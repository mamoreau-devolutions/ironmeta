using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>What to know first about a server, as in Rust's <c>server_manager.rs</c>.</summary>
public class ServerOverviewTests
{
    private readonly ServerClasses _server = new(ServerOverview.Namespace);

    public ServerOverviewTests()
    {
        _server.AddClass(
            "Win32_OperatingSystem",
            [
                "*Name:string", "Caption:string", "Version:string", "CSName:string", "LastBootUpTime:datetime",
                "LocalDateTime:datetime", "TotalVisibleMemorySize:uint64", "FreePhysicalMemory:uint64",
            ]);
        var system = New(
            "Win32_OperatingSystem",
            ("Name", "Windows"),
            ("Caption", "Microsoft Windows Server 2025 Standard "),
            ("Version", "10.0.26100"),
            ("CSName", "SRV1"),
            ("TotalVisibleMemorySize", "8388608"),
            ("FreePhysicalMemory", "1024"));
        _server.Repository.Add(
            ServerOverview.Namespace,
            system.With("LastBootUpTime", new Value.DateTimeValue("2026-01-02T03:04:05-05:00"))
                .With("LocalDateTime", new Value.DateTimeValue("2026-01-03T03:04:06-05:00")));
        _server.AddClass(
            "Win32_ComputerSystem",
            [
                "*Name:string", "Domain:string", "PartOfDomain:boolean", "Manufacturer:string", "Model:string",
                "NumberOfLogicalProcessors:uint32",
            ]);
        _server.Add(
            "Win32_ComputerSystem",
            ("Name", "SRV1"),
            ("Domain", "contoso.com"),
            ("PartOfDomain", "true"),
            ("NumberOfLogicalProcessors", "4"));
        _server.AddClass(
            "Win32_Service",
            [
                "*Name:string", "DisplayName:string", "State:string", "StartMode:string", "DelayedAutoStart:boolean",
                "ExitCode:uint32", "ServiceSpecificExitCode:uint32",
            ]);
        AddService("Runs", "Running", "Auto", "false", "0");
        AddService("Manual", "Stopped", "Manual", "false", "0");
        AddService("Broken", "Stopped", "Auto", "false", "1066");
        AddService("Waits", "Stopped", "Auto", "false", "0");
        AddService("Updater", "Stopped", "Auto", "true", "0");
        AddService("Guarded", "Stopped", "Auto", "true", "0");
        _server.AddClass(
            "Win32_QuickFixEngineering",
            ["*HotFixID:string", "Description:string", "InstalledOn:string", "InstalledBy:string"]);
        _server.Add(
            "Win32_QuickFixEngineering",
            ("HotFixID", "KB5122871"),
            ("Description", "Security Update"),
            ("InstalledOn", "9/5/2026"));

        string[] value = ["hDefKey:uint32", "sSubKeyName:string", "sValueName:string"];
        _server.AddClass(
            "StdRegProv",
            [],
            Method("EnumKey", true, ["hDefKey:uint32", "sSubKeyName:string"], ["sNames:string[]"]),
            Method("GetStringValue", true, value, ["sValue:string"]),
            Method("GetMultiStringValue", true, value, ["sValue:string[]"]));
        On("EnumKey", "sNames", key => key switch
        {
            "Waits" => List("Parameters", "TriggerInfo"),
            "Component Based Servicing" => List("RebootPending", "Packages"),
            "Broken" => List("Parameters"),
            _ => null,
        });
        On("GetStringValue", "sValue", key => Value.Text(key == "ActiveComputerName" ? "SRV1" : "SRV2"));
        On("GetMultiStringValue", "sValue", _ => List(@"\??\C:\a", "", @"\??\C:\b", @"!\??\C:\c"));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Overview(WmiTransport transport)
    {
        await using var host = await _server.StartAsync(transport);
        var overview = await ServerOverview.ReadAsync(host.Client);
        Assert.Equal(("SRV1", "contoso.com", true), (overview.Name, overview.Domain, overview.IsInDomain));
        Assert.Equal(("Microsoft Windows Server 2025 Standard", "10.0.26100"), (overview.System, overview.Version));
        Assert.Equal((8L << 30, 1L << 20, 4), (overview.Memory, overview.FreeMemory, overview.Processors));
        Assert.Equal(TimeSpan.FromSeconds(86_401), overview.Uptime);
        Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromHours(-5)), overview.Started);
        Assert.Equal([RestartReason.Components, RestartReason.NewName], overview.RestartReasons);
        Assert.Equal(2, overview.PendingFileChanges);
        Assert.Equal(
            [("Broken", false, 7u, true), ("Waits", true, 0u, false), ("Updater", false, 0u, false), ("Guarded", false, 0u, false)],
            overview.StoppedServices.Select(s => (s.Name, s.IsTriggered, s.ExitCode, s.IsProblem)));
        Assert.Equal(new InstalledUpdate("KB5122871", "Security Update", "9/5/2026", ""), Assert.Single(overview.Updates));
    }

    private static Value.ArrayValue List(params string[] items) => new([.. items.Select(Value.Text)]);

    private void AddService(string name, string state, string mode, string isDelayed, string code) => _server.Add(
        "Win32_Service",
        ("Name", name),
        ("DisplayName", name),
        ("State", state),
        ("StartMode", mode),
        ("DelayedAutoStart", isDelayed),
        ("ExitCode", code),
        ("ServiceSpecificExitCode", "7"));

    private void On(string method, string output, Func<string, Value?> read) => _server.Repository.OnMethod(
        ServerOverview.Namespace,
        "StdRegProv",
        method,
        call =>
        {
            Assert.Equal("2147483650", call.Input.Text("hDefKey"));
            var key = call.Input.Text("sSubKeyName")!.Split('\\')[^1];
            var value = read(key);
            return value is null ? [("ReturnValue", Value.Text(key == "Guarded" ? "5" : "2"))] : [("ReturnValue", Value.Text("0")), (output, value)];
        });
}
