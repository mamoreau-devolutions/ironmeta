using System.Collections.Concurrent;
using System.Net.Sockets;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>
/// Jobs, and the virtual machines of Hyper-V, as in Rust's <c>hyperv.rs</c>. The classes have the members that Hyper-V gives
/// them, of which only those that the client uses are here.
/// </summary>
public class HyperVTests
{
    private const string Namespace = @"root\virtualization\v2";
    private const string Id = "5E8D3A5C-2B8F-4D8E-9A41-3C6D0A7B1F20";
    private const string Job = $"{Namespace}:Msvm_ConcreteJob.InstanceID=\"J1\"";
    private readonly ConcurrentQueue<string> _calls = [];
    private readonly Repository _repository = new();

    public HyperVTests()
    {
        var state = Method("RequestStateChange", ("RequestedState", "uint16"), ("TimeoutPeriod", "datetime"));
        AddClass(
            "Msvm_ComputerSystem",
            Key("CreationClassName"), Key("Name"), Property("ElementName", "string"), Property("EnabledState", "uint16"), state);
        AddClass(
            "Msvm_ShutdownComponent",
            Key("CreationClassName"),
            Key("DeviceID"),
            Key("SystemCreationClassName"),
            Key("SystemName"),
            """<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"></PROPERTY.ARRAY>""",
            Method("InitiateShutdown", ("Force", "boolean"), ("Reason", "string")),
            Method("InitiateReboot", ("Force", "boolean"), ("Reason", "string")));
        AddClass(
            "Msvm_VirtualSystemSettingData",
            Key("InstanceID"),
            Property("ElementName", "string"),
            Property("VirtualSystemIdentifier", "string"),
            Property("VirtualSystemType", "string"),
            """<PROPERTY.REFERENCE NAME="Parent"></PROPERTY.REFERENCE>""");
        AddClass(
            "Msvm_VirtualSystemSnapshotService",
            Key("Name"),
            Method("CreateSnapshot", ("AffectedSystem", ""), ("SnapshotSettings", "string"), ("SnapshotType", "uint16")),
            Method("ApplySnapshot", ("Snapshot", "")),
            Method("DestroySnapshot", ("AffectedSnapshot", "")),
            Method("DestroySnapshotTree", ("SnapshotSettingData", "")));
        AddClass("Msvm_VirtualSystemManagementService", Key("Name"), Method("ModifySystemSettings", ("SystemSettings", "string")));
        AddClass(
            "Msvm_ConcreteJob",
            Key("InstanceID"),
            Property("JobState", "uint16"),
            Property("PercentComplete", "uint16"),
            Property("ErrorCode", "uint16"),
            Property("ErrorDescription", "string"),
            Property("JobStatus", "string"),
            state);

        _repository.AddClass(@"root\cimv2", """<CLASS NAME="Other"></CLASS>""");
        AddSystem("HOST", "HOST", "2");
        AddSystem(Id, "web <1>", "3");
        AddSettings("Microsoft:0", "web <1>", "System", null);
        AddSettings("Microsoft:1", "before", "Snapshot", null);
        AddSettings("Microsoft:2", "after", "Snapshot", "Microsoft:1");
        foreach (var service in new[] { "Msvm_VirtualSystemSnapshotService", "Msvm_VirtualSystemManagementService" })
        {
            _repository.Add(Namespace, Instance.New(service, "").With("Name", Value.Text("service")));
        }

        _repository.Add(Namespace, JobIn("3", "0"));
        OnMethod("Msvm_ComputerSystem", "RequestStateChange", "4096", "RequestedState");
        OnMethod(
            "Msvm_VirtualSystemSnapshotService",
            "CreateSnapshot",
            "4096",
            "AffectedSystem",
            "SnapshotSettings",
            "SnapshotType");
        OnMethod("Msvm_VirtualSystemSnapshotService", "ApplySnapshot", "32775", "Snapshot");
        OnMethod("Msvm_VirtualSystemSnapshotService", "DestroySnapshot", "0", "AffectedSnapshot");
        OnMethod("Msvm_VirtualSystemSnapshotService", "DestroySnapshotTree", "0", "SnapshotSettingData");
        OnMethod("Msvm_VirtualSystemManagementService", "ModifySystemSettings", "0", "SystemSettings");
        OnMethod("Msvm_ConcreteJob", "RequestStateChange", "0", "RequestedState");

        // The reason is the result.
        OnMethod("Msvm_ShutdownComponent", "InitiateShutdown", "", "Force", "Reason");
        OnMethod("Msvm_ShutdownComponent", "InitiateReboot", "", "Force", "Reason");
    }

    private static string Key(string name) =>
        $"""<PROPERTY NAME="{name}" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>""";

    private static string Property(string name, string type) => $"""<PROPERTY NAME="{name}" TYPE="{type}"></PROPERTY>""";

    private static string Method(string name, params (string Name, string Type)[] inputs)
    {
        var parameters = string.Concat(inputs.Select(input => Parameter(input.Name, input.Type, "In")));
        return $"""<METHOD NAME="{name}" TYPE="uint32">{parameters}{Parameter("Job", "", "Out")}</METHOD>""";

        static string Parameter(string name, string type, string direction)
        {
            var element = type.Length == 0 ? "PARAMETER.REFERENCE" : "PARAMETER";
            var attribute = type.Length == 0 ? "" : $" TYPE=\"{type}\"";
            return $"""<{element} NAME="{name}"{attribute}><QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></{element}>""";
        }
    }

    private static Instance JobIn(string state, string percent) => Instance.New("Msvm_ConcreteJob", "")
        .With("InstanceID", Value.Text("J1"))
        .With("JobState", Value.Text(state))
        .With("PercentComplete", Value.Text(percent))
        .With("JobStatus", Value.Text("Working"));

    private void AddClass(string name, params string[] members) =>
        _repository.AddClass(Namespace, $"""<CLASS NAME="{name}">{string.Concat(members)}</CLASS>""");

    private static Instance SystemIn(string id, string name, string state) => Instance.New("Msvm_ComputerSystem", "")
        .With("CreationClassName", Value.Text("Msvm_ComputerSystem"))
        .With("Name", Value.Text(id))
        .With("ElementName", Value.Text(name))
        .With("EnabledState", Value.Text(state));

    private void AddSystem(string id, string name, string state) =>
        _repository.Add(Namespace, SystemIn(id, name, state));

    /// <summary>The integration service of the machine for the shutdown; the status is 2 while its system answers.</summary>
    private static Instance ShutdownComponent(string status) => Instance.New("Msvm_ShutdownComponent", "")
        .With("CreationClassName", Value.Text("Msvm_ShutdownComponent"))
        .With("DeviceID", Value.Text("Microsoft:1"))
        .With("SystemCreationClassName", Value.Text("Msvm_ComputerSystem"))
        .With("SystemName", Value.Text(Id))
        .With("OperationalStatus", new Value.ArrayValue([Value.Text(status)]));

    private void AddSettings(string id, string name, string kind, string? parent)
    {
        var settings = Instance.New("Msvm_VirtualSystemSettingData", "")
            .With("InstanceID", Value.Text(id))
            .With("ElementName", Value.Text(name))
            .With("VirtualSystemIdentifier", Value.Text(Id))
            .With("VirtualSystemType", Value.Text($"Microsoft:Hyper-V:{kind}:Realized"));
        _repository.Add(Namespace, parent is null ? settings : settings.With("Parent", Value.Text(SettingsPath(parent))));
    }

    private static string SettingsPath(string id) => $"Msvm_VirtualSystemSettingData.InstanceID=\"{id}\"";

    private void OnMethod(string className, string method, string value, params string[] inputs) =>
        _repository.OnMethod(Namespace, className, method, call =>
        {
            Assert.NotNull(call.Target);
            _calls.Enqueue($"{method}({string.Join(", ", inputs.Select(Input))})");
            string Input(string name) => call.Input.Get(name) is Value.ReferenceValue v
                ? v.Reference.ToPath()
                : call.Input.Text(name) ?? "null";

            var result = value switch
            {
                "" => call.Input.Text("Reason") ?? "0",

                // Of version 1, and for a machine that is off or saved.
                "4096" when call.Input.Text("RequestedState") is "4" or "10" => "32773",
                _ => value,
            };

            // Windows gives the whole path, with a name of the server that the client may not know.
            return result == "4096"
                ? [("ReturnValue", Value.Text(result)), ("Job", Value.Text($@"\\SRV\{Job}"))]
                : [("ReturnValue", Value.Text(result))];
        });

    /// <summary>Takes the job of the server to its next state each time the client has seen one.</summary>
    private Progress Play(params Instance[] states)
    {
        var next = new Queue<Instance>(states);
        return new(_ =>
        {
            if (next.TryDequeue(out var state))
            {
                _repository.Replace(Namespace, state);
            }
        });
    }

    /// <summary>A server of one transport, with a client on another namespace than that of Hyper-V.</summary>
    private async Task<Host> StartAsync(WmiTransport transport)
    {
        var winRm = new TestServer(new WmiService(_repository));
        var dcom = new DcomHost(_repository);
        var options = transport == WmiTransport.WinRm
            ? winRm.Client()
            : winRm.Client() with
            {
                Connector = new WmiQueryClientTests.Failing(new SocketException((int)SocketError.ConnectionRefused)),
            };
        var client = await WmiQueryClient.ConnectAsync(options, dcom.Client);
        Assert.Equal(transport, client.Transport);
        return new(winRm, dcom, client);
    }

    private sealed record Host(TestServer WinRm, DcomHost Dcom, WmiQueryClient Client) : IAsyncDisposable
    {
        public HyperVManager HyperV => new(Client);

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await WinRm.DisposeAsync();
            await Dcom.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Machines(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        Assert.Equal((Guid.Parse(Id), "web <1>", 3), (machine.Id, machine.Name, machine.State));

        var progress = Play(JobIn("4", "40"), JobIn("7", "100"));
        await hyperV.RequestAsync(machine, VirtualMachineAction.Start, progress);
        Assert.Equal([(3, 0), (4, 40), (7, 100)], progress.Seen.Select(s => (s.State, s.PercentComplete)));
        Assert.All(progress.Seen, s => Assert.Equal("Working", s.Description));
        Assert.Equal(["RequestStateChange(2)"], _calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ShutdownOfTheSystem(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());

        var error = await FailureAsync(hyperV.ShutDownAsync(machine));
        Assert.Equal((VirtualMachineProblem.NotRunning, VirtualMachine.Off), (error.Problem, error.State));
        _repository.Replace(Namespace, SystemIn(Id, "web <1>", "2"));
        Assert.Equal(VirtualMachineProblem.NoIntegrationServices, (await FailureAsync(hyperV.ShutDownAsync(machine))).Problem);
        _repository.Add(Namespace, ShutdownComponent("12"));
        Assert.Equal(VirtualMachineProblem.NoIntegrationServices, (await FailureAsync(hyperV.RestartAsync(machine))).Problem);
        Assert.Empty(_calls);

        _repository.Replace(Namespace, ShutdownComponent("2"));
        foreach (var problem in new[]
            { VirtualMachineProblem.NotReady, VirtualMachineProblem.Locked, VirtualMachineProblem.ShuttingDown })
        {
            error = await FailureAsync(hyperV.ShutDownAsync(machine, reason: $"{(int)problem}"));
            Assert.Equal(problem, error.Problem);
        }

        var refused = await Assert.ThrowsAsync<WmiMethodException>(() => hyperV.RestartAsync(machine, reason: "32768"));
        Assert.Equal(32768u, refused.Code);
        _calls.Clear();
        await hyperV.ShutDownAsync(machine, reason: "0");
        await hyperV.RestartAsync(machine, isForced: true, reason: "0");
        Assert.Equal(["InitiateShutdown(false, 0)", "InitiateReboot(true, 0)"], _calls);

        await Assert.ThrowsAsync<TimeoutException>(
            () => hyperV.WaitForStateAsync(machine, VirtualMachine.Off, TimeSpan.FromMilliseconds(50)));
        _repository.Replace(Namespace, SystemIn(Id, "web <1>", "3"));
        await hyperV.WaitForStateAsync(machine, VirtualMachine.Off, TimeSpan.FromSeconds(20));

        static Task<VirtualMachineException> FailureAsync(Task task) =>
            Assert.ThrowsAsync<VirtualMachineException>(() => task);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task AServerWithoutARestart(WmiTransport transport)
    {
        AddClass(
            "Msvm_ShutdownComponent",
            Key("DeviceID"),
            Key("SystemName"),
            """<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"></PROPERTY.ARRAY>""",
            Method("InitiateShutdown", ("Force", "boolean"), ("Reason", "string")));
        _repository.Add(Namespace, ShutdownComponent("2"));
        _repository.Replace(Namespace, SystemIn(Id, "web <1>", "2"));
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var error = await Assert.ThrowsAsync<VirtualMachineException>(() => hyperV.RestartAsync(machine));
        Assert.Equal(VirtualMachineProblem.NoRestart, error.Problem);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task FailedAndCancelledJobs(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var failed = JobIn("10", "50").With("ErrorCode", Value.Text("32779")).With("ErrorDescription", Value.Text("No memory"));
        var error = await Assert.ThrowsAsync<WmiJobException>(
            () => hyperV.RequestAsync(machine, VirtualMachineAction.Start, Play(failed)));
        Assert.Equal("No memory (state 10, error 32779)", error.Message);

        _repository.Replace(Namespace, JobIn("4", "0"));
        using var cancellation = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => hyperV.RequestAsync(
            machine, VirtualMachineAction.Start, new Progress(_ => cancellation.Cancel()), cancellation.Token));
        Assert.Equal("RequestStateChange(4)", _calls.Last());

        var jobs = new WmiJobs(host.Client.InNamespace(Namespace)) { Limit = TimeSpan.FromMilliseconds(300) };
        var started = await jobs.StartAsync(machine.Path, "RequestStateChange", [("RequestedState", 2)]);
        Assert.Equal(Job, started.Job);
        var timeout = await Assert.ThrowsAsync<TimeoutException>(() => jobs.WaitAsync(Job));
        Assert.Contains("J1", timeout.Message, StringComparison.Ordinal);
        error = await Assert.ThrowsAsync<WmiJobException>(() => jobs.WaitAsync(Job, Play(JobIn("8", "0"))));
        Assert.Equal(8, error.Status.State);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Checkpoints(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var checkpoints = await hyperV.GetCheckpointsAsync(machine);
        Assert.Equal(
            [("Microsoft:1", "before", null), ("Microsoft:2", "after", "Microsoft:1")],
            checkpoints.Select(c => (c.Id, c.Name, c.ParentId)));

        await hyperV.CreateCheckpointAsync(machine, Play(JobIn("7", "100")));
        var error = await Assert.ThrowsAsync<WmiMethodException>(() => hyperV.ApplyCheckpointAsync(checkpoints[0]));
        Assert.Equal(32775u, error.Code);
        await hyperV.DeleteCheckpointAsync(checkpoints[1]);
        await hyperV.DeleteCheckpointAsync(checkpoints[0], isTree: true);
        await hyperV.RenameCheckpointAsync(checkpoints[1], "a & b");
        var calls = _calls.ToArray();
        Assert.Equal(
            [
                $"CreateSnapshot(Msvm_ComputerSystem.CreationClassName=\"Msvm_ComputerSystem\",Name=\"{Id}\", , 2)",
                $"ApplySnapshot({SettingsPath("Microsoft:1")})",
                $"DestroySnapshot({SettingsPath("Microsoft:2")})",
                $"DestroySnapshotTree({SettingsPath("Microsoft:1")})",
            ],
            calls[..4]);
        Assert.StartsWith("ModifySystemSettings(<INSTANCE CLASSNAME=\"Msvm_VirtualSystemSettingData\">", calls[4]);
        Assert.Contains("<PROPERTY NAME=\"ElementName\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY>", calls[4]);
        Assert.Contains("<VALUE>Microsoft:2</VALUE>", calls[4]);
    }

    /// <summary>The clients of one transport do too.</summary>
    [Fact]
    public async Task ClientsOfOneTransport()
    {
        await using var winRm = new TestServer(new WmiService(_repository));
        await using var dcom = new DcomHost(_repository);
        await using var first = await WmiClient.ConnectAsync(dcom.Client with { Namespace = Namespace });
        await using var second = new WinRmClient(winRm.Client(), Namespace);
        foreach (var client in new IWmiRowClient[] { first, second })
        {
            var hyperV = new HyperVManager(client);
            var machine = Assert.Single(await hyperV.GetMachinesAsync());
            Assert.Equal(VirtualMachine.Off, await hyperV.GetStateAsync(machine));
            await hyperV.DeleteCheckpointAsync((await hyperV.GetCheckpointsAsync(machine))[0]);
        }

        Assert.Equal(2, _calls.Count);
    }

    /// <summary>Reports at once, where <see cref="Progress{T}"/> posts.</summary>
    private sealed class Progress(Action<WmiJobStatus> onReport) : IProgress<WmiJobStatus>
    {
        public List<WmiJobStatus> Seen { get; } = [];

        public void Report(WmiJobStatus value)
        {
            Seen.Add(value);
            onReport(value);
        }
    }
}
