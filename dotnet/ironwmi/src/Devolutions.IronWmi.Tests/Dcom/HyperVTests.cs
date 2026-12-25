using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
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
    private const string Other = "0B3F6D77-6C1E-4B57-8B6A-F2A9C1D4E8AA";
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
            Property("Parent", "string"),
            Property("UserSnapshotType", "uint16"));
        AddClass(
            "Msvm_VirtualSystemSnapshotService",
            Key("Name"),
            Method("CreateSnapshot", ("AffectedSystem", ""), ("SnapshotSettings", "string"), ("SnapshotType", "uint16")),
            Method("ApplySnapshot", ("Snapshot", "")),
            Method("DestroySnapshot", ("AffectedSnapshot", "")),
            Method("DestroySnapshotTree", ("SnapshotSettingData", "")));
        AddClass("Msvm_VirtualSystemManagementService", Key("Name"), Method("ModifySystemSettings", ("SystemSettings", "string")), SummaryMethod, ThumbnailMethod);

        // Red, green, blue and grey in turn, with 4 octets more than the picture has.
        _repository.OnMethod(Namespace, "Msvm_VirtualSystemManagementService", "GetVirtualSystemThumbnailImage", call =>
        {
            var settings = Assert.IsType<Value.ReferenceValue>(call.Input.Get("TargetSystem"));
            Assert.EndsWith("\"Microsoft:0\"", settings.Reference.ToPath(), StringComparison.Ordinal);
            string[] pixels = ["0", "248", "224", "7", "31", "0", "16", "132"];
            var length = (Size("WidthPixels") * Size("HeightPixels") * 2) + 4;
            return
            [
                ("ReturnValue", Value.Text("0")),
                ("ImageData", Texts([.. Enumerable.Range(0, length).Select(i => pixels[i % pixels.Length])])),
            ];

            int Size(string name) => int.Parse(call.Input.Text(name)!, CultureInfo.InvariantCulture);
        });
        AddClass(
            "Msvm_SummaryInformation",
            Property("Name", "string"),
            Property("ElementName", "string"),
            Property("EnabledState", "uint16"),
            Property("ProcessorLoad", "uint16"),
            Property("MemoryUsage", "uint64"),
            Property("MemoryAvailable", "sint32"),
            Property("UpTime", "uint64"),
            ArrayOf("OperationalStatus", "uint16"),
            ArrayOf("StatusDescriptions", "string"));
        AddClass("Msvm_GuestNetworkAdapterConfiguration", Key("InstanceID"), ArrayOf("IPAddresses", "string"));
        AddAdapter($@"Microsoft:GuestNetwork\{Id}\{Other}", "10.0.0.5", "fe80::1");
        AddAdapter($@"Microsoft:GuestNetwork\{Id}\A", "10.0.1.5", "");

        // Of a machine without any address.
        AddAdapter($@"Microsoft:GuestNetwork\{Other}\A", "", "");
        _repository.OnMethod(Namespace, "Msvm_VirtualSystemManagementService", "GetSummaryInformation", call =>
        {
            Assert.Null(call.Input.Text("SettingData"));
            Assert.Contains(Value.Text("105"), Assert.IsType<Value.ArrayValue>(call.Input.Get("RequestedInformation")).Items);
            var running = Summary(Id, "web <1>", "2")
                .With("ProcessorLoad", Value.Text("7"))
                .With("MemoryUsage", Value.Text("4096"))
                .With("MemoryAvailable", Value.Text("-5"))
                .With("UpTime", Value.Text("3600000"))
                .With("OperationalStatus", Texts("2", "32768"))
                .With("StatusDescriptions", Texts("Operating normally", "Merging"));
            var off = Summary(Other, "db", "3")
                .With("MemoryAvailable", Value.Text("2147483647"))
                .With("MemoryUsage", Value.Text("18446744073709551615"))
                .With("UpTime", Value.Text("18446744073709551615"));
            return
            [
                ("ReturnValue", Value.Text("0")),
                ("SummaryInformation", new Value.ArrayValue([new Value.InstanceValue(running), new Value.InstanceValue(off)])),
            ];

            static Instance Summary(string id, string name, string state) => Instance.New("Msvm_SummaryInformation", "")
                .With("Name", Value.Text(id))
                .With("ElementName", Value.Text(name))
                .With("EnabledState", Value.Text(state));
        });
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
        AddSettings("Microsoft:0", "web <1>", "System", "Microsoft:1");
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

    private const string SummaryMethod = """
        <METHOD NAME="GetSummaryInformation" TYPE="uint32">
        <PARAMETER.REFARRAY NAME="SettingData"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFARRAY>
        <PARAMETER.ARRAY NAME="RequestedInformation" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
        <PARAMETER.ARRAY NAME="SummaryInformation" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Msvm_SummaryInformation</VALUE></QUALIFIER></PARAMETER.ARRAY>
        </METHOD>
        """;

    private const string ThumbnailMethod = """
        <METHOD NAME="GetVirtualSystemThumbnailImage" TYPE="uint32">
        <PARAMETER.REFERENCE NAME="TargetSystem"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFERENCE>
        <PARAMETER NAME="WidthPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER NAME="HeightPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER.ARRAY NAME="ImageData" TYPE="uint8"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
        </METHOD>
        """;

    private static Value Texts(params string[] values) => new Value.ArrayValue([.. values.Select(Value.Text)]);

    private static string ArrayOf(string name, string type) =>
        $"""<PROPERTY.ARRAY NAME="{name}" TYPE="{type}"></PROPERTY.ARRAY>""";

    private void AddAdapter(string id, params string[] addresses) => _repository.Add(
        Namespace,
        Instance.New("Msvm_GuestNetworkAdapterConfiguration", "")
            .With("InstanceID", Value.Text(id))
            .With("IPAddresses", Texts(addresses)));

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

    private void AddSettings(string id, string name, string kind, string? parent) =>
        _repository.Add(Namespace, SettingsIn(id, name, kind, parent));

    private static Instance SettingsIn(string id, string name, string kind, string? parent)
    {
        var settings = Instance.New("Msvm_VirtualSystemSettingData", "")
            .With("InstanceID", Value.Text(id))
            .With("ElementName", Value.Text(name))
            .With("VirtualSystemIdentifier", Value.Text(Id))
            .With("VirtualSystemType", Value.Text($"Microsoft:Hyper-V:{kind}:Realized"))
            .With("UserSnapshotType", Value.Text("3"));
        return parent is null
            ? settings
            : settings.With("Parent", Value.Text($@"\\SRV\{Namespace}:{SettingsPath(parent)}"));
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
        Assert.Equal([true, false], checkpoints.Select(c => c.IsCurrent));
        Assert.Equal(("Realized", false), (checkpoints[0].Kind, checkpoints[0].IsAutomatic));

        var progress = Play(
            SettingsIn("Microsoft:3", "by Hyper-V", "Snapshot", "Microsoft:1"),
            SettingsIn("Microsoft:0", "web <1>", "System", "Microsoft:3"),
            JobIn("7", "100"));
        var created = await hyperV.CreateCheckpointAsync(machine, "new", progress);
        Assert.Equal(("Microsoft:3", "new", "Microsoft:1", true), (created.Id, created.Name, created.ParentId, created.IsCurrent));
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
            [calls[0], .. calls[2..5]]);
        Assert.Contains("<VALUE>new</VALUE>", calls[1]);
        Assert.Contains("<VALUE>Microsoft:3</VALUE>", calls[1]);
        Assert.StartsWith("ModifySystemSettings(<INSTANCE CLASSNAME=\"Msvm_VirtualSystemSettingData\">", calls[5]);
        Assert.Contains("<PROPERTY NAME=\"ElementName\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY>", calls[5]);
        Assert.Contains("<VALUE>Microsoft:2</VALUE>", calls[5]);
    }

    /// <summary>The answer has no checkpoint when there was a job, and others make checkpoints meanwhile.</summary>
    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ACheckpointAmongNewOnes(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var backup = SettingsIn("Microsoft:25", "of a backup", "Snapshot", "Microsoft:1")
            .With("VirtualSystemType", Value.Text("Microsoft:Hyper-V:Snapshot:Recovery"));
        var created = await hyperV.CreateCheckpointAsync(
            machine,
            progress: Play(backup, SettingsIn("Microsoft:3", "by Hyper-V", "Snapshot", "Microsoft:1"), JobIn("7", "100")));
        Assert.Equal("Microsoft:3", created.Id);

        _repository.Replace(Namespace, JobIn("3", "0"));
        _calls.Clear();
        await Assert.ThrowsAsync<Devolutions.IronMeta.Core.WireFormatException>(() => hyperV.CreateCheckpointAsync(
            machine,
            "mine",
            Play(
                SettingsIn("Microsoft:4", "of eve", "Snapshot", "Microsoft:3"),
                SettingsIn("Microsoft:5", "of bob", "Snapshot", "Microsoft:3"),
                JobIn("7", "100"))));

        // It gave no other one its name.
        Assert.Single(_calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task KindsAndTreeOfCheckpoints(WmiTransport transport)
    {
        AddSettings("Microsoft:3", "of after", "Snapshot", "Microsoft:2");
        AddSettings("Microsoft:4", "of before", "Snapshot", "Microsoft:1");
        AddSettings("Microsoft:5", "of a deleted one", "Snapshot", "Microsoft:9");
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var tree = VirtualMachineCheckpoint.Tree(await hyperV.GetCheckpointsAsync(machine));
        Assert.Equal(
            [(0, "before"), (1, "after"), (2, "of after"), (1, "of before"), (0, "of a deleted one")],
            tree.Select(c => (c.Depth, c.Checkpoint.Name)));

        Assert.Equal(VirtualMachineCheckpointKind.ProductionOrStandard, await hyperV.GetCheckpointKindAsync(machine));
        await hyperV.SetCheckpointKindAsync(machine, VirtualMachineCheckpointKind.Standard);
        var change = Assert.Single(_calls);
        Assert.Contains("<VALUE>Microsoft:0</VALUE>", change);
        Assert.Contains("<PROPERTY NAME=\"UserSnapshotType\" TYPE=\"uint16\"><VALUE>5</VALUE></PROPERTY>", change);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Thumbnails(WmiTransport transport)
    {
        Assert.Equal((104, 78), VirtualMachineThumbnail.SizeForEnvelope(512_000));
        Assert.Equal((0, 0), VirtualMachineThumbnail.SizeForEnvelope(0));
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        var picture = await hyperV.GetThumbnailAsync(machine, 104, 78);
        Assert.NotNull(picture);
        Assert.Equal(104 * 78 * 2, picture.Pixels.Length);
        Assert.Equal<byte>(
            [255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 131, 129, 131, 255], picture.ToRgba()[..16]);

        if (transport == WmiTransport.WinRm)
        {
            var error = await Assert.ThrowsAsync<VirtualMachineException>(() => hyperV.GetThumbnailAsync(machine, 160, 120));
            Assert.Equal(VirtualMachineProblem.PictureTooLarge, error.Problem);
        }
        else
        {
            Assert.Equal(38400, (await hyperV.GetThumbnailAsync(machine, 160, 120))?.Pixels.Length);
        }
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task AListOfMachines(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        var hyperV = host.HyperV;
        var summaries = await hyperV.GetSummariesAsync();
        Assert.Equal(2, summaries.Count);
        var (running, off) = (summaries[0], summaries[1]);
        Assert.Equal((Guid.Parse(Id), "web <1>", VirtualMachine.Running), (running.Id, running.Name, running.State));
        Assert.Equal((7, 4096L, -5), (running.ProcessorLoad, running.Memory, running.AvailableMemory));
        Assert.Equal(TimeSpan.FromHours(1), running.Uptime);
        Assert.Equal([2, 32768], running.Status);
        Assert.Equal(["Operating normally", "Merging"], running.StatusDescriptions);
        Assert.Equal((Guid.Parse(Other), "db", VirtualMachine.Off), (off.Id, off.Name, off.State));
        Assert.Equal((TimeSpan.MaxValue, (int?)null, 0), (off.Uptime, off.AvailableMemory, off.Status.Count));
        Assert.Equal(long.MaxValue, off.Memory);

        var (id, addresses) = Assert.Single(await hyperV.GetAddressesAsync());
        Assert.Equal(Guid.Parse(Id), id);
        Assert.Equal(["10.0.0.5", "10.0.1.5", "fe80::1"], addresses.Select(a => $"{a}").Order(StringComparer.Ordinal));

        Assert.Equal("web <1>", (await hyperV.FindMachineAsync(Guid.Parse(Id)))?.Name);
        Assert.Null(await hyperV.FindMachineAsync(Guid.Parse(Other)));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ChangesOfMachines(WmiTransport transport)
    {
        await using var host = await StartAsync(transport);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var changes = new List<VirtualMachineChange>();
        await using var watch = host.HyperV.WatchAsync(cancellation.Token).GetAsyncEnumerator();
        var next = watch.MoveNextAsync().AsTask();
        while (!next.IsCompleted)
        {
            // Until there is a subscription. The first event is another property that changed.
            Raise("2", "2");
            Raise("4", "2");
            await Task.WhenAny(next, Task.Delay(500, cancellation.Token));
        }

        Assert.True(await next);
        var change = watch.Current;
        Assert.Equal((Guid.Parse(Id), "web <1>", VirtualMachine.Running, 4), (change.Id, change.Name, change.PreviousState, change.State));
        Raise("3", "4");
        while (watch.Current.State != VirtualMachine.Off)
        {
            Assert.True(await watch.MoveNextAsync());
        }

        void Raise(string state, string previous) => _repository.RaiseEvent(
            Namespace,
            Instance.New("__InstanceModificationEvent", "")
                .With("TargetInstance", new Value.InstanceValue(SystemIn(Id, "web <1>", state)))
                .With("PreviousInstance", new Value.InstanceValue(SystemIn(Id, "web <1>", previous))));
    }

    /// <summary>More events than an answer has, just before another subscription follows.</summary>
    [Fact]
    public async Task TheLastEventsOfASubscription()
    {
        await using var server = new TestServer(new WmiService(_repository));
        await using var client = new WinRmClient(server.Client(), Namespace);
        await using var batches = client.WatchBatchesAsync("SELECT * FROM Changed", TimeSpan.FromSeconds(2), default)
            .GetAsyncEnumerator();
        Assert.True(await batches.MoveNextAsync());
        for (var number = 0; number < 250; number++)
        {
            _repository.RaiseEvent(Namespace, Instance.New("Changed", "").With("Number", Value.Text($"{number}")));
        }

        await Task.Delay(1100);
        var found = new HashSet<string?>();
        for (var i = 0; i < 3; i++)
        {
            Assert.True(await batches.MoveNextAsync());
            found.UnionWith(batches.Current.Select(row => row.GetString("Number")));
        }

        Assert.Equal(250, found.Count);

        // The server ended it while nobody read: what came since then is lost.
        await Task.Delay(2500);
        await Assert.ThrowsAsync<Devolutions.IronWmi.WsMan.WsManFaultException>(async () => await batches.MoveNextAsync());
    }

    /// <summary>Subscriptions that the server ends after two seconds give the events of six.</summary>
    [Fact]
    public async Task ASubscriptionFollowsAnother()
    {
        await using var server = new TestServer(new WmiService(_repository));
        await using var client = new WinRmClient(server.Client(), Namespace);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var found = new List<string?>();
        var raising = Task.Run(async () =>
        {
            for (var number = 0; !cancellation.IsCancellationRequested; number++)
            {
                _repository.RaiseEvent(Namespace, Instance.New("Changed", "").With("Number", Value.Text($"{number}")));
                await Task.Delay(100);
            }
        });
        var start = Stopwatch.GetTimestamp();
        await foreach (var row in client.WatchRowsAsync("SELECT * FROM Changed", TimeSpan.FromSeconds(2), cancellation.Token))
        {
            found.Add(row.GetString("Number"));
            if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(6))
            {
                break;
            }
        }

        await cancellation.CancelAsync();
        await raising;
        var numbers = found.Select(n => int.Parse(n!, CultureInfo.InvariantCulture)).Distinct().ToArray();
        Assert.Equal(Enumerable.Range(numbers[0], numbers.Length), numbers);
        Assert.True(numbers.Length > 20, $"{numbers.Length}");
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task AFailoverCluster(WmiTransport transport)
    {
        const string Cluster = FailoverCluster.Namespace;
        await using var host = await StartAsync(transport);
        Assert.Null(await FailoverCluster.GetAsync(host.Client));

        Define("MSCluster_Cluster", Key("Name"), Property("Fqdn", "string"));
        Define("MSCluster_Node", Key("Name"), Property("State", "uint32"));
        Define(
            "MSCluster_Resource",
            Key("Name"),
            Property("Type", "string"),
            Property("OwnerNode", "string"),
            Property("State", "uint32"),
            """<PROPERTY NAME="PrivateProperties" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>MSCluster_Property</VALUE></QUALIFIER></PROPERTY>""");
        Define("MSCluster_Property", Property("VmID", "string"));
        Assert.Null(await FailoverCluster.GetAsync(host.Client));

        _repository.Add(Cluster, Named("MSCluster_Cluster", "PROD").With("Fqdn", Value.Text("prod.example.com")));
        _repository.Add(Cluster, Named("MSCluster_Node", "NODE1").With("State", Value.Text("0")));
        _repository.Add(Cluster, Named("MSCluster_Node", "NODE2").With("State", Value.Text("1")));
        var properties = Instance.New("MSCluster_Property", "").With("VmID", Value.Text(Id.ToLowerInvariant()));
        _repository.Add(Cluster, Named("MSCluster_Resource", "Virtual Machine web")
            .With("Type", Value.Text("Virtual Machine"))
            .With("OwnerNode", Value.Text("NODE1"))
            .With("State", Value.Text("2"))
            .With("PrivateProperties", new Value.InstanceValue(properties)));
        _repository.Add(Cluster, Named("MSCluster_Resource", "Disk").With("Type", Value.Text("Physical Disk")));

        var cluster = await FailoverCluster.GetAsync(host.Client);
        Assert.NotNull(cluster);
        Assert.Equal(("PROD", "example.com"), (cluster.Name, cluster.Domain));
        Assert.Equal([new("NODE1", 0), new("NODE2", 1)], cluster.Nodes);
        Assert.Equal([new(Guid.Parse(Id), "Virtual Machine web", "NODE1", 2)], cluster.Machines);

        void Define(string name, params string[] properties) =>
            _repository.AddClass(Cluster, $"""<CLASS NAME="{name}">{string.Concat(properties)}</CLASS>""");

        static Instance Named(string className, string name) => Instance.New(className, "").With("Name", Value.Text(name));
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
