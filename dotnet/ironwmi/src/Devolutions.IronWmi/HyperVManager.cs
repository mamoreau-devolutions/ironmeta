using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>A virtual machine: <c>Msvm_ComputerSystem</c>.</summary>
/// <param name="Id">The GUID, which does not change.</param>
/// <param name="Name">The name that people gave it; several can have the same.</param>
/// <param name="State"><c>EnabledState</c>: 2 is running, 3 is off, 6 is saved, 9 is paused, 10 is starting.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record VirtualMachine(Guid Id, string Name, int State, WmiRow Row, string Path)
{
    /// <summary>The <see cref="State"/> of a machine that runs.</summary>
    public const int Running = 2;

    /// <summary>The <see cref="State"/> of a machine that is off.</summary>
    public const int Off = 3;
}

/// <summary>
/// What a list of virtual machines shows of one: <c>Msvm_SummaryInformation</c>. What a machine that is off does not have is 0 or
/// empty.
/// </summary>
/// <param name="Id">The GUID: <see cref="VirtualMachine.Id"/>.</param>
/// <param name="Name">Its name.</param>
/// <param name="State">As <see cref="VirtualMachine.State"/>.</param>
/// <param name="Processors">How many processors it has.</param>
/// <param name="ProcessorLoad">Their use, in percent.</param>
/// <param name="Memory">The memory that it has now, in MB.</param>
/// <param name="AvailableMemory">
/// The memory that it could still use, in percent of what it asks for; negative when it lacks some. Null without dynamic memory.
/// </param>
/// <param name="Uptime">How long it has run.</param>
/// <param name="Status"><c>OperationalStatus</c>, of which the first is the whole: 2 is well.</param>
/// <param name="StatusDescriptions">The same in the language of the server.</param>
/// <param name="System">Its system, as the integration services name it.</param>
/// <param name="Row">All that Hyper-V told, such as <c>CreationTime</c> and <c>Heartbeat</c>.</param>
public sealed record VirtualMachineSummary(
    Guid Id,
    string Name,
    int State,
    int Processors,
    int ProcessorLoad,
    long Memory,
    int? AvailableMemory,
    TimeSpan Uptime,
    IReadOnlyList<int> Status,
    IReadOnlyList<string> StatusDescriptions,
    string System,
    WmiRow Row)
{
    internal static VirtualMachineSummary From(Guid id, WmiRow row)
    {
        // That of a machine without dynamic memory.
        const int NotDynamic = int.MaxValue;
        var available = row.GetValue<int>("MemoryAvailable");
        return new(
            id,
            row.GetString("ElementName") ?? "",
            row.GetValue<ushort>("EnabledState") ?? 0,
            row.GetValue<ushort>("NumberOfProcessors") ?? 0,
            row.GetValue<ushort>("ProcessorLoad") ?? 0,
            row.GetValue<long>("MemoryUsage") ?? 0,
            available == NotDynamic ? null : available,
            TimeSpan.FromMilliseconds(row.GetValue<long>("UpTime") ?? 0),
            [.. row.GetArray<ushort>("OperationalStatus").Select(s => (int)s)],
            row.GetArray<string>("StatusDescriptions"),
            row.GetString("GuestOperatingSystem") ?? "",
            row);
    }
}

/// <summary>A checkpoint of a virtual machine: <c>Msvm_VirtualSystemSettingData</c>.</summary>
/// <param name="Id">It does not change.</param>
/// <param name="Name">Its name.</param>
/// <param name="ParentId">The <see cref="Id"/> of the checkpoint it was made from.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record VirtualMachineCheckpoint(string Id, string Name, string? ParentId, WmiRow Row, string Path);

/// <summary>
/// What to do with a virtual machine: the <c>RequestedState</c> of <c>RequestStateChange</c>.
/// </summary>
public enum VirtualMachineAction
{
    /// <summary>Starts it, or resumes it.</summary>
    Start = 2,

    /// <summary>Cuts its power: <see cref="HyperVManager.ShutDownAsync"/> asks its system.</summary>
    TurnOff = 3,
    Save = 6,
    Pause = 9,

    /// <summary>Restarts it without asking its system, which <see cref="HyperVManager.RestartAsync"/> does.</summary>
    Reset = 11,
}

/// <summary>
/// The virtual machines of a server, over DCOM or WinRM. The methods wait for the jobs that Hyper-V gives, as
/// <see cref="WmiJobs.RunAsync"/> does.
/// </summary>
/// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
public sealed class HyperVManager(IWmiRowClient client)
{
    /// <summary>The namespace of Hyper-V.</summary>
    public const string Namespace = @"root\virtualization\v2";

    private const string Snapshots = "Msvm_VirtualSystemSnapshotService";
    private const string Management = "Msvm_VirtualSystemManagementService";

    /// <param name="client">A client, whatever its namespace.</param>
    public HyperVManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    /// <summary>How long to wait for a job: see <see cref="WmiJobs.Limit"/>.</summary>
    public TimeSpan? JobLimit { get; init; }

    private WmiJobs Jobs => new(client) { Limit = JobLimit };

    public Task<IReadOnlyList<VirtualMachine>> GetMachinesAsync(CancellationToken cancellationToken = default) =>
        MachinesAsync("SELECT * FROM Msvm_ComputerSystem", cancellationToken);

    /// <summary>The machine that has a GUID; null when the server does not have it.</summary>
    public async Task<VirtualMachine?> FindMachineAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var query = $"SELECT * FROM Msvm_ComputerSystem WHERE Name='{NameOf(id)}'";
        return (await MachinesAsync(query, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
    }

    /// <summary>What a list of machines shows, for all of them in one call.</summary>
    public async Task<IReadOnlyList<VirtualMachineSummary>> GetSummariesAsync(CancellationToken cancellationToken = default)
    {
        const string Method = "GetSummaryInformation";

        // Name, ElementName, CreationTime, NumberOfProcessors, EnabledState, ProcessorLoad, MemoryUsage, Heartbeat, Uptime,
        // GuestOperatingSystem, OperationalStatus, StatusDescriptions, MemoryAvailable, AvailableMemoryBuffer.
        uint[] codes = [0, 1, 2, 4, 100, 101, 103, 104, 105, 106, 110, 111, 112, 113];
        var service = await ServiceAsync(Management, cancellationToken).ConfigureAwait(false);

        // Without settings, of all machines.
        var output = await client.InvokeRowAsync(service, Method, [("RequestedInformation", codes)], cancellationToken)
            .ConfigureAwait(false);
        WmiMethodException.CheckRow(Method, output);
        var summaries = new List<VirtualMachineSummary>();
        foreach (var row in output.GetArray<WmiRow?>("SummaryInformation"))
        {
            if (Guid.TryParseExact(row?.GetString("Name"), "D", out var id))
            {
                summaries.Add(VirtualMachineSummary.From(id, row!));
            }
        }

        return summaries;
    }

    /// <summary>
    /// The IP addresses of the machines that run, by <see cref="VirtualMachine.Id"/>, as their integration services tell them.
    /// </summary>
    public async Task<IReadOnlyDictionary<Guid, IReadOnlyList<IPAddress>>> GetAddressesAsync(
        CancellationToken cancellationToken = default)
    {
        const string Query = "SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration";
        var addresses = new Dictionary<Guid, IReadOnlyList<IPAddress>>();
        await foreach (var adapter in client.QueryRowsAsync(Query, cancellationToken).ConfigureAwait(false))
        {
            // Microsoft:GuestNetwork\<machine>\<adapter>.
            Guid? machine = null;
            foreach (var part in (adapter.GetString("InstanceID") ?? "").Split('\\'))
            {
                machine ??= Guid.TryParseExact(part, "D", out var id) ? id : null;
            }

            if (machine is { } key)
            {
                addresses[key] =
                [
                    .. addresses.GetValueOrDefault(key) ?? [],
                    .. adapter.GetArray<string?>("IPAddresses")
                        .Select(text => IPAddress.TryParse(text, out var address) ? address : null)
                        .OfType<IPAddress>(),
                ];
            }
        }

        return addresses;
    }

    private async Task<IReadOnlyList<VirtualMachine>> MachinesAsync(string query, CancellationToken cancellationToken)
    {
        var machines = new List<VirtualMachine>();
        await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            // The server itself is one, whose name is no GUID.
            if (Guid.TryParseExact(row.GetString("Name"), "D", out var id))
            {
                machines.Add(new(id, row.GetString("ElementName") ?? "", StateOf(row), row, PathOf(row)));
            }
        }

        return machines;
    }

    /// <summary>
    /// Changes the state of a machine. It returns when Hyper-V has done it, which is before the system of the machine has
    /// started.
    /// </summary>
    public Task RequestAsync(
        VirtualMachine machine,
        VirtualMachineAction action,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        return Jobs.RunAsync(
            machine.Path,
            "RequestStateChange",
            [("RequestedState", (int)action)],
            progress,
            cancellationToken);
    }

    /// <summary>
    /// Asks the system of a machine to shut down, through its integration services. It returns when the system has begun:
    /// <see cref="WaitForStateAsync"/> with <see cref="VirtualMachine.Off"/> waits for the end. A program or a user may still
    /// stop it.
    /// </summary>
    /// <param name="machine">The machine.</param>
    /// <param name="isForced">Also when somebody has locked it; the programs that do not agree end.</param>
    /// <param name="reason">For the event log of the system.</param>
    /// <param name="cancellationToken">Cancels the wait; the system may still shut down.</param>
    /// <exception cref="VirtualMachineException">The machine does not run, or its system cannot be asked.</exception>
    public Task ShutDownAsync(
        VirtualMachine machine, bool isForced = false, string reason = "", CancellationToken cancellationToken = default) =>
        AskSystemAsync(machine, "InitiateShutdown", isForced, reason, cancellationToken);

    /// <summary>
    /// Asks the system of a machine to restart: as <see cref="ShutDownAsync"/>. The state of the machine does not change.
    /// </summary>
    /// <exception cref="VirtualMachineException">Also for a server whose Hyper-V cannot ask for it.</exception>
    public async Task RestartAsync(
        VirtualMachine machine, bool isForced = false, string reason = "", CancellationToken cancellationToken = default)
    {
        try
        {
            await AskSystemAsync(machine, "InitiateReboot", isForced, reason, cancellationToken).ConfigureAwait(false);
        }
        catch (ArgumentException e) when (e.ParamName == "method")
        {
            // The class of an older server does not have it.
            throw new VirtualMachineException(VirtualMachineProblem.NoRestart);
        }
    }

    /// <summary>The <see cref="VirtualMachine.State"/> that a machine has now.</summary>
    public async Task<int> GetStateAsync(VirtualMachine machine, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        return StateOf(await client.GetRowAsync(machine.Path, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// Asks once a second for the state of a machine until it is <paramref name="state"/>, such as
    /// <see cref="VirtualMachine.Off"/> after <see cref="ShutDownAsync"/>.
    /// </summary>
    /// <exception cref="TimeoutException">It is not after <paramref name="limit"/>.</exception>
    public async Task WaitForStateAsync(
        VirtualMachine machine, int state, TimeSpan limit, CancellationToken cancellationToken = default)
    {
        var start = Stopwatch.GetTimestamp();
        while (await GetStateAsync(machine, cancellationToken).ConfigureAwait(false) != state)
        {
            var left = limit - Stopwatch.GetElapsedTime(start);
            if (left <= TimeSpan.Zero)
            {
                throw new TimeoutException($"the virtual machine is not in state {state} after {limit}");
            }

            await Task.Delay(TimeSpan.FromSeconds(Math.Min(left.TotalSeconds, 1)), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The checkpoints of a machine, in the order of the server.</summary>
    public async Task<IReadOnlyList<VirtualMachineCheckpoint>> GetCheckpointsAsync(
        VirtualMachine machine, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        var checkpoints = new List<VirtualMachineCheckpoint>();
        var query = $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{NameOf(machine)}'";
        await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            // The others are the settings that the machine has, or will have.
            if (row.GetString("VirtualSystemType")?.StartsWith("Microsoft:Hyper-V:Snapshot:", StringComparison.Ordinal) == true)
            {
                checkpoints.Add(new(
                    row.GetString("InstanceID") ?? "",
                    row.GetString("ElementName") ?? "",
                    IdOf(row.GetString("Parent")),
                    row,
                    PathOf(row)));
            }
        }

        return checkpoints;
    }

    /// <summary>
    /// Makes a checkpoint, with the memory of a machine that runs. Hyper-V names it: see <see cref="RenameCheckpointAsync"/>.
    /// </summary>
    public Task CreateCheckpointAsync(
        VirtualMachine machine, IProgress<WmiJobStatus>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        const ushort Full = 2;
        return CallAsync(
            Snapshots,
            "CreateSnapshot",
            [
                ("AffectedSystem", machine.Path),
                ("SnapshotSettings", ""),
                ("SnapshotType", Full),
            ],
            progress,
            cancellationToken);
    }

    /// <summary>
    /// Takes a machine back to a checkpoint: what it did since is lost. The machine has to be off or saved.
    /// </summary>
    public Task ApplyCheckpointAsync(
        VirtualMachineCheckpoint checkpoint,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        return CallAsync(
            Snapshots, "ApplySnapshot", [("Snapshot", checkpoint.Path)], progress, cancellationToken);
    }

    /// <summary>Deletes a checkpoint, and with <paramref name="isTree"/> those that were made from it.</summary>
    public Task DeleteCheckpointAsync(
        VirtualMachineCheckpoint checkpoint,
        bool isTree = false,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        return CallAsync(
            Snapshots,
            isTree ? "DestroySnapshotTree" : "DestroySnapshot",
            [(isTree ? "SnapshotSettingData" : "AffectedSnapshot", checkpoint.Path)],
            progress,
            cancellationToken);
    }

    public async Task RenameCheckpointAsync(
        VirtualMachineCheckpoint checkpoint,
        string name,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        ArgumentNullException.ThrowIfNull(name);
        var settings = await client.ToCimXmlAsync(checkpoint.Row, [("ElementName", name)], cancellationToken)
            .ConfigureAwait(false);
        await CallAsync(
            Management, "ModifySystemSettings", [("SystemSettings", settings)], progress, cancellationToken)
            .ConfigureAwait(false);
    }

    private static int StateOf(WmiRow machine) => machine.GetValue<ushort>("EnabledState") ?? 0;

    /// <summary>Whether the integration service of a system does not answer.</summary>
    private static bool HasLostContact(WmiRow component)
    {
        const ushort NoContact = 12;
        const ushort LostCommunication = 13;
        return component.GetArray<ushort>("OperationalStatus") is
            [NoContact or LostCommunication, ..];
    }

    private async Task AskSystemAsync(
        VirtualMachine machine, string method, bool isForced, string reason, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reason);
        var state = await GetStateAsync(machine, cancellationToken).ConfigureAwait(false);
        if (state != VirtualMachine.Running)
        {
            throw new VirtualMachineException(VirtualMachineProblem.NotRunning, state);
        }

        WmiRow? component = null;
        var query = $"SELECT * FROM Msvm_ShutdownComponent WHERE SystemName='{NameOf(machine)}'";
        await foreach (var instance in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            component ??= instance;
        }

        if (component is null || HasLostContact(component))
        {
            throw new VirtualMachineException(VirtualMachineProblem.NoIntegrationServices);
        }

        var output = await client.InvokeRowAsync(
            PathOf(component),
            method,
            [("Force", isForced), ("Reason", reason)],
            cancellationToken).ConfigureAwait(false);
        var code = output.GetValue<long>("ReturnValue");
        switch (code)
        {
            case WmiJobs.JobStarted:
                // The method has no job among its results.
                return;
            case (long)VirtualMachineProblem.NotReady or (long)VirtualMachineProblem.Locked
                or (long)VirtualMachineProblem.ShuttingDown:
                throw new VirtualMachineException((VirtualMachineProblem)code);
            default:
                WmiMethodException.CheckRow(method, output);
                return;
        }
    }

    /// <summary>The name that Hyper-V has for a machine: its GUID in capitals.</summary>
    private static string NameOf(VirtualMachine machine) => NameOf(machine.Id);

    private static string NameOf(Guid id) => id.ToString("D").ToUpperInvariant();

    private static string PathOf(WmiRow row) =>
        row.Path ?? throw new WireFormatException("an instance without key");

    /// <summary>The identifier in a path, whose only key it is.</summary>
    private static string? IdOf(string? path) =>
        path is not null && PathParts.Parse(path) is { Keys: [var key] } ? key.Value : null;

    private async Task<WmiRow> CallAsync(
        string className,
        string method,
        IReadOnlyList<(string Name, object? Value)> parameters,
        IProgress<WmiJobStatus>? progress,
        CancellationToken cancellationToken)
    {
        var service = await ServiceAsync(className, cancellationToken).ConfigureAwait(false);
        return await Jobs.RunAsync(service, method, parameters, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The path of the only instance of a class.</summary>
    private async Task<string> ServiceAsync(string className, CancellationToken cancellationToken)
    {
        string? service = null;
        await foreach (var row in client.QueryRowsAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            service ??= PathOf(row);
        }

        return service ?? throw new WireFormatException($"the server has no {className}");
    }
}
