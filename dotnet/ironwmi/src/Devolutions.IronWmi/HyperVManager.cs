using System.Diagnostics;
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

    public async Task<IReadOnlyList<VirtualMachine>> GetMachinesAsync(CancellationToken cancellationToken = default)
    {
        var machines = new List<VirtualMachine>();
        await foreach (var row in client.QueryRowsAsync("SELECT * FROM Msvm_ComputerSystem", cancellationToken)
            .ConfigureAwait(false))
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
                    IdOf(row.GetReference("Parent")),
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
    private static string NameOf(VirtualMachine machine) => machine.Id.ToString("D").ToUpperInvariant();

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
        string? service = null;
        await foreach (var instance in client.QueryRowsAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            service ??= PathOf(instance);
        }

        return await Jobs.RunAsync(
            service ?? throw new WireFormatException($"the server has no {className}"),
            method,
            parameters,
            progress,
            cancellationToken).ConfigureAwait(false);
    }
}
