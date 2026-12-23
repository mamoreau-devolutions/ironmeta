using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>A virtual machine: <c>Msvm_ComputerSystem</c>.</summary>
/// <param name="Id">The GUID, which does not change.</param>
/// <param name="Name">The name that people gave it; several can have the same.</param>
/// <param name="State"><c>EnabledState</c>: 2 is running, 3 is off, 6 is saved, 9 is paused, 10 is starting.</param>
/// <param name="Instance">All the properties.</param>
/// <param name="Path">Its path, for the methods of <see cref="WmiClient"/>.</param>
public sealed record VirtualMachine(Guid Id, string Name, int State, InstanceType Instance, string Path);

/// <summary>A checkpoint of a virtual machine: <c>Msvm_VirtualSystemSettingData</c>.</summary>
/// <param name="Id">It does not change.</param>
/// <param name="Name">Its name.</param>
/// <param name="ParentId">The <see cref="Id"/> of the checkpoint it was made from.</param>
/// <param name="Instance">All the properties.</param>
/// <param name="Path">Its path, for the methods of <see cref="WmiClient"/>.</param>
public sealed record VirtualMachineCheckpoint(string Id, string Name, string? ParentId, InstanceType Instance, string Path);

/// <summary>
/// What to do with a virtual machine: the <c>RequestedState</c> of <c>RequestStateChange</c>.
/// </summary>
public enum VirtualMachineAction
{
    /// <summary>Starts it, or resumes it.</summary>
    Start = 2,

    /// <summary>Cuts its power.</summary>
    TurnOff = 3,

    /// <summary>Asks its system to shut down.</summary>
    ShutDown = 4,
    Save = 6,
    Pause = 9,

    /// <summary>Asks its system to restart.</summary>
    Restart = 10,

    /// <summary>Restarts it without asking its system.</summary>
    Reset = 11,
}

/// <summary>
/// The virtual machines of a server. The methods wait for the jobs that Hyper-V gives, as
/// <see cref="WmiClient.InvokeAndWaitAsync"/> does.
/// </summary>
/// <param name="client">A client on the namespace <c>root\virtualization\v2</c>.</param>
public sealed class HyperVManager(WmiClient client)
{
    private const string Snapshots = "Msvm_VirtualSystemSnapshotService";
    private const string Management = "Msvm_VirtualSystemManagementService";

    public async Task<IReadOnlyList<VirtualMachine>> GetMachinesAsync(CancellationToken cancellationToken = default)
    {
        var machines = new List<VirtualMachine>();
        await foreach (var system in client.QueryAsync("SELECT * FROM Msvm_ComputerSystem", cancellationToken)
            .ConfigureAwait(false))
        {
            // The server itself is one, whose name is no GUID.
            var row = WmiRow.From(system);
            if (Guid.TryParseExact(row.GetString("Name"), "D", out var id))
            {
                machines.Add(new(
                    id, row.GetString("ElementName") ?? "", row.GetValue<ushort>("EnabledState") ?? 0, system, PathOf(system)));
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
        return client.InvokeAndWaitAsync(
            machine.Path,
            "RequestStateChange",
            [("RequestedState", new CimValue.Uint16((ushort)action))],
            progress,
            cancellationToken);
    }

    /// <summary>The checkpoints of a machine, in the order of the server.</summary>
    public async Task<IReadOnlyList<VirtualMachineCheckpoint>> GetCheckpointsAsync(
        VirtualMachine machine, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        var checkpoints = new List<VirtualMachineCheckpoint>();

        // In capitals, as Hyper-V has it.
        var id = machine.Id.ToString("D").ToUpperInvariant();
        var query = $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}'";
        await foreach (var settings in client.QueryAsync(query, cancellationToken).ConfigureAwait(false))
        {
            // The others are the settings that the machine has, or will have.
            var row = WmiRow.From(settings);
            if (row.GetString("VirtualSystemType")?.StartsWith("Microsoft:Hyper-V:Snapshot:", StringComparison.Ordinal) == true)
            {
                checkpoints.Add(new(
                    row.GetString("InstanceID") ?? "",
                    row.GetString("ElementName") ?? "",
                    IdOf(row.GetString("Parent")),
                    settings,
                    PathOf(settings)));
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
                ("AffectedSystem", new CimValue.Reference(machine.Path)),
                ("SnapshotSettings", new CimValue.String("")),
                ("SnapshotType", new CimValue.Uint16(Full)),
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
            Snapshots, "ApplySnapshot", [("Snapshot", new CimValue.Reference(checkpoint.Path))], progress, cancellationToken);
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
            [(isTree ? "SnapshotSettingData" : "AffectedSnapshot", new CimValue.Reference(checkpoint.Path))],
            progress,
            cancellationToken);
    }

    public Task RenameCheckpointAsync(
        VirtualMachineCheckpoint checkpoint,
        string name,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        ArgumentNullException.ThrowIfNull(name);
        var settings = checkpoint.Instance.Clone();
        settings.Set("ElementName", new CimValue.String(name));
        return CallAsync(
            Management,
            "ModifySystemSettings",
            [("SystemSettings", new CimValue.String(settings.ToCimXml()))],
            progress,
            cancellationToken);
    }

    private static string PathOf(InstanceType instance) =>
        instance.RelativePath() ?? throw new WireFormatException("an instance without key");

    /// <summary>The identifier in a path, whose only key it is.</summary>
    private static string? IdOf(string? path)
    {
        const string Key = "InstanceID=\"";
        var start = path?.IndexOf(Key, StringComparison.Ordinal) ?? -1;
        return start < 0 ? null : path![(start + Key.Length)..].TrimEnd('"').Replace(@"\\", @"\", StringComparison.Ordinal);
    }

    private async Task CallAsync(
        string className,
        string method,
        IReadOnlyList<(string Name, CimValue Value)> parameters,
        IProgress<WmiJobStatus>? progress,
        CancellationToken cancellationToken)
    {
        string? service = null;
        await foreach (var instance in client.QueryAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            service ??= PathOf(instance);
        }

        await client.InvokeAndWaitAsync(
            service ?? throw new WireFormatException($"the server has no {className}"),
            method,
            parameters,
            progress,
            cancellationToken).ConfigureAwait(false);
    }
}
