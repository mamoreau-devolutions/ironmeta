using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsMan;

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
            (long)Math.Min(row.GetValue<ulong>("MemoryUsage") ?? 0, long.MaxValue),
            available == NotDynamic ? null : available,
            Uptime(row.GetValue<ulong>("UpTime") ?? 0),
            [.. row.GetArray<ushort>("OperationalStatus").Select(s => (int)s)],
            row.GetArray<string>("StatusDescriptions"),
            row.GetString("GuestOperatingSystem") ?? "",
            row);

        static TimeSpan Uptime(ulong milliseconds) => milliseconds < (ulong)TimeSpan.MaxValue.Ticks / TimeSpan.TicksPerMillisecond
            ? new((long)milliseconds * TimeSpan.TicksPerMillisecond)
            : TimeSpan.MaxValue;
    }
}

/// <summary>Another state or name of a virtual machine.</summary>
/// <param name="Id">The GUID: <see cref="VirtualMachine.Id"/>.</param>
/// <param name="Name">Its name.</param>
/// <param name="State">As <see cref="VirtualMachine.State"/>.</param>
/// <param name="PreviousState">The state before.</param>
/// <param name="Row">All the properties of the machine.</param>
public sealed record VirtualMachineChange(Guid Id, string Name, int State, int PreviousState, WmiRow Row);

/// <summary>A checkpoint of a virtual machine: <c>Msvm_VirtualSystemSettingData</c>.</summary>
/// <param name="Id">It does not change.</param>
/// <param name="Name">Its name.</param>
/// <param name="ParentId">The <see cref="Id"/> of the checkpoint it was made from.</param>
/// <param name="IsCurrent">Whether the machine goes on from it: the last one made or applied.</param>
/// <param name="IsAutomatic">Whether Hyper-V made it by itself, when the machine started.</param>
/// <param name="Kind">
/// The end of its <c>VirtualSystemType</c>: <c>Realized</c> for one that a user made, <c>Recovery</c> for that of a backup,
/// <c>Replica</c> and others.
/// </param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record VirtualMachineCheckpoint(
    string Id, string Name, string? ParentId, bool IsCurrent, bool IsAutomatic, string Kind, WmiRow Row, string Path)
{
    /// <summary>
    /// The checkpoints as a tree is shown: each after the one it was made from, with how deep it is.
    /// </summary>
    public static IReadOnlyList<(int Depth, VirtualMachineCheckpoint Checkpoint)> Tree(
        IReadOnlyCollection<VirtualMachineCheckpoint> checkpoints)
    {
        var ids = checkpoints.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        var children = checkpoints.ToLookup(c => c.ParentId is { } id && ids.Contains(id) ? id : null, StringComparer.Ordinal);
        var tree = new List<(int, VirtualMachineCheckpoint)>(checkpoints.Count);
        var left = new Stack<(int Depth, VirtualMachineCheckpoint Checkpoint)>(children[null].Reverse().Select(c => (0, c)));
        while (left.TryPop(out var next))
        {
            tree.Add(next);
            foreach (var child in children[next.Checkpoint.Id].Reverse())
            {
                left.Push((next.Depth + 1, child));
            }
        }

        return tree;
    }
}

/// <summary>
/// What a machine makes for a user who asks for a checkpoint: its <c>UserSnapshotType</c>.
/// </summary>
public enum VirtualMachineCheckpointKind
{
    /// <summary>Nothing: an error.</summary>
    Disabled = 2,

    /// <summary>
    /// Its disks as a backup would have them, or <see cref="Standard"/> when its system cannot do it.
    /// </summary>
    ProductionOrStandard = 3,

    /// <summary>
    /// Its disks as a backup would have them, without its memory; an error when its system cannot do it.
    /// </summary>
    Production = 4,

    /// <summary>Its disks and its memory as they are.</summary>
    Standard = 5,
}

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

    /// <summary>The <c>VirtualSystemType</c> of the settings that a machine has.</summary>
    private const string Realized = "Microsoft:Hyper-V:System:Realized";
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

    /// <summary>
    /// What a list of machines shows, for all of them in one call. The answer for hundreds of machines has more than the 512,000
    /// octets that a client asks for over WinRM (<see cref="WinRmClient.MaxEnvelopeSize"/>) and that a server allows by default
    /// (<c>MaxEnvelopeSizekb</c>): it takes more in both, or DCOM.
    /// </summary>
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

            IReadOnlyList<IPAddress> found =
            [
                .. adapter.GetArray<string?>("IPAddresses")
                    .Select(text => IPAddress.TryParse(text, out var address) ? address : null)
                    .OfType<IPAddress>(),
            ];
            if (machine is { } key && found.Count > 0)
            {
                addresses[key] = [.. addresses.GetValueOrDefault(key) ?? [], .. found];
            }
        }

        return addresses;
    }

    /// <summary>
    /// The machines that change their state or their name, as they do, until the caller stops; the server looks at them every
    /// two seconds. Those of new machines and of deleted ones do not come. Over WinRM, one can come twice, and the client waits
    /// for them: another client has to make the other calls.
    /// </summary>
    public async IAsyncEnumerable<VirtualMachineChange> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        // Without the last condition there is an event for each look at a machine that runs: its uptime changes.
        const string Query = "SELECT * FROM __InstanceModificationEvent WITHIN 2 WHERE TargetInstance ISA 'Msvm_ComputerSystem' "
            + "AND (TargetInstance.EnabledState <> PreviousInstance.EnabledState "
            + "OR TargetInstance.ElementName <> PreviousInstance.ElementName)";
        await foreach (var change in client.WatchRowsAsync(Query, cancellationToken).ConfigureAwait(false))
        {
            if (change["TargetInstance"] is WmiRow machine
                && Guid.TryParseExact(machine.GetString("Name"), "D", out var id))
            {
                var previous = change["PreviousInstance"] is WmiRow before ? StateOf(before) : 0;
                yield return new(id, machine.GetString("ElementName") ?? "", StateOf(machine), previous, machine);
            }
        }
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
        var rows = new List<WmiRow>();
        string? current = null;
        var query = $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{NameOf(machine)}'";
        await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            var type = row.GetString("VirtualSystemType") ?? "";
            if (type == Realized)
            {
                current = IdOf(row.GetString("Parent"));
            }
            else if (type.StartsWith("Microsoft:Hyper-V:Snapshot:", StringComparison.Ordinal))
            {
                rows.Add(row);
            }
        }

        return
        [
            .. rows.Select(row =>
            {
                var id = row.GetString("InstanceID") ?? "";
                return new VirtualMachineCheckpoint(
                    id,
                    row.GetString("ElementName") ?? "",
                    IdOf(row.GetString("Parent")),
                    id == current,
                    row.GetValue<bool>("IsAutomaticSnapshot") == true,
                    row.GetString("VirtualSystemType")!.Split(':')[^1],
                    row,
                    PathOf(row));
            }),
        ];
    }

    /// <summary>
    /// The screen of a machine that runs, in the size asked for; null when it has none.
    /// </summary>
    /// <exception cref="VirtualMachineException">
    /// <see cref="VirtualMachineProblem.PictureTooLarge"/>: it does not fit in an answer of WinRM, which 160 by 120 does not by
    /// default. See <see cref="VirtualMachineThumbnail.SizeForEnvelope"/>. DCOM has no such limit.
    /// </exception>
    public async Task<VirtualMachineThumbnail?> GetThumbnailAsync(
        VirtualMachine machine, ushort width, ushort height, CancellationToken cancellationToken = default)
    {
        const string Method = "GetVirtualSystemThumbnailImage";
        var settings = PathOf(await SettingsAsync(machine, cancellationToken).ConfigureAwait(false));
        var service = await ServiceAsync(Management, cancellationToken).ConfigureAwait(false);
        (string, object?)[] parameters = [("TargetSystem", settings), ("WidthPixels", width), ("HeightPixels", height)];
        WmiRow output;
        try
        {
            output = await client.InvokeRowAsync(service, Method, parameters, cancellationToken).ConfigureAwait(false);
        }
        catch (WsManFaultException e) when (e.Fault.Subcode?.Split(':')[^1] == "EncodingLimit")
        {
            throw new VirtualMachineException(VirtualMachineProblem.PictureTooLarge);
        }

        WmiMethodException.CheckRow(Method, output);
        var octets = output.GetArray<byte>("ImageData").ToArray();

        // There can be some more.
        var length = width * height * 2;
        return octets.Length == 0 ? null
            : octets.Length < length ? throw new WireFormatException("a picture of another size")
            : new(width, height, octets.AsMemory(0, length));
    }

    /// <summary>
    /// What <see cref="CreateCheckpointAsync"/> makes of a machine; null for a kind that this version does not know.
    /// </summary>
    public async Task<VirtualMachineCheckpointKind?> GetCheckpointKindAsync(
        VirtualMachine machine, CancellationToken cancellationToken = default)
    {
        var settings = await SettingsAsync(machine, cancellationToken).ConfigureAwait(false);
        var kind = (VirtualMachineCheckpointKind)(settings.GetValue<ushort>("UserSnapshotType") ?? 0);
        return Enum.IsDefined(kind) ? kind : null;
    }

    /// <summary>
    /// Changes what <see cref="CreateCheckpointAsync"/> makes of a machine, now and later: it is one of its settings.
    /// </summary>
    public async Task SetCheckpointKindAsync(
        VirtualMachine machine,
        VirtualMachineCheckpointKind kind,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var settings = await SettingsAsync(machine, cancellationToken).ConfigureAwait(false);
        await ModifyAsync(settings, [("UserSnapshotType", (ushort)kind)], progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Makes a checkpoint of the kind that the machine has, <see cref="GetCheckpointKindAsync"/>, and returns it. Without
    /// <paramref name="name"/>, Hyper-V names it.
    /// </summary>
    public async Task<VirtualMachineCheckpoint> CreateCheckpointAsync(
        VirtualMachine machine,
        string? name = null,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        const ushort Full = 2;
        var before = (await GetCheckpointsAsync(machine, cancellationToken).ConfigureAwait(false)).Select(c => c.Id).ToHashSet();
        var output = await CallAsync(
            Snapshots,
            "CreateSnapshot",
            [
                ("AffectedSystem", machine.Path),
                ("SnapshotSettings", ""),
                ("SnapshotType", Full),
            ],
            progress,
            cancellationToken).ConfigureAwait(false);

        // The output has it when there was no job.
        var id = IdOf(output.GetReference("ResultingSnapshot"));
        var after = await GetCheckpointsAsync(machine, cancellationToken).ConfigureAwait(false);

        // Backups and other users can make some meanwhile.
        var made = after.Where(c => id is null
            ? c is { Kind: "Realized", IsAutomatic: false } && !before.Contains(c.Id)
            : c.Id == id).ToList();
        var checkpoint = made.Count == 1
            ? made[0]
            : throw new WireFormatException(made.Count == 0
                ? "the new checkpoint is not among those of the machine"
                : "the machine has several new checkpoints");
        if (name is null)
        {
            return checkpoint;
        }

        await RenameCheckpointAsync(checkpoint, name, progress, cancellationToken).ConfigureAwait(false);
        return checkpoint with { Name = name };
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
        await ModifyAsync(checkpoint.Row, [("ElementName", name)], progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The settings that a machine has.</summary>
    private async Task<WmiRow> SettingsAsync(VirtualMachine machine, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(machine);
        var query = "SELECT * FROM Msvm_VirtualSystemSettingData "
            + $"WHERE VirtualSystemIdentifier='{NameOf(machine)}' AND VirtualSystemType='{Realized}'";
        WmiRow? settings = null;
        await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            settings ??= row;
        }

        return settings ?? throw new WireFormatException("a virtual machine without settings");
    }

    /// <summary>Changes the settings of a machine or of a checkpoint.</summary>
    private async Task ModifyAsync(
        WmiRow settings,
        IReadOnlyList<(string Name, object? Value)> changes,
        IProgress<WmiJobStatus>? progress,
        CancellationToken cancellationToken)
    {
        var text = await client.ToCimXmlAsync(settings, changes, cancellationToken).ConfigureAwait(false);
        await CallAsync(Management, "ModifySystemSettings", [("SystemSettings", text)], progress, cancellationToken)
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
