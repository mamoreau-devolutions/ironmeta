using System.Text.RegularExpressions;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Tests.Samples;

internal enum VmState
{
    Other = 1,
    Running = 2,
    Off = 3,
    Saved = 6,
    Paused = 9,
}

internal enum VmStatus
{
    Ok = 2,
    Degraded = 3,
    InService = 11,
}

/// <summary>A virtual machine, with a property of each kind that applications read.</summary>
internal sealed record VirtualMachine(PsValue Value)
{
    public Guid Id { get; } = (Guid)Value["Id"]!.ToClrValue()!;

    public string Name { get; } = Value["Name"]?.AsString() ?? "";

    public VmState State { get; } = (VmState?)Value["State"]?.AsInt32() ?? VmState.Other;

    public VmStatus? PrimaryOperationalStatus { get; } = (VmStatus?)Value["PrimaryOperationalStatus"]?.AsInt32();

    public VmStatus? SecondaryOperationalStatus { get; } = (VmStatus?)Value["SecondaryOperationalStatus"]?.AsInt32();

    public VmStatus[] OperationalStatus { get; } = [.. Items(Value["OperationalStatus"]).Select(v => (VmStatus)v.AsInt32()!)];

    public string Status { get; } = Value["Status"]?.AsString() ?? "";

    public string[] StatusDescriptions { get; } = Texts(Value["StatusDescriptions"]);

    public TimeSpan Uptime { get; } = Value["Uptime"]?.ToClrValue() as TimeSpan? ?? TimeSpan.Zero;

    public DateTime CreationTime { get; } = Value["CreationTime"]?.ToClrValue() as DateTime? ?? default;

    public int? CpuUsage { get; } = Value["CPUUsage"]?.AsInt32();

    public long? MemoryAssigned { get; } = Value["MemoryAssigned"]?.AsInt64();

    public string[] IntegrationServices { get; } = Texts(Value["InstalledIntegrationServices"]);

    /// <summary>The addresses of each adapter.</summary>
    public string[][] Addresses { get; } = [.. Items(Value["NetworkAdapters"]).Select(a => Texts(a["IPAddresses"]))];

    private static string[] Texts(PsValue? value) => [.. Items(value).Select(v => v.AsString()!)];

    /// <summary>The items of a list; one value alone is a list of one, as PowerShell likes to make of it.</summary>
    internal static IEnumerable<PsValue> Items(PsValue? value) => value switch
    {
        null or { IsNull: true } => [],
        PsCollection c => c,
        _ => [value],
    };
}

internal sealed record VmSnapshot(Guid Id, string Name, string VmName, DateTime CreationTime)
{
    public static VmSnapshot Read(PsValue value) => new(
        (Guid)value["Id"]!.ToClrValue()!, value["Name"]!.AsString()!, value["VMName"]!.AsString()!, (DateTime)value["CreationTime"]!.ToClrValue()!);
}

/// <summary>What Hyper-V refused.</summary>
internal sealed class VirtualizationException(PsErrorRecord error) : Exception(error.Message)
{
    public PsErrorRecord Error { get; } = error;
}

/// <summary>Runs a command, when the text is the name of one, or a script.</summary>
internal delegate Task<(IReadOnlyList<PsValue> Output, IReadOnlyList<PsErrorRecord> Errors)> Run(
    string text, IReadOnlyDictionary<string, object?> arguments);

/// <summary>
/// A sample: how an application manages virtual machines with the Hyper-V module of a server. It works the same over a
/// <see cref="RunspacePool"/> and over a <see cref="SynchronousClient"/>.
/// </summary>
internal sealed partial class HyperVClient(Run run)
{
    /// <summary>Adapters are objects in the machines: they need another level.</summary>
    public const string LoginScript = "Update-TypeData -TypeName Microsoft.HyperV.PowerShell.VirtualMachine -SerializationDepth 2 -Force";

    public static HyperVClient Over(RunspacePool pool) => new(async (text, arguments) =>
    {
        var pipeline = (IsCommand(text) ? new PsPipeline().AddCommand(text) : PsPipeline.Script(text)).AddParameters(arguments);
        var result = await pool.InvokeAsync(pipeline);
        return (result.Output, result.Errors);
    });

    public static HyperVClient Over(SynchronousClient client) => new((text, arguments) =>
    {
        var output = client.SendCommand(text, arguments, nonInteractive: true);
        IReadOnlyList<PsErrorRecord> errors = output.Error is null ? [] : [output.Error];
        return Task.FromResult<(IReadOnlyList<PsValue>, IReadOnlyList<PsErrorRecord>)>((output.Objects, errors));
    });

    internal static bool IsCommand(string text) => CommandName().IsMatch(text);

    [GeneratedRegex(@"^\w+-\w+$")]
    private static partial Regex CommandName();

    public async Task<VirtualMachine[]> GetVirtualMachinesAsync() => [.. (await InvokeAsync(
        """
        Get-VM | select Id, Name, PrimaryStatusDescription, StatusDescriptions, SecondaryStatusDescription, Uptime, CreationTime,
            OperationalStatus, PrimaryOperationalStatus, SecondaryOperationalStatus, Status, State, NetworkAdapters, CPUUsage,
            MemoryAssigned, MemoryDemand, MemoryStatus,
            @{ Name = "InstalledIntegrationServices"; Expression = {
                @($_.VMIntegrationService | Where-Object { $_.PrimaryStatusDescription -eq "OK" } | select -ExpandProperty Name) } }
        """)).Select(v => new VirtualMachine(v))];

    /// <summary>What changes all the time, of all machines.</summary>
    public async Task<Dictionary<Guid, (int Cpu, long Memory)>> GetUsageAsync(string? computerName = null) => (await InvokeAsync(
        """
        param([bool] $GetCpu, [bool] $GetMemory, [string] $ComputerName)
        $parameters = @{}
        if ($ComputerName) { $parameters["ComputerName"] = $ComputerName }
        $fields = @("Id")
        if ($GetCpu) { $fields += "CPUUsage" }
        if ($GetMemory) { $fields += "MemoryAssigned" }
        Get-VM @parameters | select $fields
        """,
        ("GetCpu", true), ("GetMemory", true), ("ComputerName", computerName)))
        .ToDictionary(v => (Guid)v["Id"]!.ToClrValue()!, v => (v["CPUUsage"]!.AsInt32()!.Value, v["MemoryAssigned"]!.AsInt64()!.Value));

    public async Task<VmSnapshot> CreateCheckpointAsync(string vmName, string name) => VmSnapshot.Read((await InvokeAsync(
        "Checkpoint-VM", ("Name", vmName), ("SnapshotName", name), ("Confirm", false), ("Passthru", true)))[0]);

    public async Task<VmSnapshot[]> GetSnapshotsAsync(string vmName) =>
        [.. (await InvokeAsync("Get-VMSnapshot", ("VMName", vmName))).Select(VmSnapshot.Read)];

    public Task RenameSnapshotAsync(string vmName, string name, string newName) =>
        InvokeAsync("Rename-VMSnapshot", ("VMName", vmName), ("Name", name), ("NewName", newName));

    public Task RemoveSnapshotAsync(Guid id) => InvokeAsync(
        "param([guid] $SnapshotId) Get-VMSnapshot -Id $SnapshotId | Remove-VMSnapshot -Confirm:$false", ("SnapshotId", id));

    public Task StartAsync(string vmName) => InvokeAsync("Start-VM", ("VMName", vmName));

    public Task StopAsync(string vmName) => InvokeAsync("Stop-VM", ("VMName", vmName), ("Force", true));

    /// <summary>The picture of the screen, 16 bits for each pixel, which comes from CIM.</summary>
    public async Task<byte[]> GetThumbnailAsync(Guid id, int width, int height) => (await InvokeAsync(
        """
        param([string] $Id, [int] $Height, [int] $Width)
        $namespace = "root\virtualization\v2"
        $settings = Get-CimInstance -Namespace $namespace -ClassName Msvm_VirtualSystemSettingData -Filter "VirtualSystemIdentifier = '$Id'" |
            select -First 1
        $service = Get-CimInstance -Namespace $namespace -ClassName Msvm_VirtualSystemManagementService
        Invoke-CimMethod -InputObject $service -MethodName GetVirtualSystemThumbnailImage -Arguments @{
            HeightPixels = [uint16] $Height; WidthPixels = [uint16] $Width; TargetSystem = $settings }
        """,
        ("Id", id.ToString()), ("Height", height), ("Width", width)))[0]["ImageData"]!.ToClrValue() as byte[] ?? [];

    private async Task<IReadOnlyList<PsValue>> InvokeAsync(string text, params (string Name, object? Value)[] arguments)
    {
        var (output, errors) = await run(text, arguments.ToDictionary(a => a.Name, a => a.Value));
        return errors switch
        {
            [] => output,
            [{ CategoryReason: "VirtualizationException" } error, ..] => throw new VirtualizationException(error),
            [var error, ..] => throw new PipelineFailedException(error),
        };
    }
}
