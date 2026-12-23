using System.ComponentModel;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Samples;

/// <summary>The Hyper-V sample, with commands that take the place of the module, and with the module where there is one.</summary>
[Collection(RealPowerShell.Collection)]
public class HyperVClientTests
{
    /// <summary>
    /// What the scripts use of the module, with the types it has, and of CIM. Functions come before the commands of modules.
    /// </summary>
    internal const string StandIn =
        """
        class VirtualizationException : Exception { VirtualizationException([string] $text) : base($text) {} }
        enum VMState { Other = 1; Running = 2; Off = 3 }
        enum VMOperationalStatus { Ok = 2; Degraded = 3; InService = 11 }
        $global:Machines = foreach ($name in "web é", "it's `$(throw 1)") { [pscustomobject] @{
            Id = [guid]::NewGuid(); Name = $name; State = [VMState]::Off; Status = "Operating normally"; Uptime = [timespan]::Zero
            StatusDescriptions = [string[]] "Operating normally"; OperationalStatus = [VMOperationalStatus[]] @("Ok", "InService")
            PrimaryStatusDescription = "Operating normally"; SecondaryStatusDescription = $null
            PrimaryOperationalStatus = [VMOperationalStatus]::Ok; SecondaryOperationalStatus = $null
            CreationTime = [datetime]::new(2026, 1, 2, 3, 4, 5, [DateTimeKind]::Local); CPUUsage = [int] 0; MemoryAssigned = [long] 0; MemoryDemand = [long] 0
            NetworkAdapters = @([pscustomobject] @{ IPAddresses = [string[]] @("192.0.2.1", "2001:db8::1") }, [pscustomobject] @{ IPAddresses = [string[]] @() })
            VMIntegrationService = @([pscustomobject] @{ Name = "Heartbeat"; PrimaryStatusDescription = "OK" }, [pscustomobject] @{ Name = "Copy"; PrimaryStatusDescription = $null })
        } }
        $global:Snapshots = @()
        function global:Find([string] $name) {
            $found = $global:Machines | ? Name -eq $name
            if ($found) { $found } else { Write-Error -Exception ([VirtualizationException]::new("no virtual machine $name")) -Category InvalidArgument -ErrorId "InvalidParameter" }
        }
        function global:Get-VM([string] $ComputerName) { $global:Machines }
        function global:Start-VM([string] $VMName) { $vm = Find $VMName; if ($vm) { $vm.State = [VMState]::Running; $vm.CPUUsage = 7; $vm.MemoryAssigned = 3GB; $vm.Uptime = [timespan]::FromSeconds(90) } }
        function global:Stop-VM([string] $VMName, [switch] $Force) { if (-not $Force) { throw "it asks" }; $vm = Find $VMName; if ($vm) { $vm.State = [VMState]::Off } }
        function global:Checkpoint-VM([string] $Name, [string] $SnapshotName, [switch] $Confirm, [switch] $Passthru) {
            if ($Confirm) { throw "it asks" }
            if (Find $Name) { $new = [pscustomobject] @{ Id = [guid]::NewGuid(); Name = $SnapshotName; VMName = $Name; CreationTime = Get-Date }; $global:Snapshots += $new; if ($Passthru) { $new } }
        }
        function global:Get-VMSnapshot([string] $VMName, [guid] $Id) {
            if ($Id) { $global:Snapshots | ? Id -eq $Id } elseif (Find $VMName) { $global:Snapshots | ? VMName -eq $VMName }
        }
        function global:Rename-VMSnapshot([string] $VMName, [string] $Name, [string] $NewName) { ($global:Snapshots | ? { $_.VMName -eq $VMName -and $_.Name -eq $Name }).Name = $NewName }
        function global:Remove-VMSnapshot([Parameter(ValueFromPipeline)] $VMSnapshot, [switch] $Confirm) { process { $global:Snapshots = @($global:Snapshots | ? Id -ne $VMSnapshot.Id) } }
        function global:Get-CimInstance([string] $Namespace, [string] $ClassName, [string] $Filter) { [pscustomobject] @{ ClassName = $ClassName; Filter = $Filter } }
        function global:Invoke-CimMethod($InputObject, [string] $MethodName, [hashtable] $Arguments) {
            if ($Arguments.HeightPixels -isnot [uint16] -or -not $Arguments.TargetSystem.Filter) { throw "bad arguments" }
            [pscustomobject] @{ ReturnValue = [uint32] 0; ImageData = [byte[]] (, 200 * (2 * $Arguments.HeightPixels * $Arguments.WidthPixels)) }
        }
        """;

    private static LocalPowerShell Start(string executable)
    {
        try
        {
            return LocalPowerShell.Start(new() { Executables = [executable] });
        }
        catch (Win32Exception)
        {
            Skip.If(true, $"there is no {executable}");
            throw;
        }
    }

    public static TheoryData<string, bool> Shells()
    {
        var result = new TheoryData<string, bool> { { LocalPowerShellOptions.PowerShell, false }, { LocalPowerShellOptions.PowerShell, true } };
        if (OperatingSystem.IsWindows())
        {
            result.Add(LocalPowerShellOptions.WindowsPowerShell, false);
        }

        return result;
    }

    [SkippableTheory]
    [MemberData(nameof(Shells))]
    public async Task Machines_are_managed_over_a_pool(string executable, bool isWinRm)
    {
        await using var server = new TestShellServer(() => Start(executable));
        await Start(executable).DisposeAsync();
        await using var pool = await RunspacePool.OpenAsync(isWinRm ? new WinRmShellTransport(server.Options()) : Start(executable));
        await ExerciseAsync(HyperVClient.Over(pool), async script => (await pool.InvokeAsync(script)).EnsureNoErrors());
    }

    [SkippableFact]
    public async Task Machines_are_managed_over_a_synchronous_client()
    {
        await Start(LocalPowerShellOptions.PowerShell).DisposeAsync();
        await Task.Run(async () =>
        {
            using var client = new SynchronousClient(() => Start(LocalPowerShellOptions.PowerShell));
            client.OpenShell();
            await ExerciseAsync(HyperVClient.Over(client), script =>
            {
                Assert.Null(client.SendCommand(script).Error);
                return Task.CompletedTask;
            });
        }).WaitAsync(RealPowerShell.Limit);
    }

    internal static async Task ExerciseAsync(HyperVClient client, Func<string, Task> run)
    {
        await run(StandIn);
        await run(HyperVClient.LoginScript);

        var machines = await client.GetVirtualMachinesAsync();
        Assert.Equal(["web é", "it's $(throw 1)"], machines.Select(m => m.Name));
        var name = machines[1].Name;
        var machine = machines[1];
        Assert.NotEqual(Guid.Empty, machine.Id);
        Assert.Equal((VmState.Off, VmStatus.Ok, null), (machine.State, machine.PrimaryOperationalStatus, machine.SecondaryOperationalStatus));
        Assert.Equal([VmStatus.Ok, VmStatus.InService], machine.OperationalStatus);
        Assert.Equal(["Operating normally"], machine.StatusDescriptions);
        Assert.Equal(["Heartbeat"], machine.IntegrationServices);
        Assert.Equal(new DateTime(2026, 1, 2, 3, 4, 5), machine.CreationTime);
        Assert.Equal([["192.0.2.1", "2001:db8::1"], []], machine.Addresses);

        await client.StartAsync(name);
        machine = (await client.GetVirtualMachinesAsync())[1];
        Assert.Equal((VmState.Running, TimeSpan.FromSeconds(90)), (machine.State, machine.Uptime));
        Assert.Equal((7, 3L << 30), (await client.GetUsageAsync())[machine.Id]);
        await client.StopAsync(name);

        var first = await client.CreateCheckpointAsync(name, "before; exit");
        await client.CreateCheckpointAsync(name, "other");
        await client.RenameSnapshotAsync(name, "other", "after");
        Assert.Equal(["before; exit", "after"], (await client.GetSnapshotsAsync(name)).Select(s => s.Name));
        await client.RemoveSnapshotAsync(first.Id);
        Assert.Equal("after", Assert.Single(await client.GetSnapshotsAsync(name)).Name);
        Assert.Empty(await client.GetSnapshotsAsync(machines[0].Name));

        Assert.Equal(Enumerable.Repeat((byte)200, 2 * 640 * 480), await client.GetThumbnailAsync(machine.Id, 640, 480));

        var refused = await Assert.ThrowsAsync<VirtualizationException>(() => client.StartAsync("none"));
        Assert.Equal("no virtual machine none", refused.Message);
        Assert.StartsWith("InvalidParameter", refused.Error.FullyQualifiedErrorId);
    }

    /// <summary>
    /// The module itself, where this computer has it and the user may use it. Only reads: the machines are someone's.
    /// </summary>
    [SkippableFact]
    public async Task Module_is_read()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "there is no Hyper-V");
        await using var pool = await RunspacePool.OpenAsync(Start(LocalPowerShellOptions.WindowsPowerShell), new() { MaxRunspaces = 4 });
        var available = await pool.InvokeAsync("[bool] (Get-VM -ErrorAction Ignore)");
        Skip.IfNot(available.Output[^1].AsBoolean() == true, "there are no virtual machines, or not for this user");

        var client = HyperVClient.Over(pool);
        var machines = await client.GetVirtualMachinesAsync();
        Assert.NotEmpty(machines);
        Assert.True(machines.All(m => m.Id != Guid.Empty && m.Name.Length > 0 && m.State != VmState.Other && m.CreationTime != default));
        var usage = await client.GetUsageAsync();
        Assert.True(machines.All(m => usage.ContainsKey(m.Id)));

        // At the same time, as a console does.
        var snapshots = await Task.WhenAll(machines.Take(4).Select(m => client.GetSnapshotsAsync(m.Name)));
        Assert.True(snapshots.Zip(machines).All(p => p.First.All(s => s.VmName == p.Second.Name)));
        if (machines.FirstOrDefault(m => m.State == VmState.Running) is { } running)
        {
            Assert.True((await client.GetThumbnailAsync(running.Id, 160, 120)).Length >= 2 * 160 * 120);
        }

        await Assert.ThrowsAsync<VirtualizationException>(() => client.GetSnapshotsAsync($"{Guid.NewGuid()}"));
    }
}
