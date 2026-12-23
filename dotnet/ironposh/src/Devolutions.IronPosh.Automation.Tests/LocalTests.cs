using System.ComponentModel;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>With the PowerShell of this computer at the other end, over any transport.</summary>
[Collection("Real PowerShell")]
public class LocalTests
{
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

    [SkippableTheory]
    [InlineData("pwsh")]
    [InlineData("powershell")]
    public async Task Pool_works_with_a_process(string executable)
    {
        var transport = Start(executable);
        await Session.CheckAsync(new TransportConnectionInfo("here", () => transport));
    }

    [SkippableTheory]
    [InlineData(1)]
    [InlineData(6)]
    public async Task Pool_works_through_the_server(int connections)
    {
        await Start("pwsh").DisposeAsync();
        await using var server = new TestShellServer(() => Start("pwsh"));
        await Session.CheckAsync(new WinRmConnectionInfo(server.Options(connections)));
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    [SkippableFact]
    public async Task End_of_the_process_ends_the_pool()
    {
        var transport = Start("pwsh");
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new TransportConnectionInfo("here", () => transport));
        await pool.OpenAsync();
        await Assert.ThrowsAnyAsync<RuntimeException>(() => Session.InvokeAsync(pool, "Stop-Process -Id $PID -Force"));

        // The pipeline may end a little before the pool does.
        for (var i = 0; i < 100 && pool.RunspacePoolStateInfo.State == RunspacePoolState.Opened; i++)
        {
            await Task.Delay(100);
        }

        Assert.Equal(RunspacePoolState.Broken, pool.RunspacePoolStateInfo.State);
    }
}

/// <summary>A real PowerShell takes many seconds on a busy computer: these run alone, when the others are done.</summary>
[CollectionDefinition("Real PowerShell", DisableParallelization = true)]
public class RealPowerShell;
