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
        try
        {
            await Session.CheckAsync(new TransportConnectionInfo("here", () => transport));
        }
        catch (RemoteException e)
        {
            throw new InvalidOperationException($"{e.Message}\nerror stream of the process: {transport.Errors}", e);
        }
    }

    /// <summary>These tests tell what is inside an error, for one that cannot be repeated.</summary>
    [SkippableTheory]
    [InlineData("pwsh")]
    [InlineData("powershell")]
    public async Task Failures_are_described(string executable)
    {
        await using var transport = Start(executable);
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new TransportConnectionInfo("here", () => transport));
        await pool.OpenAsync();
        var error = await Assert.ThrowsAnyAsync<RemoteException>(() => Session.InvokeAsync(
            pool,
            """
            $errors = [Console]::OpenStandardError() # PowerShell has replaced [Console]::Error
            $errors.Write([Text.Encoding]::ASCII.GetBytes("of the process`n"), 0, 15)
            $errors.Flush()
            $inner = New-Object ObjectDisposedException 'something'
            throw (New-Object System.Management.Automation.RuntimeException 'outer', $inner)
            """));
        Assert.Contains("pool: Opened", error.Message, StringComparison.Ordinal);
        Assert.Contains("inner exception: System.ObjectDisposedException", error.Message, StringComparison.Ordinal);
        Assert.Contains("ObjectName: something", error.Message, StringComparison.Ordinal);
        for (var i = 0; i < 100 && transport.Errors.Length == 0; i++)
        {
            await Task.Delay(100);
        }

        Assert.Contains("of the process", transport.Errors, StringComparison.Ordinal);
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
