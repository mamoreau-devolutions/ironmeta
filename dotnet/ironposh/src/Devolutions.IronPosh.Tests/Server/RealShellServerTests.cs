using System.ComponentModel;
using System.Diagnostics;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>The client against the server, with a real PowerShell behind it.</summary>
[Collection(RealPowerShell.Collection)]
public class RealShellServerTests
{
    [SkippableTheory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Real_PowerShell_behind_the_server(int connections)
    {
        ShellRequest? request = null;
        var service = new WinRmShellService((r, _) =>
        {
            request = r;
            return ValueTask.FromResult<IPsrpTransport?>(LocalPowerShell.Start(new() { Executables = [LocalPowerShellOptions.PowerShell] }));
        });
        await using var server = new TestShellServer(service);
        RunspacePool pool;
        try
        {
            pool = await RunspacePool.OpenAsync(new WinRmShellTransport(
                server.Options(connections) with { ConfigurationName = "PowerShell.7", Name = "a <name>", NoProfile = true }));
        }
        catch (WinRmFaultException) when (server.Failures.IsEmpty && !HasPowerShell())
        {
            Skip.If(true, "there is no pwsh");
            throw;
        }

        await using (pool)
        {
            Assert.Equal(("PowerShell.7", "a <name>", true, "alice"), (request!.ConfigurationName, request.Name, request.NoProfile, request.Client.Name));
            var result = await pool.InvokeAsync(PsPipeline.Script("param($s) $s.Length; 1..3; Write-Warning 'w'").AddParameter("s", PsSecureString.From("12345")));
            Assert.Equal([5, 1, 2, 3], result.EnsureNoErrors().Output.Select(v => v.AsInt32()));
            Assert.Equal("w", result.Warnings[0].Message);
            var large = PsPipeline.Script("param($s) $s.Length; $s").AddParameter("s", new string('é', 600_000));
            Assert.Equal(600_000, (await pool.InvokeAsync(large)).Output[0].AsInt32());
            await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("throw 'x'"));
            using var cancellation = new CancellationTokenSource(1000);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => pool.InvokeAsync("Start-Sleep 100", cancellationToken: cancellation.Token));
            Assert.Equal(1, (await pool.InvokeAsync("1")).Output[0].AsInt32());

            // Its end ends the session.
            await Assert.ThrowsAnyAsync<PowerShellException>(() => pool.InvokeAsync("[Environment]::Exit(1)"));
            await pool.Closed.WaitAsync(RealPowerShell.Limit);
        }

        Assert.Equal(0, service.ShellCount);
    }

    private static bool HasPowerShell()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("pwsh", ["-v"]) { RedirectStandardOutput = true });
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }
}
