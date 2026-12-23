using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Samples;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// Against the PowerShell of an SSH server, its <c>powershell</c> subsystem: <c>IRONPOSH_TEST_SSH_SERVER</c>, with the user
/// and the password of <see cref="WinRmLiveTests"/>.
/// </summary>
public class SshLiveTests
{
    private static SshProgram Connect() => SshProgram.Start(
        WinRmLiveTests.Variable("IRONPOSH_TEST_SSH_SERVER"), WinRmLiveTests.Variable("IRONPOSH_TEST_USER"), PasswordVariable, "powershell");

    private const string PasswordVariable = "IRONPOSH_TEST_PASSWORD";

    private sealed class Host : PsHost
    {
        public override ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) => new("an answer");
    }

    [SkippableFact]
    public async Task Session_does_everything()
    {
        _ = WinRmLiveTests.Variable(PasswordVariable);
        await using var ssh = Connect();
        await using var pool = await RunspacePool.OpenAsync(
            new OutOfProcessTransport(ssh.Output, ssh.Input), new() { MaxRunspaces = 3, Host = new Host() });

        var result = await pool.InvokeAsync(PsPipeline.Script(
            "param($s) [bool] $env:SSH_CONNECTION; $s.Length; Read-Host; Write-Error 'bad'; Write-Warning 'careful'")
            .AddParameter("s", PsSecureString.From("secret")));
        Assert.Equal((true, 6, "an answer"), (result.Output[0].AsBoolean(), result.Output[1].AsInt32(), result.Output[2].AsString()));
        Assert.Equal(("bad", "careful"), (result.Errors[0].Message, result.Warnings[0].Message));

        var sum = await pool.InvokeAsync(
            new PsPipeline().AddCommand("Measure-Object").AddSwitch("Sum"), Enumerable.Range(1, 50).Cast<object?>());
        Assert.Equal(1275.0, sum.EnsureNoErrors().Output[0]["Sum"]!.ToClrValue());

        var text = new string('x', 1_500_000);
        var large = await pool.InvokeAsync(PsPipeline.Script("param($a) $a").AddParameter("a", text));
        Assert.Equal(text, large.EnsureNoErrors().Output[0].AsString());

        var parallel = await Task.WhenAll(Enumerable.Range(0, 5).Select(i => pool.InvokeAsync($"Start-Sleep -Milliseconds 300; {i}")));
        Assert.Equal([0, 1, 2, 3, 4], parallel.Select(r => r.EnsureNoErrors().Output[0].AsInt32()));

        await using (var running = await pool.StartAsync("'started'; Start-Sleep 600"))
        {
            await using var records = running.ReadAllAsync().GetAsyncEnumerator();
            Assert.True(await records.MoveNextAsync());
            await running.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
            await Assert.ThrowsAsync<PipelineStoppedException>(async () => await records.MoveNextAsync());
        }

        await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("throw 'no'"));
        await pool.CloseAsync();
    }

    [SkippableFact]
    public async Task Lost_connection_is_noticed()
    {
        _ = WinRmLiveTests.Variable(PasswordVariable);
        await using var ssh = Connect();
        await using var pool = await RunspacePool.OpenAsync(new OutOfProcessTransport(ssh.Output, ssh.Input));
        await using var running = await pool.StartAsync("'started'; Start-Sleep 600");
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        ssh.Kill();
        await Assert.ThrowsAsync<RunspacePoolException>(async () => await records.MoveNextAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30)));
    }

    [SkippableFact]
    public async Task Synchronous_client_manages_machines()
    {
        _ = WinRmLiveTests.Variable(PasswordVariable);
        await using var ssh = Connect();
        await Task.Run(async () =>
        {
            using var client = new SynchronousClient(() => new OutOfProcessTransport(ssh.Output, ssh.Input));
            client.OpenShell();
            await HyperVClientTests.ExerciseAsync(HyperVClient.Over(client), script =>
            {
                Assert.Null(client.SendCommand(script).Error);
                return Task.CompletedTask;
            });
        }).WaitAsync(TimeSpan.FromSeconds(90));
    }
}
