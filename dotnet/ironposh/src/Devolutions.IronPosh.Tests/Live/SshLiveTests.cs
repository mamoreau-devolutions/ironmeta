using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Ssh;
using Devolutions.IronPosh.Tests.Samples;
using Devolutions.IronSsh;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// Against the PowerShell of an SSH server: <c>IRONPOSH_TEST_SSH_SERVER</c>, with the user and the password of
/// <see cref="WinRmLiveTests"/>. <c>IRONPOSH_TEST_SSH_KEY</c> is the file of a private key that the server takes for the user, and
/// <c>IRONPOSH_TEST_SSH_COMMAND</c> what starts PowerShell without the subsystem, <c>pwsh -sshs -NoLogo -NoProfile</c> by default.
/// </summary>
public class SshLiveTests
{
    private const string PasswordVariable = "IRONPOSH_TEST_PASSWORD";

    /// <summary>How the tests connect.</summary>
    public enum Way
    {
        /// <summary>The <c>ssh</c> program of this computer, with a password.</summary>
        Program,

        /// <summary>The client of ironssh, with a password.</summary>
        Password,

        /// <summary>The same, with a key.</summary>
        Key,

        /// <summary>The same with a password, and a command in place of the subsystem.</summary>
        Command,
    }

    /// <summary>A connection, and what drops it.</summary>
    private sealed record Connection(OutOfProcessTransport Transport, Func<ValueTask> DropAsync, IAsyncDisposable Resource) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => Resource.DisposeAsync();
    }

    private static async Task<Connection> ConnectAsync(Way way)
    {
        var server = WinRmLiveTests.Variable("IRONPOSH_TEST_SSH_SERVER");
        var user = WinRmLiveTests.Variable("IRONPOSH_TEST_USER");
        var password = WinRmLiveTests.Variable(PasswordVariable);
        if (way == Way.Program)
        {
            var program = SshProgram.Start(server, user, PasswordVariable, "powershell");
            return new Connection(
                new OutOfProcessTransport(program.Output, program.Input),
                () =>
                {
                    program.Kill();
                    return default;
                },
                program);
        }

        var client = await SshClient.ConnectAsync(server, 22, Options(server, user, way == Way.Key ? null : password));
        var command = Environment.GetEnvironmentVariable("IRONPOSH_TEST_SSH_COMMAND");
        var shell = way == Way.Command
            ? new SshShellOptions { Command = string.IsNullOrEmpty(command) ? SshShellOptions.PowerShellCommand : command }
            : new SshShellOptions();
        return new Connection(new SshShellTransport(client, shell), client.DisposeAsync, client);
    }

    /// <summary>Without a password, the key.</summary>
    private static SshClientOptions Options(string server, string user, string? password)
    {
        var keys = password is null
            ? new[] { UserKey.Parse(File.ReadAllText(WinRmLiveTests.Variable("IRONPOSH_TEST_SSH_KEY")), null, NativeAlgorithms.Default) }
            : [];
        return new(
            new ClientCredentials(user) { Password = password, PrivateKeys = keys },
            new HostKeyPolicy.Ask(new KnownHosts(), server, 22))
        {
            HostKeyCallback = (question, _) => new(question.Status != KnownHostStatus.Changed),
        };
    }

    private sealed class Host : PsHost
    {
        public override ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) => new("an answer");
    }

    [SkippableTheory]
    [InlineData(Way.Program)]
    [InlineData(Way.Password)]
    [InlineData(Way.Key)]
    [InlineData(Way.Command)]
    public async Task Session_does_everything(Way way)
    {
        await using var ssh = await ConnectAsync(way);
        await using var pool = await RunspacePool.OpenAsync(
            ssh.Transport, new() { MaxRunspaces = 3, Host = new Host() });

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

    [SkippableTheory]
    [InlineData(Way.Program)]
    [InlineData(Way.Password)]
    public async Task Lost_connection_is_noticed(Way way)
    {
        await using var ssh = await ConnectAsync(way);
        await using var pool = await RunspacePool.OpenAsync(ssh.Transport);
        await using var running = await pool.StartAsync("'started'; Start-Sleep 600");
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        await ssh.DropAsync();
        await Assert.ThrowsAsync<RunspacePoolException>(async () => await records.MoveNextAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30)));
    }

    /// <summary>
    /// What a console does that starts PowerShell and becomes another account in it: from there on, scripts run in WinRM.
    /// </summary>
    [SkippableFact]
    public async Task Session_enters_the_same_computer()
    {
        await using var ssh = await ConnectAsync(Way.Password);
        await using var pool = await RunspacePool.OpenAsync(ssh.Transport, new() { Host = new Host(), CanEnterSessions = true });
        await WinRmLiveTests.CheckEnteringAsync(pool, PsPipeline.Script("param($credential) Enter-PSSession -ComputerName . -Credential $credential"));
    }

    /// <summary>The key that the server showed is known from then on, and another one refused.</summary>
    [SkippableFact]
    public async Task Changed_host_key_is_refused()
    {
        var server = WinRmLiveTests.Variable("IRONPOSH_TEST_SSH_SERVER");
        var options = Options(server, WinRmLiveTests.Variable("IRONPOSH_TEST_USER"), WinRmLiveTests.Variable(PasswordVariable));
        HostKey key;
        await using (var client = await SshClient.ConnectAsync(server, 22, options))
        {
            key = client.HostKey;
        }

        await using (var pool = await RunspacePool.OpenAsync(new SshShellTransport(server, 22, With(key))))
        {
            Assert.Equal(42, (await pool.InvokeAsync("6 * 7")).Output[0].AsInt32());
        }

        using var other = UserKey.Generate(key.KeyType);
        var error = await Assert.ThrowsAsync<RunspacePoolException>(() => RunspacePool.OpenAsync(
            new SshShellTransport(server, 22, With(HostKey.Parse(other.PublicKeyBlob, NativeAlgorithms.Default)))));
        Assert.Equal(SshError.HostKeyRejected, Assert.IsType<SshException>(error.InnerException).Error);

        SshClientOptions With(HostKey known) => options with
        {
            Config = options.Config with
            {
                HostKeyPolicy = new HostKeyPolicy.Known(
                    KnownHosts.Parse(KnownHosts.FormatLine(server, known), NativeAlgorithms.Default), server, 22),
            },
        };
    }

    [SkippableTheory]
    [InlineData(Way.Program)]
    [InlineData(Way.Password)]
    public async Task Synchronous_client_manages_machines(Way way)
    {
        await using var ssh = await ConnectAsync(way);
        await Task.Run(async () =>
        {
            using var client = new SynchronousClient(() => ssh.Transport);
            client.OpenShell();
            await HyperVClientTests.ExerciseAsync(HyperVClient.Over(client), script =>
            {
                Assert.Null(client.SendCommand(script).Error);
                return Task.CompletedTask;
            });
        }).WaitAsync(TimeSpan.FromSeconds(90));
    }
}
