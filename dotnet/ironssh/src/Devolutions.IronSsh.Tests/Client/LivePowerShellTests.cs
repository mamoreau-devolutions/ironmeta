using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// PowerShell remoting over the channel of its subsystem, taken as one <see cref="Stream"/>, against a real server; see
/// <see cref="Live"/>.
/// </summary>
public class LivePowerShellTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(2);

    [SkippableFact]
    public async Task LargeDataBothWays()
    {
        await using var client = await LiveClientTests.ConnectAsync();
        await using var session = await OpenAsync(client);

        // An argument of 1 MB, and an answer of 3 MB in one object.
        var argument = string.Concat(Enumerable.Range(0, 1 << 17).Select(i => $"{i:x8}"));
        var (output, state) = await session.RunAsync("param($s) $s * 3", argument).WaitAsync(Limit);
        Assert.Equal(PowerShellSession.Completed, state);
        Assert.True(string.Concat(argument, argument, argument) == Assert.Single(output), "the text came back changed");

        // Many small objects.
        (output, state) = await session.RunAsync("1..5000").WaitAsync(Limit);
        Assert.Equal(PowerShellSession.Completed, state);
        Assert.Equal(Enumerable.Range(1, 5000).Select(i => $"{i}"), output);
    }

    [SkippableFact]
    public async Task StoppingACommand()
    {
        await using var client = await LiveClientTests.ConnectAsync();
        await using var session = await OpenAsync(client);
        var endless = await session.StartAsync("while ($true) { 'tick'; Start-Sleep -Milliseconds 50 }").WaitAsync(Limit);
        Assert.Equal("tick", await session.ReadOutputAsync().WaitAsync(Limit));
        await session.StopAsync(endless);
        var (_, state) = await session.FinishAsync(endless).WaitAsync(Limit);
        Assert.Equal(PowerShellSession.Stopped, state);

        // The session goes on.
        Assert.Equal(["42"], (await session.RunAsync("6 * 7").WaitAsync(Limit)).Output);
    }

    [SkippableFact]
    public async Task TwoSessionsOfOneConnection()
    {
        await using var client = await LiveClientTests.ConnectAsync();
        await using var first = await OpenAsync(client);
        await using (var second = await OpenAsync(client))
        {
            // At the same time, and each with its own variables.
            await Task.WhenAll(first.RunAsync("$x = 1"), second.RunAsync("$x = 2")).WaitAsync(Limit);
            var results = await Task.WhenAll(first.RunAsync("$x"), second.RunAsync("$x")).WaitAsync(Limit);
            Assert.Equal(["1", "2"], results.Select(result => Assert.Single(result.Output)));
        }

        Assert.Equal(["1"], (await first.RunAsync("$x").WaitAsync(Limit)).Output);
    }

    [SkippableFact]
    public async Task ADroppedConnection()
    {
        await using var client = await LiveClientTests.ConnectAsync();
        await using var session = await OpenAsync(client);
        var command = await session.StartAsync("'started'; Start-Sleep 600").WaitAsync(Limit);
        Assert.Equal("started", await session.ReadOutputAsync().WaitAsync(Limit));
        var pending = session.FinishAsync(command);
        await client.DisposeAsync();

        // An error, not a wait without end.
        var error = await Assert.ThrowsAnyAsync<IOException>(() => pending.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.IsNotType<TimeoutException>(error);
    }

    private static async Task<PowerShellSession> OpenAsync(SshClient client)
    {
        SshChannel channel;
        try
        {
            channel = await client.StartSubsystemAsync("powershell");
        }
        catch (SshException e) when (e.Error == SshError.RequestRefused)
        {
            throw new SkipException("The server has no such subsystem.");
        }

        return await PowerShellSession.OpenAsync(channel.AsStream()).WaitAsync(Limit);
    }
}
