using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Interop;

/// <summary>
/// The remoting client of Windows, <c>New-PSSession</c> and <c>Invoke-Command</c>, against the C# server on this computer.
/// <c>IRONPOSH_TEST_WINDOWS_CLIENT</c> names the PowerShell to run it with, <c>powershell</c> or <c>pwsh</c>; without it, the tests
/// are skipped. It connects over HTTPS, so that it needs no trusted hosts.
/// </summary>
[Collection(RealPowerShell.Collection)]
public partial class WindowsClientTests
{
    private const string Connect = """
        $ErrorActionPreference = 'Stop'
        $credential = [pscredential]::new($env:TEST_USER, (ConvertTo-SecureString $env:TEST_PASSWORD -AsPlainText -Force))
        $option = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck -OperationTimeout 10000
        $session = New-PSSession localhost -Port $env:TEST_PORT -UseSSL -Credential $credential -Authentication Negotiate -SessionOption $option

        """;

    [GeneratedRegex(@"^out (\d+)\s*$", RegexOptions.Multiline)]
    private static partial Regex Line();

    private static TestShellServer Server(bool isRobust) => new(() => LocalPowerShell.Start())
    {
        Certificate = SslStreamCertificateContext.Create(TestShellServer.NewCertificate(), null),
        RobustConnections = isRobust,
    };

    private static async Task<string> RunAsync(int port, string script, Func<Task>? meanwhile = null)
    {
        var program = Environment.GetEnvironmentVariable("IRONPOSH_TEST_WINDOWS_CLIENT");
        Skip.If(string.IsNullOrEmpty(program), "IRONPOSH_TEST_WINDOWS_CLIENT is not set");
        var start = new ProcessStartInfo(program!, ["-NoProfile", "-NonInteractive", "-Command", Connect + script])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["TEST_USER"] = TestShellServer.User;
        start.Environment["TEST_PASSWORD"] = TestShellServer.Password;
        start.Environment["TEST_PORT"] = $"{port}";
        using var process = Process.Start(start)!;
        process.StandardInput.Close();
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await Task.WhenAll(process.WaitForExitAsync(limit.Token), meanwhile?.Invoke() ?? Task.CompletedTask);
            return await output + await error;
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            await process.WaitForExitAsync(CancellationToken.None);
            throw new TimeoutException("the client did not end");
        }
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Runs_commands(bool isRobust)
    {
        await using var server = Server(isRobust);
        var output = await RunAsync(server.Listen(), """
            Invoke-Command $session { 1..3 | ForEach-Object { "out $_" } }
            10..12 | Invoke-Command $session { $input | ForEach-Object { "out $_" } }
            Invoke-Command $session { 'x' * 1mb } | ForEach-Object { "out $($_.Length)" }
            Invoke-Command $session { param($text) "out $($text.Length)" } -ArgumentList ((1..60000) -join ' ')
            1, 2 | ForEach-Object { (1..20000) -join ' ' } | Invoke-Command $session { $input | ForEach-Object { "out $($_.Length)" } }
            Remove-PSSession $session
            """);
        int[] expected = [1, 2, 3, 10, 11, 12, 1024 * 1024, 348893, 108893, 108893];
        Assert.True(Line().Matches(output).Select(m => int.Parse(m.Groups[1].Value)).SequenceEqual(expected), output);
    }

    /// <summary>The server tells the client again and again that there is no output yet.</summary>
    [SkippableFact]
    public async Task Waits_for_a_silent_command()
    {
        await using var server = Server(isRobust: false);
        var output = await RunAsync(server.Listen(), "Invoke-Command $session { Start-Sleep 25; 'out 1' }; Remove-PSSession $session");
        Assert.True(Line().Matches(output).Count == 1, output);
    }

    /// <summary>Its connections are lost while a command runs: it asks our server for the answers, and nothing runs twice.</summary>
    [SkippableFact]
    public async Task Goes_on_after_it_lost_its_connections()
    {
        await using var server = Server(isRobust: true);
        await using var network = new Relay(server.Listen());
        var output = await RunAsync(
            network.Port,
            """
            Invoke-Command $session { $runs = 0 }
            'READY'
            Invoke-Command $session { $global:runs++; 1..60 | ForEach-Object { "out $_"; Start-Sleep -Milliseconds 200 } }
            Invoke-Command $session { "out $(1000 + $runs)" }
            Remove-PSSession $session
            """,
            async () =>
            {
                // What the client writes is read at its end only; the connections tell that it is there.
                for (var watch = Stopwatch.StartNew(); network.Count < 2 && watch.Elapsed < TimeSpan.FromSeconds(20);)
                {
                    await Task.Delay(100);
                }

                await Task.Delay(4000);
                network.Cut();
                await Task.Delay(4000);
                network.Cut();
            });
        Assert.True(
            Line().Matches(output).Select(m => int.Parse(m.Groups[1].Value)).SequenceEqual([.. Enumerable.Range(1, 60), 1001]),
            $"{network.Cuts} cuts, {network.Count} connections: {output}");
        Assert.InRange(network.Cuts, 2, int.MaxValue);
    }

    /// <summary>What is between a client and a server on this computer.</summary>
    private sealed class Relay : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly ConcurrentDictionary<TcpClient, bool> _open = new();
        private readonly Task _accepting;

        public Relay(int target)
        {
            _listener.Start();
            _accepting = AcceptAsync(target);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public int Count { get; private set; }

        public int Cuts { get; private set; }

        public void Cut()
        {
            foreach (var client in _open.Keys)
            {
                Cuts++;
                client.Client?.Close(0);
            }
        }

        private async Task AcceptAsync(int target)
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    Count++;
                    _open[client] = true;
                    _ = ForwardAsync(client, target);
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // Disposed of.
            }
        }

        private async Task ForwardAsync(TcpClient client, int target)
        {
            using (client)
            {
                try
                {
                    using var server = new TcpClient();
                    await server.ConnectAsync(IPAddress.Loopback, target);
                    var (near, far) = (client.GetStream(), server.GetStream());
                    await await Task.WhenAny(near.CopyToAsync(far), far.CopyToAsync(near));
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
                {
                    // Cut.
                }
                finally
                {
                    _open.TryRemove(client, out _);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _listener.Stop();
            Cut();
            await _accepting;
        }
    }
}
