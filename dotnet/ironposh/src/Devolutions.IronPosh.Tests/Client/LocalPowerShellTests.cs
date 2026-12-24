using System.ComponentModel;
using System.Net;
using System.Security;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Live;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Client;

/// <summary>Against the PowerShell of this computer, in server mode. Skipped where there is none.</summary>
[Collection(RealPowerShell.Collection)]
public class LocalPowerShellTests
{
    /// <summary>PowerShell 7, and on Windows also Windows PowerShell.</summary>
    public static TheoryData<string> Executables => OperatingSystem.IsWindows()
        ? new() { LocalPowerShellOptions.PowerShell, LocalPowerShellOptions.WindowsPowerShell }
        : new() { LocalPowerShellOptions.PowerShell };

    private static LocalPowerShell Start(string executable)
    {
        LocalPowerShell? transport = null;
        try
        {
            transport = LocalPowerShell.Start(new() { Executables = [executable] });
        }
        catch (Win32Exception)
        {
            Skip.If(true, $"there is no {executable}");
        }

        return transport!;
    }

    private static Task<RunspacePool> OpenAsync(string executable, RunspacePoolOptions? options = null) =>
        RunspacePool.OpenAsync(Start(executable), options);

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Scripts_return_objects(string executable)
    {
        await using var pool = await OpenAsync(executable);

        Assert.True(pool.IsOpen);
        Assert.True(pool.ServerVersion!.Major >= 5, $"{pool.ServerVersion}");
        var result = await pool.InvokeAsync("1..3; 'text'; $null; Get-Date -Year 2020; @{ a = 1; b = @(1, 'x') }; [DayOfWeek]::Friday");

        Assert.False(result.HadErrors);
        Assert.Equal([1, 2, 3], result.Output.Take(3).Select(v => v.AsInt32()));
        Assert.Equal("text", result.Output[3].AsString());
        Assert.True(result.Output[4].IsNull);
        Assert.Equal(2020, ((DateTime)result.Output[5].ToClrValue()!).Year);
        Assert.Equal("x", ((PsCollection)result.Output[6]["b"]!)[1].AsString());
        Assert.Equal((5, "Friday"), (result.Output[7].AsInt32(), result.Output[7].ToString()));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Values_survive_both_ways(string executable)
    {
        await using var pool = await OpenAsync(executable);
        object?[] values =
        [
            "a_x000A_b", "\ud83d\ude00\u0001\r\n\t \u00e9", 'c', true, (byte)1, (sbyte)-1, (short)-2, (ushort)2, -3, 3u, -4L, 4ul,
            1.5f, 0.1, 12.50m, double.NaN, new DateTime(2024, 2, 29, 1, 2, 3, DateTimeKind.Utc), TimeSpan.FromSeconds(1.5),
            Guid.NewGuid(), new Uri("https://example.com/a?b=c"), new Version(1, 2, 3), new byte[] { 0, 255 },
            PsPrimitive.Xml("<a b=\"c\">d</a>"),
        ];

        // Each is sent back as it is, with the name of its type in PowerShell.
        var pipeline = PsPipeline.Script("param($Values) foreach ($v in $Values) { , $v; $v.GetType().Name }")
            .AddParameter("Values", values);
        var output = (await pool.InvokeAsync(pipeline)).EnsureNoErrors().Output;

        Assert.Equal(2 * values.Length, output.Count);
        for (var i = 0; i < values.Length; i++)
        {
            var expected = PsValue.From(values[i]);
            var type = values[i] is PsPrimitive ? "XmlDocument" : values[i]!.GetType().Name;
            Assert.Equal(type, output[(2 * i) + 1].AsString());
            Assert.Equal(expected.ToString(), output[2 * i].ToString());
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Every_stream_arrives(string executable)
    {
        await using var pool = await OpenAsync(executable);
        const string Script = """
            $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'Continue'
            $ProgressPreference = 'Continue'
            Write-Output 'output'
            Write-Error 'error' -ErrorId 'My' -Category InvalidData -TargetObject 5
            Write-Warning 'warning'
            Write-Verbose 'verbose'
            Write-Debug 'debug'
            Write-Information 'information' -Tags 'a', 'b'
            Write-Host 'host' -ForegroundColor Red
            Write-Progress -Activity 'progress' -Status 'half' -PercentComplete 50
            """;
        await using var running = await pool.StartAsync(new PsPipeline { StreamOptions = PsStreamOptions.AddInvocationInfo }.AddScript(Script));
        var records = new List<PipelineRecord>();
        await foreach (var record in running.ReadAllAsync())
        {
            records.Add(record);
        }

        Assert.Equal(PsPipelineState.Completed, running.State);
        Assert.Equal("output", Assert.Single(records.OfType<OutputRecord>()).Value.AsString());
        var error = Assert.Single(records.OfType<ErrorRecord>()).Error;
        Assert.Equal(("error", PsErrorCategory.InvalidData), (error.Message, error.Category));
        Assert.StartsWith("My", error.FullyQualifiedErrorId);
        Assert.Equal(5, error.TargetObject!.AsInt32());
        Assert.Equal("Microsoft.PowerShell.Commands.WriteErrorException", error.ExceptionType);
        var warning = Assert.Single(records.OfType<WarningRecord>()).Warning;
        Assert.Equal("warning", warning.Message);
        Assert.Equal("Runspace", warning.InvocationInfo!.Value["CommandOrigin"]!.ToString());
        Assert.Equal("verbose", Assert.Single(records.OfType<VerboseRecord>()).Verbose.Message);
        Assert.Equal("debug", Assert.Single(records.OfType<DebugRecord>()).Debug.Message);
        var information = records.OfType<InformationRecord>().Select(r => r.Information).ToArray();
        Assert.Equal(["information", "host"], information.Select(i => i.ToString()));
        Assert.Equal(["a", "b"], information[0].Tags);
        Assert.True(information[1].IsFromHost);
        Assert.Equal(ConsoleColor.Red, information[1].ForegroundColor);
        var progress = records.OfType<ProgressRecord>().First(r => r.Progress.Activity == "progress").Progress;
        Assert.Equal(("progress", "half", 50), (progress.Activity, progress.StatusDescription, progress.PercentComplete));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Commands_have_parameters_input_and_statements(string executable)
    {
        await using var pool = await OpenAsync(executable);

        var sorted = await pool.InvokeAsync(
            new PsPipeline().AddCommand("Sort-Object").AddSwitch("Descending").AddCommand("Select-Object").AddParameter("First", 2),
            Enumerable.Range(1, 500).Cast<object?>());
        Assert.Equal([500, 499], sorted.EnsureNoErrors().Output.Select(v => v.AsInt32()));

        var statements = await pool.InvokeAsync(
            new PsPipeline().AddCommand("Set-Variable").AddArgument("x").AddArgument(5).AddStatement().AddScript("$x + 1"));
        Assert.Equal([6], statements.EnsureNoErrors().Output.Select(v => v.AsInt32()));

        // The runspace keeps its state.
        Assert.Equal(5, (await pool.InvokeAsync("$x")).Output[0].AsInt32());

        var merged = await pool.InvokeAsync(PsPipeline.Script("Write-Error 'bad'; 1").MergeErrors());
        Assert.False(merged.HadErrors);
        Assert.Equal(2, merged.Output.Count);
        Assert.Equal("bad", PsErrorRecord.Read(merged.Output[0]).Message);

        // Nothing in a value runs.
        const string Injection = "'; $(throw 1) `\"\n";
        var echoed = await pool.InvokeAsync(PsPipeline.Script("param($a) $a").AddParameter("a", Injection));
        Assert.Equal(Injection, echoed.EnsureNoErrors().Output[0].AsString());
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Secrets_travel_encrypted_both_ways(string executable)
    {
        await using var pool = await OpenAsync(executable);
        using var secure = new SecureString();
        secure.AppendChar('\u00e9');
        secure.AppendChar('1');
        var pipeline = PsPipeline.Script("""
            param($Secret, $Credential)
            [Net.NetworkCredential]::new('', $Secret).Password
            $Credential.GetType().Name
            $Credential.UserName
            $Credential.GetNetworkCredential().Password
            $Secret
            $Credential
            """).AddParameter("Secret", secure).AddParameter("Credential", new NetworkCredential("user", "p\u00e4ss", "domain"));

        var output = (await pool.InvokeAsync(pipeline)).EnsureNoErrors().Output;

        Assert.Equal(["\u00e91", "PSCredential", @"domain\user", "p\u00e4ss"], output.Take(4).Select(v => v.AsString()));
        Assert.Equal("\u00e91", Assert.IsType<PsSecureString>(output[4]).Reveal());
        Assert.Equal("p\u00e4ss", PsCredential.TryRead(output[5])!.Password.Reveal());
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Failures_are_typed(string executable)
    {
        await using var pool = await OpenAsync(executable);

        var thrown = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("throw 'no way'"));
        Assert.Equal("no way", thrown.Message);
        Assert.Equal(PsErrorCategory.OperationStopped, thrown.ErrorRecord!.Category);

        var syntax = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("if ("));
        Assert.Contains("ParseException", syntax.ErrorRecord!.ExceptionType);

        var unknown = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync(new PsPipeline().AddCommand("No-Such")));
        Assert.Equal(PsErrorCategory.ObjectNotFound, unknown.ErrorRecord!.Category);

        var result = await pool.InvokeAsync("Get-Item /no/such; 'after'");
        Assert.Equal("after", result.Output[0].AsString());
        Assert.Equal(PsErrorCategory.ObjectNotFound, Assert.Single(result.Errors).Category);
        Assert.Throws<PipelineFailedException>(result.EnsureNoErrors);

        // Without a host nothing can be asked.
        await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("$ErrorActionPreference = 'Stop'; Read-Host 'name'"));
        Assert.Equal(1, (await pool.InvokeAsync("1")).Output[0].AsInt32());
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Pipelines_are_stopped(string executable)
    {
        await using var pool = await OpenAsync(executable);

        await using var running = await pool.StartAsync("'started'; Start-Sleep 100; 'never'");
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        await running.StopAsync();
        await Assert.ThrowsAsync<PipelineStoppedException>(async () => await records.MoveNextAsync());
        Assert.Equal(PsPipelineState.Stopped, running.State);

        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => pool.InvokeAsync("Start-Sleep 100", cancellationToken: cancellation.Token));

        // One that waits for input that never comes, too.
        await using (var waiting = await pool.StartAsync(new PsPipeline().AddCommand("Sort-Object"), hasInput: true))
        {
            await waiting.WriteInputAsync(1);
        }

        Assert.Equal(1, (await pool.InvokeAsync("1")).Output[0].AsInt32());
    }

    /// <summary>PowerShell says nothing about a pipeline that is stopped before it came whole. A proxy gets there.</summary>
    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Pipelines_that_are_stopped_at_once_end(string executable)
    {
        await using var transport = Start(executable);
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        var fragmenter = new Fragmenter(transport.MaxFragmentSize);
        await transport.OpenAsync(poolId, Block(
            (PsrpMessageType.SessionCapability, Guid.Empty, SessionCapability.Default),
            (PsrpMessageType.InitRunspacePool, Guid.Empty, new InitRunspacePool(1, 1, PsHostInfo.None))), default);
        await UntilAsync(m => m.Type == PsrpMessageType.RunspacePoolState);

        var command = new CreatePipeline([[new PsCommand("Start-Sleep 100", IsScript: true)]]);
        var creating = transport.CreatePipelineAsync(id, Block((PsrpMessageType.CreatePipeline, id, command)), default);
        await Task.WhenAll(creating, transport.SignalAsync(id, default)).WaitAsync(RealPowerShell.Limit);
        var state = await UntilAsync(m => m.Type == PsrpMessageType.PipelineState);
        Assert.Equal(PsPipelineState.Stopped, PipelineStateMessage.Read(state.ReadValue()).State);

        byte[] Block(params (PsrpMessageType Type, Guid Pipeline, IPsrpBody Body)[] messages) => Assert.Single(fragmenter.Fragment(
            [.. messages.Select(m => PsrpMessage.Create(PsrpDestination.Server, m.Type, poolId, m.Pipeline, m.Body.ToValue()))]));

        async Task<PsrpMessage> UntilAsync(Func<PsrpMessage, bool> isIt)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while (true)
            {
                var block = await transport.ReceiveAsync(limit.Token);
                if (new Defragmenter().Add(block!.Value.Data).FirstOrDefault(isIt) is { } message)
                {
                    return message;
                }
            }
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Pipelines_run_at_the_same_time(string executable)
    {
        await using var pool = await OpenAsync(executable, new() { MaxRunspaces = 4 });
        Assert.Equal(4, await pool.GetAvailableRunspacesAsync());

        // Each waits for all the others.
        var name = $"ironposh-{Guid.NewGuid()}";
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => pool.InvokeAsync(
            PsPipeline.Script("""
                param($Name, $I)
                [IO.File]::WriteAllText("$([IO.Path]::GetTempPath())/$Name.$I", '')
                while (@([IO.Directory]::GetFiles([IO.Path]::GetTempPath(), "$Name.*")).Count -lt 4) { Start-Sleep -Milliseconds 20 }
                $I
                """).AddParameter("Name", name).AddParameter("I", i)))).WaitAsync(RealPowerShell.Limit);
        await pool.InvokeAsync(
            PsPipeline.Script("param($Name) Remove-Item \"$([IO.Path]::GetTempPath())/$Name.*\"").AddParameter("Name", name));

        Assert.Equal([0, 1, 2, 3], results.Select(r => r.EnsureNoErrors().Output[0].AsInt32()));
        Assert.True(await pool.SetMaxRunspacesAsync(2));
        Assert.Equal(2, await pool.GetAvailableRunspacesAsync());
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task The_only_runspace_is_reset(string executable)
    {
        await using var pool = await OpenAsync(executable);
        await pool.InvokeAsync("$y = 5");
        Assert.Equal(5, (await pool.InvokeAsync("$y")).Output[0].AsInt32());
        Assert.True(await pool.ResetRunspaceStateAsync());
        Assert.True((await pool.InvokeAsync("$y")).Output[0].IsNull);
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Large_scripts_and_outputs_are_cut_into_fragments(string executable)
    {
        await using var pool = await OpenAsync(executable);
        var text = string.Concat(Enumerable.Range(0, 40_000).Select(i => i + " "));

        var result = await pool.InvokeAsync(
            PsPipeline.Script($"param($a) # {text}\n$a.Length; $a; 1..2000").AddParameter("a", text));

        Assert.Equal(text.Length, result.EnsureNoErrors().Output[0].AsInt32());
        Assert.Equal(text, result.Output[1].AsString());
        Assert.Equal(2002, result.Output.Count);
    }

    private sealed class Host : PsHost
    {
        public List<string> Written { get; } = [];

        public int? ExitCode { get; private set; }

        public override string Name => "Test host";

        public override void Write(string text, ConsoleColor? foreground, ConsoleColor? background) =>
            Written.Add($"{foreground}:{text}");

        public override void SetShouldExit(int exitCode) => ExitCode = exitCode;

        public override ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) => new("a line");

        public override ValueTask<PsSecureString> ReadLineAsSecureStringAsync(CancellationToken cancellationToken) =>
            new(PsSecureString.From("a secret"));

        public override ValueTask<PsCredential?> PromptForCredentialAsync(
            string caption, string message, string userName, string targetName, CancellationToken cancellationToken) =>
            new(new PsCredential("someone", PsSecureString.From(message)));

        public override ValueTask<int> PromptForChoiceAsync(
            string caption, string message, IReadOnlyList<PsChoice> choices, int defaultChoice,
            CancellationToken cancellationToken) => new(choices.Count - 1);

        public override ValueTask<IReadOnlyDictionary<string, PsValue>> PromptAsync(
            string caption, string message, IReadOnlyList<PsPromptField> fields, CancellationToken cancellationToken) =>
            new(fields.ToDictionary(f => f.Name, f => (PsValue)$"{f.Name} of {f.TypeName}"));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Host_answers(string executable)
    {
        var host = new Host();
        await using var pool = await OpenAsync(executable, new() { Host = host });

        var result = await pool.InvokeAsync("""
            Write-Host 'hello' -ForegroundColor Green
            Read-Host
            [Net.NetworkCredential]::new('', (Read-Host -AsSecureString)).Password
            $c = $Host.UI.PromptForCredential('caption', 'the password', 'user', 'target')
            $c.UserName; $c.GetNetworkCredential().Password
            $Host.UI.PromptForChoice('caption', 'message', @('&Yes', '&No', '&All'), 0)
            & { param([Parameter(Mandatory)][string]$Path) $Path }
            $Host.UI.RawUI.BufferSize.Width
            """);

        Assert.Equal(
            ["a line", "a secret", "someone", "the password", "2", "Path of System.String", "120"],
            result.EnsureNoErrors().Output.Select(v => v.ToString()));
        Assert.Contains("Green:hello\n", host.Written);

        // What it does not have is an exception for the script.
        var caught = await pool.InvokeAsync("try { $Host.UI.RawUI.ReadKey() } catch { \"$_\" }");
        Assert.Contains("ReadKey", caught.Output[0].AsString());
    }

    private sealed class SilentHost : PsHost;

    private sealed class Screen : PsHost
    {
        public List<string> Calls { get; } = [];

        public override void ClearScreen() => Calls.Add("clear");

        public override void SetWindowTitle(string title) => Calls.Add($"title {title}");

        public override void SetForegroundColor(ConsoleColor color) => Calls.Add($"foreground {color}");

        public override void SetBackgroundColor(ConsoleColor color) => Calls.Add($"background {color}");

        public override void SetCursorPosition(PsCoordinates position) => Calls.Add($"cursor {position.X},{position.Y}");

        public override void FlushInput() => Calls.Add("flush");

        public override ValueTask<PsKeyInfo> ReadKeyAsync(PsReadKeyOptions options, CancellationToken cancellationToken)
        {
            Calls.Add($"key {options}");
            return new(PsKeyInfo.From(new ConsoleKeyInfo('Q', ConsoleKey.Q, shift: true, alt: false, control: true)));
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Screen_is_changed(string executable)
    {
        var host = new Screen();
        await using var pool = await OpenAsync(executable, new() { Host = host });
        var result = await pool.InvokeAsync("""
            $ui = $Host.UI.RawUI
            if (!$env:TERM) { $env:TERM = 'xterm' } # On Unix, Clear-Host runs a program that fails without it.
            Clear-Host
            $ui.WindowTitle = 'x'
            $ui.ForegroundColor, $ui.BackgroundColor = 'Red', 'Blue'
            $ui.CursorPosition = @{ X = 3; Y = 4 }
            $ui.FlushInputBuffer()
            $key = $ui.ReadKey('NoEcho,IncludeKeyDown')
            "$($key.VirtualKeyCode) $($key.Character) $($key.ControlKeyState) $($key.KeyDown)"
            "$($ui.WindowTitle) $($ui.ForegroundColor) $($ui.CursorPosition)"
            $line = [System.Management.Automation.Host.Rectangle]::new(0, 0, 9, 0)
            $ui.SetBufferContents($line, [System.Management.Automation.Host.BufferCell]::new(' ', 'Red', 'Blue', 'Complete'))
            """);
        Assert.Equal(["81 Q LeftCtrlPressed, ShiftPressed True", "x Red 3,4"], result.EnsureNoErrors().Output.Select(o => o.AsString()));

        // Where Clear-Host is that of Unix, it writes to the terminal of the server.
        Assert.Equal(
            [.. OperatingSystem.IsWindows() ? ["cursor 0,0", "clear"] : Array.Empty<string>(),
                "title x", "foreground Red", "background Blue", "cursor 3,4", "flush", "key NoEcho, IncludeKeyDown"],
            host.Calls);
    }

    /// <summary>As with <c>Enter-PSSession</c>, but without a server.</summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Scripts_enter_other_sessions_when_allowed(bool isAllowed)
    {
        await using var other = await RunspacePool.OpenAsync(Start("pwsh"));
        await using var pool = await RunspacePool.OpenAsync(
            Start("pwsh"),
            new() { Host = new SilentHost(), CanEnterSessions = isAllowed, ApplicationArguments = Arguments() });
        var here = (await pool.InvokeAsync("$PID; $PSSenderInfo.ApplicationArguments['a']")).EnsureNoErrors().Output;
        Assert.Equal(1, here[1].AsInt32());
        var there = (await other.InvokeAsync("$PID")).Output[0].AsInt32();
        var entered = await pool.InvokeAsync($"Enter-PSHostProcess -Id {there}");
        var now = (await pool.InvokeAsync("$PID")).EnsureNoErrors().Output[0].AsInt32();
        if (!isAllowed)
        {
            Assert.Contains("debugger", Assert.Single(entered.Errors).Message, StringComparison.Ordinal);
            Assert.Equal(here[0].AsInt32(), now);
            return;
        }

        entered.EnsureNoErrors();
        Assert.Equal(there, now);
        await WinRmLiveTests.ExitAsync(pool, "Exit-PSHostProcess");
        Assert.Equal(here[0].AsInt32(), (await pool.InvokeAsync("$PID")).EnsureNoErrors().Output[0].AsInt32());

        static PsDictionary Arguments()
        {
            var arguments = PsDictionary.PrimitiveDictionary();
            arguments.Set("a", 1);
            return arguments;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task End_of_the_process_is_noticed(string executable)
    {
        await using var pool = await OpenAsync(executable);

        var lost = await Assert.ThrowsAsync<RunspacePoolException>(() => pool.InvokeAsync("[Environment]::Exit(3)"));
        Assert.IsAssignableFrom<IOException>(lost.InnerException);
        Assert.Contains("code 3", lost.Message);
        Assert.False(pool.IsOpen);
        await pool.Closed;
        await Assert.ThrowsAsync<RunspacePoolException>(() => pool.InvokeAsync("1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Process_ends_with_the_pool(string executable)
    {
        await using var pool = await OpenAsync(executable);
        var id = (int)(await pool.InvokeAsync("$PID")).Output[0].AsInt32()!;
        await pool.CloseAsync();
        await pool.CloseAsync();
        await pool.DisposeAsync();
        Assert.Throws<ArgumentException>(() => System.Diagnostics.Process.GetProcessById(id));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.InvokeAsync("1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Closing_ends_the_pipelines(string executable)
    {
        await using var pool = await OpenAsync(executable, new() { MaxRunspaces = 3 });
        const string Endless = "'x'; while ($true) { Start-Sleep 1 }";
        var first = await pool.StartAsync(Endless);
        await using (var records = first.ReadAllAsync().GetAsyncEnumerator())
        {
            Assert.True(await records.MoveNextAsync().AsTask().WaitAsync(RealPowerShell.Limit));
        }

        // More than there are runspaces, so that some have not started.
        RunningPipeline[] running = [first, .. await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => pool.StartAsync(Endless)))];

        await pool.CloseAsync().WaitAsync(RealPowerShell.Limit);

        Assert.All(running, r => Assert.True(r.Completion.IsFaulted));
        await Assert.ThrowsAsync<RunspacePoolException>(() => pool.StartAsync("1"));
        await Task.WhenAll(running.Select(r => r.DisposeAsync().AsTask()));
    }

    [SkippableTheory]
    [MemberData(nameof(Executables))]
    public async Task Environment_and_the_second_program_are_used(string executable)
    {
        LocalPowerShell? transport = null;
        try
        {
            transport = LocalPowerShell.Start(new()
            {
                Executables = ["no-such-program", executable],
                Environment = new Dictionary<string, string?> { ["PSExecutionPolicyPreference"] = "Bypass" },
                WorkingDirectory = Path.GetTempPath(),
            });
        }
        catch (Win32Exception)
        {
            Skip.If(true, $"there is no {executable}");
        }

        await using var pool = await RunspacePool.OpenAsync(transport!);
        var output = (await pool.InvokeAsync("Get-ExecutionPolicy; [Environment]::CurrentDirectory")).Output;
        Assert.Equal(OperatingSystem.IsWindows() ? "Bypass" : "Unrestricted", output[0].ToString());
        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.GetTempPath()), Path.TrimEndingDirectorySeparator(output[1].ToString()!));
    }

    [Fact]
    public async Task What_another_program_says_is_in_the_error()
    {
        var transport = LocalPowerShell.Start(new() { Executables = ["dotnet"] });
        var failed = await Assert.ThrowsAsync<RunspacePoolException>(() => RunspacePool.OpenAsync(transport));
        Assert.IsAssignableFrom<Exception>(failed.InnerException);
        Assert.Matches("not a packet|dotnet|-NoLogo", failed.Message);
    }

    [Fact]
    public void Program_that_does_not_exist_is_an_error() =>
        Assert.Throws<Win32Exception>(() => LocalPowerShell.Start(new() { Executables = ["no-such-program"] }));

    /// <summary>
    /// The process has the rights of this one. Windows gives a user whom the thread may only identify no process, and does not
    /// let them use its pipes either.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task Works_while_the_caller_impersonates(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        var user = await RunAsync().WaitAsync(RealPowerShell.Limit);
        Assert.Equal(WindowsUser.Current.User, user);
        Assert.Equal(user, await ImpersonationTests.As(kind, flows)(RunAsync).WaitAsync(RealPowerShell.Limit));

        // A program that only writes an error, which has to arrive as well.
        var error = Assert.IsType<string>(await FailAsync().WaitAsync(RealPowerShell.Limit));
        Assert.DoesNotContain("the process ended", error, StringComparison.Ordinal);
        Assert.Equal(error, await ImpersonationTests.As(kind, flows)(FailAsync).WaitAsync(RealPowerShell.Limit));

        static async Task<object?> RunAsync()
        {
            var transport = LocalPowerShell.Start(new() { Executables = [LocalPowerShellOptions.WindowsPowerShell] });
            await using var pool = await RunspacePool.OpenAsync(transport);
            var result = await pool.InvokeAsync(PsPipeline.Script("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"));
            return result.EnsureNoErrors().Output[0].AsString();
        }

        static async Task<object?> FailAsync() => (await Assert.ThrowsAsync<RunspacePoolException>(
            () => RunspacePool.OpenAsync(LocalPowerShell.Start(new() { Executables = ["where.exe"] })))).Message;
    }
}
