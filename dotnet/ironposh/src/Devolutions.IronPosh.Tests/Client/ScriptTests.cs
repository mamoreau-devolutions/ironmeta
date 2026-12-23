using System.ComponentModel;
using System.Diagnostics;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Live;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Client;

/// <summary>
/// Scripts as people write them, which nobody has seen before they run: against the PowerShell of this computer, and
/// against a server when <c>IRONPOSH_TEST_SERVER</c> and what belongs to it are set.
/// </summary>
[Collection(RealPowerShell.Collection)]
public class ScriptTests
{
    private const string Server = "a server", ServerOneConnection = "a server, one connection";

    private static readonly TimeSpan s_limit = RealPowerShell.Limit;

    public static TheoryData<string> Places => OperatingSystem.IsWindows()
        ? new() { LocalPowerShellOptions.PowerShell, LocalPowerShellOptions.WindowsPowerShell, Server, ServerOneConnection }
        : new() { LocalPowerShellOptions.PowerShell, Server, ServerOneConnection };

    private static async Task<RunspacePool> OpenAsync(string place)
    {
        IPsrpTransport? transport = null;
        if (place is Server or ServerOneConnection)
        {
            transport = new WinRmShellTransport(new() { Connection = WinRmLiveTests.Connection(place == Server ? 5 : 1) });
        }
        else
        {
            try
            {
                transport = LocalPowerShell.Start(new() { Executables = [place] });
            }
            catch (Win32Exception)
            {
                Skip.If(true, $"there is no {place}");
            }
        }

        return await RunspacePool.OpenAsync(transport!, new() { MaxRunspaces = 3 }).WaitAsync(s_limit);
    }

    private static Task<PipelineResult> RunAsync(RunspacePool pool, string script, params (string Name, object? Value)[] parameters)
    {
        var pipeline = PsPipeline.Script(script);
        foreach (var (name, value) in parameters)
        {
            pipeline.AddParameter(name, value);
        }

        return pool.InvokeAsync(pipeline).WaitAsync(s_limit);
    }

    /// <summary>Text that would run, or break a script, if it were put into one.</summary>
    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Parameters_are_not_script(string place)
    {
        await using var pool = await OpenAsync(place);
        string[] texts =
        [
            "'; throw 'ran'; '", "$(throw 'ran')", "\"; $global:Ran = 1; \"", "`$x`n", "a\r\nb\n", "\u2018\u2019\u201c\u201d", "@'\n'@", "<Obj/>&amp;]]>",
            "--%", "-Force", "_x000A_", "\0\u0007\u001b[31m", "\ud83d\ude00 \u05d0\u0301", " ", "", "$null", "%TEMP%", "*[a-z]?", "|&;<>#",
        ];
        var result = (await RunAsync(
            pool,
            """
            [CmdletBinding()]
            param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Texts, [hashtable] $Table, [switch] $On, [switch] $Off, $Nothing, [int] $Number = 5)
            $Texts
            $Texts | ForEach-Object { $_.Length }
            $Table['a key']; $Table.list.Count; [bool] $On; [bool] $Off; $null -eq $Nothing; $Number
            $global:Ran
            """,
            ("Texts", texts),
            ("Table", new Dictionary<string, object?> { ["a key"] = texts[0], ["list"] = new object?[] { 1, null, "x" } }),
            ("On", true), ("Nothing", null))).EnsureNoErrors().Output;
        Assert.Equal(texts, result.Take(texts.Length).Select(v => v.AsString()));
        Assert.Equal(texts.Select(t => (int?)t.Length), result.Skip(texts.Length).Take(texts.Length).Select(v => v.AsInt32()));
        Assert.Equal([texts[0], "3", "True", "False", "True", "5", ""], result.Skip(2 * texts.Length).Select(v => v.ToString()));

        // The name of a parameter is not script either, and one that the script lacks is an error.
        var wrong = await Assert.ThrowsAsync<PipelineFailedException>(
            () => RunAsync(pool, "[CmdletBinding()] param($A) 'ran'", ("A; throw 'ran'", 1)));
        Assert.Contains("NamedParameterNotFound", wrong.ErrorRecord!.FullyQualifiedErrorId, StringComparison.Ordinal);
        var missing = await RunAsync(pool, "param($A) \"$A|$($args.Count)\"", ("B", 1));
        Assert.Equal("|2", missing.Output[0].AsString());
    }

    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Errors_say_what_and_where(string place)
    {
        await using var pool = await OpenAsync(place);

        // Those that a script goes on after.
        var result = await RunAsync(
            pool,
            """
            Get-Item '/no such file'
            Write-Error -Message 'own' -Category LimitsExceeded -ErrorId 'Own.Id' -TargetObject 42 -RecommendedAction 'do less'
            try { [int]::Parse('x') } catch { "caught $($_.Exception.InnerException.GetType().Name)" }
            1 / $null
            'end'
            """);
        Assert.Equal(["caught FormatException", "end"], result.Output.Select(o => o.ToString()));
        Assert.Equal(3, result.Errors.Count);
        Assert.Equal(PsErrorCategory.ObjectNotFound, result.Errors[0].Category);
        Assert.Equal(1, result.Errors[0].InvocationInfo?.ScriptLineNumber);
        Assert.Equal(("own", PsErrorCategory.LimitsExceeded, 42), (result.Errors[1].Message, result.Errors[1].Category, result.Errors[1].TargetObject!.AsInt32()));
        Assert.Equal("do less", result.Errors[1].RecommendedAction);
        Assert.StartsWith("Own.Id", result.Errors[1].FullyQualifiedErrorId);
        Assert.Equal("RuntimeException", result.Errors[2].FullyQualifiedErrorId);
        Assert.Contains("line 4", result.Errors[2].ScriptStackTrace);

        // Those that end it. What was written before arrives.
        foreach (var (script, id) in new[]
        {
            ("'before'; throw 'own'", "own"), ("'before'; throw [InvalidOperationException] 'typed'", "typed"),
            ("$ErrorActionPreference = 'Stop'; 'before'; Get-Item '/no such file'", "PathNotFound"),
            ("'before'; Get-Item '/no such file' -ErrorAction Stop", "PathNotFound"), ("'before'; No-SuchCommand -ErrorAction Stop", ""),
        })
        {
            await using var running = await pool.StartAsync(script);
            var before = new List<PipelineRecord>();
            var failed = await Assert.ThrowsAsync<PipelineFailedException>(async () =>
            {
                await foreach (var record in running.ReadAllAsync())
                {
                    before.Add(record);
                }
            }).WaitAsync(s_limit);
            Assert.Contains(before.OfType<OutputRecord>(), o => o.Value.AsString() == "before");
            Assert.Contains(id, failed.ErrorRecord!.FullyQualifiedErrorId, StringComparison.Ordinal);
            Assert.Equal(PsPipelineState.Failed, running.State);
        }

        var syntax = await Assert.ThrowsAsync<PipelineFailedException>(() => RunAsync(pool, "'before'\nif ("));
        Assert.Contains("ParseException", syntax.ErrorRecord!.CategoryReason + syntax.ErrorRecord.ExceptionType);

        // A script that leaves early has not failed, and the runspace goes on.
        Assert.Equal(["1"], (await RunAsync(pool, "1; return; 2")).Output.Select(o => o.ToString()));
        Assert.Equal(["1"], (await RunAsync(pool, "1; exit 3; 2")).Output.Select(o => o.ToString()));
        Assert.Equal("next", (await RunAsync(pool, "'next'")).Output[0].AsString());
    }

    /// <summary>Programs, whose errors are text and whose failure is a number.</summary>
    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Programs_run(string place)
    {
        await using var pool = await OpenAsync(place);
        var result = await RunAsync(
            pool,
            """
            param([string] $Text)
            if ($env:OS -eq 'Windows_NT') { cmd.exe /d /c 'echo out& echo bad 1>&2& exit 7' } else { sh -c 'echo out; echo bad 1>&2; exit 7' }
            $LASTEXITCODE
            if ($env:OS -eq 'Windows_NT') { $Text | sort.exe } else { $Text | sort }
            """,
            ("Text", "b\r\na"));
        Assert.Equal("out", result.Output[0].AsString());
        Assert.Equal(7, result.Output[1].AsInt32());
        Assert.Contains("a", result.Output.Skip(2).Select(o => o.AsString()?.Trim()));
        Assert.Contains("bad", result.Errors[0].Message);
    }

    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Streams_keep_their_order(string place)
    {
        await using var pool = await OpenAsync(place);
        await using var running = await pool.StartAsync(
            """
            $VerbosePreference = $DebugPreference = 'Continue'
            foreach ($i in 1..50) {
                "o$i"; Write-Warning "w$i"; Write-Verbose "v$i"; Write-Debug "d$i"; Write-Information "i$i" -Tags t, u
                Write-Error "e$i"; Write-Progress -Activity "p$i" -PercentComplete $i -Id 3
            }
            Write-Host 'one' -ForegroundColor Red -NoNewline
            """);
        var seen = new List<string>();
        var progress = 0;
        await foreach (var record in running.ReadAllAsync())
        {
            switch (record)
            {
                case ProgressRecord p:
                    progress = Math.Max(progress, p.Progress.PercentComplete);
                    break;
                case InformationRecord { Information.IsFromHost: true } i:
                    Assert.Equal((ConsoleColor.Red, true, "one"), (i.Information.ForegroundColor, i.Information.NoNewLine, i.Information.ToString()));
                    break;
                case InformationRecord i:
                    Assert.Equal(["t", "u"], i.Information.Tags);
                    seen.Add(i.Information.ToString());
                    break;
                default:
                    seen.Add(record switch
                    {
                        OutputRecord o => o.Value.ToString()!,
                        WarningRecord w => w.Warning.Message,
                        VerboseRecord v => v.Verbose.Message,
                        DebugRecord d => d.Debug.Message,
                        ErrorRecord e => e.Error.Message,
                        _ => "?",
                    });
                    break;
            }
        }

        // PowerShell sends each stream in order, but the streams not in that of each other.
        Assert.Equal(300, seen.Count);
        Assert.All(seen.GroupBy(s => s[0]), g => Assert.Equal(Enumerable.Range(1, 50).Select(i => $"{g.Key}{i}"), g));
        Assert.InRange(progress, 1, 50);
    }

    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Output_is_large(string place)
    {
        await using var pool = await OpenAsync(place);

        var many = await RunAsync(pool, "foreach ($i in 1..20000) { [pscustomobject]@{ Id = $i; Text = \"line $i\" } }");
        Assert.Equal(20_000, many.Output.Count);
        Assert.Equal((20_000, "line 20000"), (many.Output[^1]["Id"]!.AsInt32(), many.Output[^1]["Text"]!.AsString()));

        var one = await RunAsync(pool, "'x' * 8MB; , [byte[]]::new(1MB)");
        Assert.Equal(8 << 20, one.Output[0].AsString()!.Length);
        Assert.Equal(1 << 20, ((byte[])one.Output[1].ToClrValue()!).Length);

        // A reader that is slower than the script, while others go on.
        await using var slow = await pool.StartAsync("foreach ($i in 1..3000) { \"$i \" + 'y' * 2000 }");
        var read = 0;
        await foreach (var record in slow.ReadAllAsync())
        {
            if (record is OutputRecord && ++read % 1000 == 0)
            {
                Assert.Equal("ok", (await RunAsync(pool, "'ok'")).Output[0].AsString());
            }
        }

        Assert.Equal(3000, read);
    }

    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Canceled_scripts_clean_up(string place)
    {
        await using var pool = await OpenAsync(place);

        List<string> bodies =
        [
            "Start-Sleep 600", "while ($true) { $i++ }", "while ($true) { 'more ' * 100 }", "$input | ForEach-Object { $_ }",
            "1..5 | ForEach-Object { try { Start-Sleep 600 } catch { 'caught' } }",
        ];

        // Windows PowerShell takes up to a minute to stop a program, whoever asks.
        if (pool.ServerVersion!.Major > 5)
        {
            bodies.Add("if ($env:OS -eq 'Windows_NT') { ping.exe -n 600 127.0.0.1 } else { sleep 600 }");
        }

        foreach (var body in bodies)
        {
            using var cancellation = new CancellationTokenSource();
            var name = $"Cleaned{Guid.NewGuid():N}";
            var file = (await RunAsync(pool, "param($Name) Join-Path ([IO.Path]::GetTempPath()) $Name", ("Name", name))).Output[0].AsString()!;
            var pipeline = PsPipeline.Script($"param($File) 'started'; try {{ {body} }} finally {{ [IO.File]::WriteAllText($File, 'x') }}").AddParameter("File", file);
            await using var running = await pool.StartAsync(pipeline, hasInput: true);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            {
                var started = false;
                await foreach (var record in running.ReadAllAsync(cancellation.Token))
                {
                    if (!started)
                    {
                        started = true;
                        cancellation.CancelAfter(300);
                    }
                }
            }).WaitAsync(s_limit);
            var watch = Stopwatch.StartNew();
            await running.StopAsync().WaitAsync(s_limit);
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(30));
            Assert.Equal(PsPipelineState.Stopped, running.State);
            var cleaned = await RunAsync(pool, "param($File) Test-Path $File; Remove-Item $File", ("File", file));
            Assert.True(cleaned.EnsureNoErrors().Output[0].AsBoolean(), body);
        }

        // Every runspace is free again.
        var free = await Task.WhenAll(Enumerable.Range(0, 3).Select(i => RunAsync(pool, "Start-Sleep -Milliseconds 300; [runspace]::DefaultRunspace.Id")));
        Assert.All(free, r => Assert.Single(r.EnsureNoErrors().Output));
    }

    /// <summary>What scripts return besides the usual: whatever it is, it arrives, and the session goes on.</summary>
    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Unusual_objects_arrive(string place)
    {
        await using var pool = await OpenAsync(place);
        var output = (await RunAsync(
            pool,
            """
            class Thing { [string] $Name = 'n'; [Thing] $Next; hidden [int] $Secret = 1; [string] ToString() { return "thing $($this.Name)" } }
            $a = [Thing]::new(); $a.Next = $a; $a
            $table = @{}; $table.self = $table; $table
            $deep = 'bottom'; foreach ($i in 1..30) { $deep = @{ next = $deep } }; $deep
            { param($x) $x + 1 }
            , @(1, @(2, @(3)))
            [ordered] @{ z = 1; a = 2 }
            [pscustomobject] @{ 'a name with spaces' = 1; 'über' = 3 } | Select-Object 'a name with spaces', 'über'
            Get-Date '2024-02-29T01:02:03.0000004'
            [DateTimeOffset]::new(2024, 2, 29, 1, 2, 3, [TimeSpan]::FromHours(2))
            [bigint]::Pow(2, 100)
            [double]::PositiveInfinity
            [regex] 'a+'
            [ConsoleColor]::Red; [IO.FileAttributes] 'Hidden, System'
            [System.Collections.Generic.List[int]] (1, 2)
            [System.Collections.Generic.Queue[string]]::new([string[]] ('q', 'r'))
            [Tuple]::Create(1, 'two')
            [string]; [Management.Automation.PSCustomObject]
            1 | Add-Member -NotePropertyName Extra -NotePropertyValue 'e' -PassThru
            'text' | Add-Member -NotePropertyName Extra -NotePropertyValue 'e' -PassThru
            [xml] '<a><b c="d"/></a>'
            [char] 0xD800
            $null
            """)).EnsureNoErrors().Output;
        Assert.Equal("thing n", output[0].ToString());
        Assert.Equal("n", output[0]["Name"]!.AsString());
        Assert.Equal(" param($x) $x + 1 ", output[3].ToString());
        var red = output.Single(o => o.ToString() == "Red");
        Assert.Equal(12, red.AsInt32());
        Assert.Equal(["e", "e"], output.Where(o => o["Extra"] is not null).Select(o => o["Extra"]!.AsString()));
        Assert.Equal(["z", "a"], ((PsDictionary)output[5]).Select(e => e.Key.ToString()));
        Assert.Equal(4, ((DateTime)output[7].ToClrValue()!).Ticks % 10_000_000);
        Assert.True(output[^1].IsNull);
        Assert.Equal("next", (await RunAsync(pool, "'next'")).Output[0].AsString());
    }

    [SkippableTheory]
    [MemberData(nameof(Places))]
    public async Task Sessions_keep_what_scripts_leave(string place)
    {
        await using var pool = await RunspacePoolOfOneAsync(place);
        await RunAsync(pool, "$x = 1; function Get-It { 'it' }; $global:g = 2; Set-Location ([IO.Path]::GetTempPath()); $env:IRONPOSH_X = 'env'");
        var kept = (await RunAsync(pool, "$x; Get-It; $g; $env:IRONPOSH_X; Remove-Item Env:IRONPOSH_X")).EnsureNoErrors().Output;
        Assert.Equal(["1", "it", "2", "env"], kept.Select(o => o.ToString()));

        // In a scope of its own, a script leaves nothing.
        await pool.InvokeAsync(new PsPipeline().AddScript("$own = 1", useLocalScope: true));
        Assert.True((await RunAsync(pool, "$own")).Output is [] or [{ IsNull: true }]);

        // Jobs and sessions within, and a module from a text.
        var inner = (await RunAsync(
            pool,
            """
            Start-Job { param($n) $n * 2 } -ArgumentList 21 | Wait-Job | Receive-Job
            New-Module { function Get-Own { 'own' } } | Import-Module; Get-Own
            & { param($a) $a } 5
            Invoke-Expression '6'
            """)).EnsureNoErrors().Output;
        Assert.Equal(["42", "own", "5", "6"], inner.Select(o => o.ToString()));

        static async Task<RunspacePool> RunspacePoolOfOneAsync(string place)
        {
            var pool = await OpenAsync(place);
            Assert.True(await pool.SetMaxRunspacesAsync(1));
            return pool;
        }
    }
}
