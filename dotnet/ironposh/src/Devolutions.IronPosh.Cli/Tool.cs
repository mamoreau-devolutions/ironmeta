using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronPosh.Cli;

/// <summary>The commands of <c>ironposh</c>.</summary>
internal sealed class Tool
{
    private const int Failure = 1;
    private const int WrongUsage = 2;

    /// <summary>What shells give for a program that Ctrl+C ended.</summary>
    private const int Interrupted = 130;

    /// <summary>What a script asks is read from here.</summary>
    public required TextReader Input { get; init; }

    /// <summary>For the output of scripts, and what they write to the host.</summary>
    public required TextWriter Output { get; init; }

    /// <summary>For the other streams, and for what goes wrong.</summary>
    public required TextWriter Error { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>Runs a command line.</summary>
    /// <returns>
    /// The exit code: that of the script's <c>exit</c>, 1 when it failed or wrote errors, 2 for a wrong command line.
    /// </returns>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        Arguments arguments;
        try
        {
            arguments = Arguments.Parse(args, Variable);
        }
        catch (UsageException e)
        {
            await Error.WriteAsync(e.Message.Length == 0 ? Arguments.Usage : $"ironposh: {e.Message}\n\n{Arguments.Usage}");
            return WrongUsage;
        }

        try
        {
            var script = arguments.Command == "file"
                ? await File.ReadAllTextAsync(arguments.Script, cancellationToken)
                : arguments.Script;
            var host = new Host(this);
            await using var pool = await RunspacePool.OpenAsync(
                arguments.Transport(), new() { Host = host, CallHostInOrder = true }, cancellationToken);
            if (arguments.Command == "shell")
            {
                return await RunShellAsync(pool, host, arguments, cancellationToken);
            }

            var pipeline = PsPipeline.Script(script).AddParameters(arguments.Parameters);
            var isGood = await RunAsync(pool, pipeline, arguments, cancellationToken);
            return host.ExitCode ?? (isGood ? 0 : Failure);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Interrupted;
        }
        catch (Exception e) when (e is PowerShellException or WinRmException or IOException or SocketException
            or TimeoutException or AuthenticationException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            await Error.WriteLineAsync($"ironposh: {e.Message}");
            return Failure;
        }
    }

    private async Task<int> RunShellAsync(
        RunspacePool pool, Host host, Arguments arguments, CancellationToken cancellationToken)
    {
        while (host.ExitCode is null)
        {
            await Output.WriteAsync("> ");
            await Output.FlushAsync(cancellationToken);
            if (await Input.ReadLineAsync(cancellationToken) is not { } line)
            {
                break;
            }

            if (line.Trim().Length > 0)
            {
                // The variables of one line are there for the next: the scope is that of the session.
                await RunAsync(pool, new PsPipeline().AddScript(line, useLocalScope: false), arguments, cancellationToken);
            }
        }

        return host.ExitCode ?? 0;
    }

    /// <summary>Runs a pipeline and prints all that comes.</summary>
    /// <returns>Whether there were no errors.</returns>
    private async Task<bool> RunAsync(
        RunspacePool pool, PsPipeline pipeline, Arguments arguments, CancellationToken cancellationToken)
    {
        if (!arguments.IsRaw)
        {
            pipeline.AddCommand("Out-String").AddSwitch("Stream");
        }

        var isGood = true;
        try
        {
            await using var running = await pool.StartAsync(pipeline, cancellationToken: cancellationToken);
            await foreach (var record in running.ReadAllAsync(cancellationToken))
            {
                switch (record)
                {
                    case OutputRecord output:
                        await Output.WriteLineAsync(output.Value.ToString());
                        await Output.FlushAsync(cancellationToken);
                        break;
                    case ErrorRecord error:
                        isGood = false;
                        await Error.WriteLineAsync(error.Error.Format());
                        break;
                    case WarningRecord warning:
                        await Error.WriteLineAsync($"WARNING: {warning.Warning.Message}");
                        break;
                    case VerboseRecord verbose:
                        await Error.WriteLineAsync($"VERBOSE: {verbose.Verbose.Message}");
                        break;
                    case DebugRecord debug:
                        await Error.WriteLineAsync($"DEBUG: {debug.Debug.Message}");
                        break;

                    // Write-Host writes to the host as well.
                    case InformationRecord { Information.IsFromHost: false } information:
                        await Error.WriteLineAsync($"INFO: {information.Information}");
                        break;
                }
            }
        }
        catch (PipelineFailedException e)
        {
            isGood = false;
            await Error.WriteLineAsync(e.ErrorRecord?.Format() ?? e.Message);
        }

        return isGood;
    }

    /// <summary>The console, for the scripts that write to it and ask.</summary>
    private sealed class Host(Tool tool) : PsHost
    {
        /// <summary>What the script gave to <c>exit</c>.</summary>
        public int? ExitCode { get; private set; }

        public override string Name => "ironposh";

        public override void SetShouldExit(int exitCode) => ExitCode = exitCode;

        public override void Write(string text, ConsoleColor? foreground, ConsoleColor? background)
        {
            tool.Output.Write(text);
            tool.Output.Flush();
        }

        public override void WriteErrorLine(string text) => tool.Error.WriteLine(text);

        /// <summary>Whether a window shows the output, and not a file.</summary>
        private bool HasScreen => tool.Output == System.Console.Out && !System.Console.IsOutputRedirected;

        private bool HasKeyboard => tool.Input == System.Console.In && !System.Console.IsInputRedirected;

        public override void ClearScreen()
        {
            if (HasScreen)
            {
                System.Console.Clear();
            }
        }

        public override void SetWindowTitle(string title)
        {
            if (HasScreen)
            {
                System.Console.Title = title;
            }
        }

        public override async ValueTask<PsKeyInfo> ReadKeyAsync(PsReadKeyOptions options, CancellationToken cancellationToken)
        {
            if (!HasKeyboard)
            {
                var one = new char[1];
                return await tool.Input.ReadAsync(one, cancellationToken) == 1
                    ? new PsKeyInfo(0, one[0])
                    : throw new NotSupportedException("the input has ended");
            }

            // Ctrl+C has to end this too.
            while (!System.Console.KeyAvailable)
            {
                await Task.Delay(20, cancellationToken);
            }

            return PsKeyInfo.From(System.Console.ReadKey(intercept: options.HasFlag(PsReadKeyOptions.NoEcho)));
        }

        public override void FlushInput()
        {
            while (HasKeyboard && System.Console.KeyAvailable)
            {
                System.Console.ReadKey(intercept: true);
            }
        }

        public override async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) =>
            await tool.Input.ReadLineAsync(cancellationToken)
            ?? throw new NotSupportedException("the input has ended");

        public override async ValueTask<PsSecureString> ReadLineAsSecureStringAsync(CancellationToken cancellationToken) =>
            PsSecureString.From(HasKeyboard
                ? ReadHidden()
                : await ReadLineAsync(cancellationToken));

        public override async ValueTask<IReadOnlyDictionary<string, PsValue>> PromptAsync(
            string caption, string message, IReadOnlyList<PsPromptField> fields, CancellationToken cancellationToken)
        {
            foreach (var line in new[] { caption, message }.Where(l => l.Length > 0))
            {
                WriteLine(line, null, null);
            }

            var answers = new Dictionary<string, PsValue>();
            foreach (var field in fields)
            {
                Write($"{field.Name}: ", null, null);
                answers[field.Name] = field.TypeName == "System.Security.SecureString"
                    ? await ReadLineAsSecureStringAsync(cancellationToken)
                    : await ReadLineAsync(cancellationToken);
            }

            return answers;
        }

        public override async ValueTask<int> PromptForChoiceAsync(
            string caption, string message, IReadOnlyList<PsChoice> choices, int defaultChoice,
            CancellationToken cancellationToken)
        {
            foreach (var line in new[] { caption, message }.Where(l => l.Length > 0))
            {
                WriteLine(line, null, null);
            }

            while (true)
            {
                Write(string.Join("  ", choices.Select(c => $"[{Key(c)}] {c.Label.Replace("&", "")}")) + ": ", null, null);
                var answer = (await ReadLineAsync(cancellationToken)).Trim();
                if (answer.Length == 0 && defaultChoice >= 0)
                {
                    return defaultChoice;
                }

                for (var i = 0; i < choices.Count; i++)
                {
                    if (answer.Equals(Key(choices[i]), StringComparison.OrdinalIgnoreCase)
                        || answer.Equals(choices[i].Label.Replace("&", ""), StringComparison.OrdinalIgnoreCase))
                    {
                        return i;
                    }
                }
            }

            static string Key(PsChoice choice) => choice.Label.IndexOf('&') is >= 0 and var index && index + 1 < choice.Label.Length
                ? choice.Label[index + 1].ToString().ToUpperInvariant()
                : choice.Label;
        }

        private string ReadHidden()
        {
            var text = new System.Text.StringBuilder();
            while (true)
            {
                var key = System.Console.ReadKey(intercept: true);
                switch (key.Key)
                {
                    case ConsoleKey.Enter:
                        WriteLine("", null, null);
                        return text.ToString();
                    case ConsoleKey.Backspace when text.Length > 0:
                        text.Length--;
                        break;
                    default:
                        if (!char.IsControl(key.KeyChar))
                        {
                            text.Append(key.KeyChar);
                        }

                        break;
                }
            }
        }
    }
}
