using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronPosh;

/// <summary>How to start a <see cref="LocalPowerShell"/>.</summary>
public sealed record LocalPowerShellOptions
{
    /// <summary>
    /// The programs to try, in order, by name or path; the first that starts is used. By default PowerShell 7 and then, on
    /// Windows, Windows PowerShell.
    /// </summary>
    public IReadOnlyList<string> Executables { get; init; } =
        OperatingSystem.IsWindows() ? [PowerShell, WindowsPowerShell] : [PowerShell];

    /// <summary>The program of PowerShell 6 and later.</summary>
    public const string PowerShell = "pwsh";

    /// <summary>The program of Windows PowerShell 5.</summary>
    public const string WindowsPowerShell = "powershell";

    public string? WorkingDirectory { get; init; }

    /// <summary>Variables to add to the environment of the process, or to remove from it when null.</summary>
    /// <remarks>
    /// PowerShell ignores most arguments in server mode, <c>-ExecutionPolicy</c> and <c>-ConfigurationName</c> among them.
    /// The variable <c>PSExecutionPolicyPreference</c> sets the execution policy.
    /// </remarks>
    public IReadOnlyDictionary<string, string?>? Environment { get; init; }
}

/// <summary>The transport to a PowerShell process of its own on this computer, in server mode (<c>pwsh -s</c>).</summary>
/// <remarks>
/// The process has the rights of this one, also when the caller impersonates another Windows user. It runs without the
/// profile and without a window, and ends when this is disposed of. It is not possible on iOS and Android.
/// </remarks>
public sealed class LocalPowerShell : OutOfProcessTransport
{
    private const int MaxErrorLength = 4096;

    private readonly Process _process;
    private readonly StringBuilder _errors = new();

    private LocalPowerShell(Process process)
        : base(process.StandardOutput.BaseStream, new ProcessUserStream(process.StandardInput.BaseStream))
    {
        _process = process;
        process.ErrorDataReceived += (_, e) =>
        {
            lock (_errors)
            {
                if (e.Data is not null && _errors.Length < MaxErrorLength)
                {
                    _errors.AppendLine(e.Data);
                }
            }
        };
        process.BeginErrorReadLine();
    }

    /// <summary>The number of the process.</summary>
    public int ProcessId => _process.Id;

    /// <exception cref="Win32Exception">None of the programs could be started.</exception>
    public static LocalPowerShell Start(LocalPowerShellOptions? options = null)
    {
        options ??= new LocalPowerShellOptions();
        for (var i = 0; ; i++)
        {
            var process = new Process { StartInfo = StartInfo(options.Executables[i], options) };
            try
            {
                // A process is always of the user of this one. A user whom the caller impersonates may not be allowed to
                // start any.
                using (ProcessUser.Enter())
                {
                    process.Start();
                }

                return new LocalPowerShell(process);
            }
            catch (Win32Exception) when (i + 1 < options.Executables.Count)
            {
                process.Dispose();
            }
            catch
            {
                process.Dispose();
                throw;
            }
        }
    }

    private static ProcessStartInfo StartInfo(string executable, LocalPowerShellOptions options)
    {
        var result = new ProcessStartInfo(executable, ["-NoLogo", "-NoProfile", "-s"])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
            UseShellExecute = false,
            WorkingDirectory = options.WorkingDirectory ?? "",
        };
        foreach (var (name, value) in options.Environment ?? new Dictionary<string, string?>())
        {
            result.Environment[name] = value;
        }

        return result;
    }

    /// <summary>The first of what the process wrote to its error stream.</summary>
    internal string Errors
    {
        get
        {
            lock (_errors)
            {
                return _errors.ToString();
            }
        }
    }

    protected override async ValueTask<string?> DescribeEndAsync()
    {
        // The end of its output comes before the end of the process, and both before the last of its errors.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await _process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }

        lock (_errors)
        {
            return _errors.Length > 0
                ? _errors.ToString().Trim()
                : $"the process ended with code {_process.ExitCode}";
        }
    }

    protected override async ValueTask DisposeCoreAsync()
    {
        // It ends by itself after it was closed. One that does not, or that was not closed, is of no use to anyone.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            _process.StandardInput.Close();
            await _process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or IOException)
        {
            _process.Kill(entireProcessTree: true);
            await _process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
        }

        _process.Dispose();
    }
}
