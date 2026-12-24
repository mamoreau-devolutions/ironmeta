using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh;

/// <summary>
/// Reaches servers through a program of this machine, whose standard input and output are the connection, as the
/// <c>ProxyCommand</c> of OpenSSH: give it as <see cref="SshClientOptions.StreamConnector"/>. In the arguments, <c>%host</c>
/// or <c>%h</c> is the server, <c>%port</c> or <c>%p</c> its port, and <c>%%</c> a percent sign.
/// </summary>
/// <remarks>
/// If the program ends before the server says anything, the error has its exit code and what it wrote. It is stopped, a
/// moment after its input ends, when the connection is closed.
/// </remarks>
[UnsupportedOSPlatform("ios")]
[UnsupportedOSPlatform("tvos")]
public sealed class CommandConnector : IStreamConnector
{
    private static readonly TimeSpan s_ending = TimeSpan.FromSeconds(2);

    private readonly string _fileName;
    private readonly IReadOnlyList<string> _arguments;
    private readonly string? _command;

    /// <summary>Runs a program without a shell: its arguments reach it as they are.</summary>
    public CommandConnector(string fileName, params string[] arguments)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        ArgumentNullException.ThrowIfNull(arguments);
        (_fileName, _arguments) = (fileName, arguments);
    }

    private CommandConnector(string command)
    {
        _command = command;
        (_fileName, _arguments) = OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "cmd.exe"), [])
            : ("/bin/sh", (IReadOnlyList<string>)[]);
    }

    /// <summary>
    /// Runs a line of the system's shell, <c>/bin/sh</c> or <c>cmd.exe</c>. The names of servers can then only have letters,
    /// digits and <c>.:_-</c>, as others could be commands.
    /// </summary>
    public static CommandConnector FromShell(string command)
    {
        ArgumentException.ThrowIfNullOrEmpty(command);
        return new(command);
    }

    /// <inheritdoc/>
    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        cancellationToken.ThrowIfCancellationRequested();
        if (host.StartsWith('-') || host.Any(char.IsControl)
            || (_command is not null && !host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or ':' or '_' or '-')))
        {
            throw new ArgumentException("The name of the server has characters that could be a command.", nameof(host));
        }

        var start = new ProcessStartInfo(_fileName)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        if (_command is null)
        {
            foreach (var argument in _arguments)
            {
                start.ArgumentList.Add(Expand(argument, host, port));
            }
        }
        else if (OperatingSystem.IsWindows())
        {
            start.Arguments = $"/d /s /c \"{Expand(_command, host, port)}\"";
        }
        else
        {
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(Expand(_command, host, port));
        }

        try
        {
            return new(new ConnectedStream(CommandStream.Create(Process.Start(start)!)));
        }
        catch (Win32Exception e)
        {
            throw new SshException(SshError.Unreachable, $"cannot run the proxy command: {e.Message}", e);
        }
    }

    private static string Expand(string text, string host, int port)
    {
        var result = new StringBuilder();
        for (var rest = text; rest.Length > 0;)
        {
            var (value, length) = rest switch
            {
                _ when rest.StartsWith("%host", StringComparison.Ordinal) => (host, 5),
                _ when rest.StartsWith("%port", StringComparison.Ordinal) => (port.ToString(CultureInfo.InvariantCulture), 5),
                ['%', 'h', ..] => (host, 2),
                ['%', 'p', ..] => (port.ToString(CultureInfo.InvariantCulture), 2),
                ['%', '%', ..] => ("%", 2),
                _ => (rest[..1], 1),
            };
            result.Append(value);
            rest = rest[length..];
        }

        return result.ToString();
    }

    private sealed class CommandStream : AnsweringStream
    {
        private const int MaxError = 1024;

        private readonly Process _process;
        private bool _isDisposed;

        private CommandStream(Process process, Pipes pipes, Func<string, CancellationToken, ValueTask<string>> explain)
            : base(pipes, explain) => _process = process;

        public static CommandStream Create(Process process)
        {
            var errors = ReadErrorsAsync(process.StandardError);
            return new CommandStream(process, new Pipes(process), async (text, cancellationToken) =>
            {
                using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                ending.CancelAfter(s_ending);
                try
                {
                    await process.WaitForExitAsync(ending.Token).ConfigureAwait(false);
                    var said = $"{text} {Printable(await errors.WaitAsync(ending.Token).ConfigureAwait(false))}".Trim();
                    return $"the proxy command ended with code {process.ExitCode}{(said.Length == 0 ? "" : $": {said}")}";
                }
                catch (Exception e) when (e is OperationCanceledException or InvalidOperationException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return "the proxy command closed its output";
                }
            });
        }

        /// <summary>Reads all of it, so that the program never waits, and keeps the beginning.</summary>
        private static async Task<string> ReadErrorsAsync(StreamReader reader)
        {
            var kept = new StringBuilder();
            var buffer = new char[1024];
            try
            {
                while (await reader.ReadAsync(buffer).ConfigureAwait(false) is var count and > 0)
                {
                    kept.Append(buffer, 0, Math.Min(count, MaxError - kept.Length));
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
            {
                // The program is gone.
            }

            return kept.ToString().Trim();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_isDisposed)
            {
                _isDisposed = true;
                _ = Task.Run(EndAsync);
            }
        }

        /// <summary>Lets the program pass the last words on, then stops it with those it started.</summary>
        private async Task EndAsync()
        {
            using (_process)
            {
                try
                {
                    _process.StandardInput.Close();
                    using var ending = new CancellationTokenSource(s_ending);
                    await _process.WaitForExitAsync(ending.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is OperationCanceledException or IOException)
                {
                    try
                    {
                        _process.Kill(entireProcessTree: true);
                    }
                    catch (Exception failure) when (failure is Win32Exception or InvalidOperationException or AggregateException)
                    {
                        // It ended by itself in the meantime.
                    }
                }
            }
        }
    }

    /// <summary>The two pipes of a program as one stream.</summary>
    private sealed class Pipes(Process process) : Stream
    {
        private readonly Stream _output = process.StandardOutput.BaseStream;
        private readonly Stream _input = process.StandardInput.BaseStream;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _output.ReadAsync(buffer, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => _output.Read(buffer, offset, count);

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _input.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            await _input.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count)
        {
            _input.Write(buffer, offset, count);
            _input.Flush();
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => _input.FlushAsync(cancellationToken);

        public override void Flush() => _input.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
