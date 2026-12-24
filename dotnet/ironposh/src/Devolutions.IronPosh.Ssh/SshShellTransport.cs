using System.Text;
using Devolutions.IronSsh;

namespace Devolutions.IronPosh.Ssh;

/// <summary>The transport to the PowerShell of an SSH server, over a channel of an <see cref="SshClient"/>.</summary>
/// <example>
/// <code>
/// var options = new SshClientOptions(credentials, new HostKeyPolicy.Known(knownHosts, "server.example.com", 22));
/// await using var pool = await RunspacePool.OpenAsync(new SshShellTransport("server.example.com", 22, options));
/// </code>
/// </example>
/// <remarks>
/// When opening the pool fails, the <see cref="SshException"/> that tells why, such as a refused host key or login, is the inner
/// exception.
/// </remarks>
public sealed class SshShellTransport : OutOfProcessTransport
{
    private const int MaxErrorLength = 4096;

    /// <summary>How long the last errors and the exit status may take, once PowerShell has ended its output.</summary>
    private static readonly TimeSpan EndLimit = TimeSpan.FromSeconds(5);

    private readonly Func<CancellationToken, Task<SshClient>> _connect;
    private readonly bool _ownsClient;
    private readonly SshShellOptions _options;
    private readonly MemoryStream _errors = new();
    private SshClient? _client;
    private SshChannel? _channel;
    private Task _readingErrors = Task.CompletedTask;

    /// <summary>
    /// Connects when the session is opened, and disconnects with it. The time to open the session includes what the callbacks of
    /// the options take to ask the user: an application that lets the user think connects itself, and gives the client.
    /// </summary>
    public SshShellTransport(string host, int port, SshClientOptions options, SshShellOptions? shell = null)
        : this(token => SshClient.ConnectAsync(host, port, options, token), shell)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        ArgumentNullException.ThrowIfNull(options);
    }

    /// <summary>The same, over a connection that the application opens in its own way.</summary>
    /// <param name="connect">Connects and logs in. The client is disposed of with the session.</param>
    /// <param name="shell">How to start PowerShell.</param>
    public SshShellTransport(Func<CancellationToken, Task<SshClient>> connect, SshShellOptions? shell = null)
        : this(connect, ownsClient: true, shell)
    {
    }

    /// <summary>
    /// Over a client that is connected already, which goes on after the session: it may have several, and other channels.
    /// </summary>
    public SshShellTransport(SshClient client, SshShellOptions? shell = null)
        : this(_ => Task.FromResult(client), ownsClient: false, shell) => ArgumentNullException.ThrowIfNull(client);

    private SshShellTransport(Func<CancellationToken, Task<SshClient>> connect, bool ownsClient, SshShellOptions? shell)
    {
        ArgumentNullException.ThrowIfNull(connect);
        (_connect, _ownsClient, _options) = (connect, ownsClient, shell ?? new SshShellOptions());
    }

    protected override async Task<(Stream Input, Stream Output)> ConnectAsync(CancellationToken cancellationToken)
    {
        _client = await _connect(cancellationToken).ConfigureAwait(false);
        _channel = await (_options.Command is { } command
            ? _client.StartAsync(command, cancellationToken)
            : _client.StartSubsystemAsync(_options.Subsystem, cancellationToken)).ConfigureAwait(false);
        _readingErrors = ReadErrorsAsync(_channel.StandardError);
        return (_channel.StandardOutput, _channel.StandardInput);
    }

    /// <summary>Keeps the first of it, and reads all: the server would wait with the output otherwise.</summary>
    private async Task ReadErrorsAsync(Stream errors)
    {
        await Task.Yield();
        var buffer = new byte[4096];
        try
        {
            while (await errors.ReadAsync(buffer).ConfigureAwait(false) is > 0 and var count)
            {
                lock (_errors)
                {
                    _errors.Write(buffer, 0, Math.Min(count, MaxErrorLength - (int)_errors.Length));
                }
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // Whoever reads the output is told.
        }
    }

    protected override async ValueTask<string?> DescribeEndAsync()
    {
        using var limit = new CancellationTokenSource(EndLimit);
        SshExit? exit = null;
        try
        {
            exit = await _channel!.WaitForExitAsync(limit.Token).ConfigureAwait(false);
            await _readingErrors.WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or IOException or ObjectDisposedException)
        {
            // What there is has to do.
        }

        lock (_errors)
        {
            var text = Encoding.UTF8.GetString(_errors.GetBuffer(), 0, (int)_errors.Length).Trim();
            return text.Length > 0 ? text
                : exit?.Signal is { } signal ? $"the program was ended by the signal {signal}"
                : exit?.Status is { } status ? $"the program ended with code {status}"
                : null;
        }
    }

    protected override async ValueTask DisposeCoreAsync()
    {
        // This ends the program, on most servers.
        _channel?.Dispose();
        if (_ownsClient && _client is not null)
        {
            await _client.DisposeAsync().ConfigureAwait(false);
        }

        await _readingErrors.ConfigureAwait(false);
    }
}
