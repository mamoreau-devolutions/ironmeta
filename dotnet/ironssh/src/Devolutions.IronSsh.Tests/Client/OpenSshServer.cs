using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// OpenSSH's server, whose path is in <c>IRONSSH_TEST_SSHD</c>, as the user who runs the tests: on a port of 127.0.0.1, with
/// its configuration and keys in a temporary folder of its own. It ends with the test.
/// </summary>
internal sealed class OpenSshServer : IDisposable
{
    private readonly DirectoryInfo _directory;
    private readonly Process _process;
    private readonly StringBuilder _log = new();

    private OpenSshServer(DirectoryInfo directory, Process process, int port, UserKey hostKey, UserKey userKey)
    {
        (_directory, _process, Port, HostKey, UserKey) = (directory, process, port, hostKey, userKey);
        process.ErrorDataReceived += (_, line) =>
        {
            lock (_log)
            {
                _log.AppendLine(line.Data);
            }
        };
        process.BeginErrorReadLine();
    }

    public static string Program => Live.Require("IRONSSH_TEST_SSHD");

    public static string User => Environment.UserName;

    public int Port { get; }

    public UserKey HostKey { get; }

    /// <summary>The key of the only line of its <c>authorized_keys</c>.</summary>
    public UserKey UserKey { get; }

    /// <summary>What it said so far, for the messages of failed tests.</summary>
    public string Log
    {
        get
        {
            lock (_log)
            {
                return _log.ToString();
            }
        }
    }

    public string GetPath(string name) => Path.Combine(_directory.FullName, name);

    /// <param name="settings">
    /// More lines of <c>sshd_config</c>. <c>{0}</c> is the folder, and the first line for a keyword wins, as OpenSSH has it.
    /// </param>
    /// <param name="files">Files to write into the folder first, readable by this user only.</param>
    public static async Task<OpenSshServer> StartAsync(string settings = "", params (string Name, string Text)[] files)
    {
        var program = Program;
        var directory = Directory.CreateTempSubdirectory("ironssh-sshd-");
        var hostKey = UserKey.Generate(NativeAlgorithms.Ed25519);
        var userKey = UserKey.Generate(NativeAlgorithms.Ed25519);
        try
        {
            foreach (var (name, text) in files.Append(("host", hostKey.ExportOpenSsh())).Append(("authorized", userKey.AuthorizedKeyLine + "\n")))
            {
                Save(Path.Combine(directory.FullName, name), text);
            }

            for (var attempt = 1; ; attempt++)
            {
                // Somebody else may take the port meanwhile.
                var probe = new TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                var port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                Save(Path.Combine(directory.FullName, "config"), $"""
                    ListenAddress 127.0.0.1:{port}
                    {settings.Replace("{0}", directory.FullName)}
                    HostKey {directory.FullName}/host
                    AuthorizedKeysFile {directory.FullName}/authorized
                    PidFile none
                    UsePAM no
                    StrictModes no
                    PermitUserRC no
                    PasswordAuthentication no
                    KbdInteractiveAuthentication no
                    PrintLastLog no
                    PrintMotd no
                    MaxStartups 100
                    LogLevel VERBOSE
                    Subsystem sftp internal-sftp

                    """);
                var process = Process.Start(new ProcessStartInfo(
                    program, ["-D", "-e", "-f", Path.Combine(directory.FullName, "config")])
                {
                    RedirectStandardError = true,
                })!;
                var server = new OpenSshServer(directory, process, port, hostKey, userKey);
                if (await server.IsListeningAsync())
                {
                    return server;
                }

                server.Stop();
                if (attempt == 3)
                {
                    throw new InvalidOperationException($"sshd does not start: {server.Log}");
                }
            }
        }
        catch
        {
            directory.Delete(true);
            throw;
        }
    }

    public static void Save(string path, string text)
    {
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private async Task<bool> IsListeningAsync()
    {
        for (var i = 0; i < 200 && !_process.HasExited; i++)
        {
            if (Log.Contains("Server listening", StringComparison.Ordinal))
            {
                return true;
            }

            await Task.Delay(25);
        }

        return false;
    }

    /// <summary>A login with <see cref="UserKey"/>, or with the given keys, that trusts <see cref="HostKey"/> only.</summary>
    public ClientConfig Config(params UserKey[] keys) => new(
        new ClientCredentials(User) { PrivateKeys = keys.Length == 0 ? [UserKey] : keys },
        new HostKeyPolicy.Fingerprints([HostKey.Fingerprint]))
    {
        Algorithms = NativeAlgorithms.Default,
        AuthMethods = [AuthMethodKind.PublicKey],
    };

    public Task<SshClient> ConnectAsync(ClientConfig? config = null) => ConnectAsync(new SshClientOptions(config ?? Config()));

    public async Task<SshClient> ConnectAsync(SshClientOptions options)
    {
        try
        {
            return await SshClient.ConnectAsync("127.0.0.1", Port, options);
        }
        catch (SshException e) when (e.Error is not (SshError.AuthenticationFailed or SshError.HostKeyRejected))
        {
            throw new InvalidOperationException($"{e.Message}\n{Log}", e);
        }
    }

    private void Stop()
    {
        if (!_process.HasExited)
        {
            // With the processes of its connections.
            _process.Kill(entireProcessTree: true);
            _process.WaitForExit();
        }

        _process.Dispose();
    }

    public void Dispose()
    {
        Stop();
        HostKey.Dispose();
        UserKey.Dispose();
        _directory.Delete(true);
    }
}
