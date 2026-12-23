using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Cli;

/// <summary>A proxy that keeps a log, refuses, and records.</summary>
internal sealed partial class Tool
{
    private async Task<int> RunProxyAsync(Arguments args, CancellationToken cancellationToken)
    {
        var password = Variable("IRONSSH_PROXY_PASSWORD") is { Length: > 0 } set
            ? set
            : throw new ToolException("the clients log in with $IRONSSH_PROXY_PASSWORD: it is not set");
        var login = await PrepareLoginAsync(args, cancellationToken);
        if (args.RecordDirectory is not null)
        {
            Directory.CreateDirectory(args.RecordDirectory);
        }

        using var hostKey = args.HostKeyFile is { } file
            ? ReadKey(file, isRequired: true)!
            : UserKey.Generate(NativeAlgorithms.Ed25519);
        var policy = ProxyPolicy.AllowAll with { Sftp = new SftpPolicy { IsReadOnly = args.IsReadOnly } };
        if (args.RefusesForwardings)
        {
            policy = policy with
            {
                AgentForwarding = false,
                X11Forwarding = false,
                LocalForwarding = Allow.Nothing,
                RemoteForwarding = Allow.Nothing,
                SocketForwarding = Allow.Nothing,
            };
        }

        var proxy = new SshProxy(new ServerConfig(hostKey)
        {
            Algorithms = NativeAlgorithms.Default,
            AuthMethods = ["password"],
            SoftwareVersion = "ironssh_proxy",
        });
        using var listener = new TcpListener(await ResolveAsync(args.Listen, cancellationToken));
        listener.Start();
        await ReportAsync($"listening on {listener.LocalEndpoint}, host key {hostKey.Fingerprint}");
        var connections = new List<Task>();
        try
        {
            for (var number = 1; ; number++)
            {
                var client = await PortForward.AcceptAsync(listener.AcceptSocketAsync, cancellationToken);
                connections.RemoveAll(connection => connection.IsCompleted);
                connections.Add(ServeAsync(client, number));
            }
        }
        finally
        {
            await Task.WhenAll(connections);
        }

        async Task ServeAsync(Socket client, int number)
        {
            await Task.Yield();
            using (client)
            {
                using var filter = new LoggingFilter(this, args, login, password, number);
                try
                {
                    // These fail too when the client left already.
                    Log(number, $"connection from {client.RemoteEndPoint}");
                    client.NoDelay = true;
                    await using var stream = new NetworkStream(client);
                    await proxy.ServeAsync(stream, new PolicyFilter(policy, filter), cancellationToken);
                    Log(number, "ended");
                }
                catch (Exception e) when (e is IOException or WireFormatException or SocketException or TimeoutException
                    or OperationCanceledException or UnauthorizedAccessException)
                {
                    Log(number, $"ended: {e.Message}");
                }
            }
        }
    }

    private void Log(int connection, string message)
    {
        var line = Encoding.UTF8.GetBytes($"[{connection}] {Printable(message)}\n");
        lock (ErrorOutput)
        {
            ErrorOutput.Write(line);
        }
    }

    /// <summary>What a client does goes to the log, without the data, and never a password.</summary>
    private sealed class LoggingFilter(Tool tool, Arguments args, Login login, string password, int number)
        : ProxyFilter, IDisposable
    {
        private readonly Dictionary<ChannelId, (AsciicastRecorder Recorder, FileStream File)> _recorders = [];

        public override async ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            var isAccepted = attempt is AuthAttempt.Password { Value: var given } && CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(given)), SHA256.HashData(Encoding.UTF8.GetBytes(password)));
            Log($"login as {userName}: {(isAccepted ? "accepted" : "refused")}");
            if (!isAccepted)
            {
                return null;
            }

            try
            {
                var stream = (await login.Options.StreamConnector.ConnectAsync(login.Host, login.Port, cancellationToken)).Stream;
                return new ProxyUpstream(stream, WithKnownKeysOnly(login.Options.Config))
                {
                    Agent = login.Options.Agent,
                    Kerberos = login.Options.Kerberos is { } kerberos ? kerberos.CreateContext : null,
                };
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                Log($"cannot reach the server: {e.Message}");
                return null;
            }
        }

        /// <summary>Nobody is asked about a host key.</summary>
        private static ClientConfig WithKnownKeysOnly(ClientConfig config) => config.HostKeyPolicy is HostKeyPolicy.Ask ask
            ? config with { HostKeyPolicy = new HostKeyPolicy.Known(ask.KnownHosts, ask.Host, ask.Port) }
            : config;

        public override void OnUpstreamLoginFailed(string reason) => Log($"the login to the server failed: {reason}");

        public override void OnUpstreamLoggedIn(bool isDelegated)
        {
            if (args.Delegates && !isDelegated)
            {
                Log(NotDelegated);
            }
        }

        public override bool AllowChannel(ChannelType type)
        {
            Log(type switch
            {
                ChannelType.DirectTcpip t => $"channel {type.Name} to {t.Host}:{t.Port}",
                ChannelType.DirectStreamlocal t => $"channel {type.Name} to {t.SocketPath}",
                _ => $"channel {type.Name}",
            });
            return true;
        }

        public override void OnChannelOpened(ChannelId channel, ChannelType type)
        {
            if (args.RecordDirectory is not { } directory || type is not ChannelType.Session)
            {
                return;
            }

            var path = Path.Combine(directory, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{number}-{channel}.cast");
            var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
            _recorders.Add(channel, (new AsciicastRecorder(file), file));
        }

        public override bool AllowChannelRequest(ChannelId channel, ChannelRequestKind request)
        {
            var isAllowed = args.Deny is not { } deny
                || request is not ChannelRequestKind.Exec { Command: var command }
                || !command.Contains(deny, StringComparison.Ordinal);
            var what = request switch
            {
                ChannelRequestKind.Exec r => $"exec {r.Command}",
                ChannelRequestKind.Subsystem r => $"subsystem {r.SubsystemId}",
                _ => $"request {request.Name}",
            };
            Log(isAllowed ? what : $"refused: {what}");
            if (isAllowed && _recorders.TryGetValue(channel, out var recording))
            {
                recording.Recorder.AddRequest(request);
            }

            return isAllowed;
        }

        public override bool AllowGlobalRequest(GlobalRequestKind request)
        {
            Log(request switch
            {
                GlobalRequestKind.TcpipForward r => $"global request {request.Name} on {r.Address}:{r.Port}",
                GlobalRequestKind.StreamlocalForward r => $"global request {request.Name} on {r.SocketPath}",
                _ => $"global request {request.Name}",
            });
            return true;
        }

        public override void OnData(ChannelId channel, ProxyDirection direction, bool isStandardError, ReadOnlySpan<byte> data)
        {
            if (_recorders.TryGetValue(channel, out var recording))
            {
                recording.Recorder.AddData(direction, isStandardError, data);
            }
        }

        public override void OnChannelExit(ChannelId channel, ChannelRequestKind exit) => Log(exit switch
        {
            ChannelRequestKind.ExitStatus e => $"exit status {e.Status}",
            ChannelRequestKind.ExitSignal e => $"ended by the signal {e.SignalId}",
            _ => exit.Name,
        });

        public override bool AllowSftpRequest(ChannelId channel, uint id, SftpRequest request)
        {
            if (Describe(request) is { } what)
            {
                Log(what);
            }

            return true;
        }

        public override void OnChannelClosed(ChannelId channel)
        {
            if (_recorders.Remove(channel, out var recording))
            {
                Finish(recording);
            }
        }

        public override void OnPolicyRefused(string what) => Log($"refused: {what}");

        public void Dispose()
        {
            foreach (var recording in _recorders.Values)
            {
                Finish(recording);
            }
        }

        private void Finish((AsciicastRecorder Recorder, FileStream File) recording)
        {
            using (recording.File)
            {
                recording.Recorder.Dispose();
            }

            Log($"recorded {recording.File.Name}");
        }

        /// <summary>What concerns files as a whole; null for the many requests in between.</summary>
        private static string? Describe(SftpRequest request) => request switch
        {
            SftpRequest.Open r => $"sftp open {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Opendir r => $"sftp list {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Remove r => $"sftp remove {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Mkdir r => $"sftp mkdir {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Rmdir r => $"sftp rmdir {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Rename r => $"sftp rename {SftpPath.ToDisplay(r.From)} {SftpPath.ToDisplay(r.To)}",
            SftpRequest.Symlink r => $"sftp symlink {SftpPath.ToDisplay(r.Link)} -> {SftpPath.ToDisplay(r.Target)}",
            SftpRequest.Setstat r => $"sftp setstat {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Extended r when r.Name is SftpExtensions.PosixRename or SftpExtensions.Hardlink => $"sftp {r.Name}",
            _ => null,
        };

        private void Log(string message) => tool.Log(number, message);
    }
}
