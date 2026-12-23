using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Devolutions.IronSsh.Tests.Client;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

/// <summary>
/// A proxy between a client and a server in memory, whose filter keeps a journal. It takes <c>alice</c> with
/// <c>proxy-pass</c>, <see cref="AliceKey"/> or a certificate of <see cref="Authority"/>, and logs in as <c>user</c>.
/// </summary>
internal sealed class ProxyFixture
{
    /// <summary>Its connections to a remote forwarding are refused.</summary>
    public const string RefusedOriginator = "192.0.2.1";

    public static readonly UserKey Authority = UserKey.Generate(NativeAlgorithms.Ed25519);

    public ConcurrentQueue<string> Journal { get; } = [];

    public ConcurrentQueue<string> Recordings { get; } = [];

    public long ToServer;

    public long ToClient;

    public ServerConfig Config { get; init; } = new(ClientFixture.HostKey)
    {
        Algorithms = NativeAlgorithms.Default,
        KeyboardInteractive = [new Prompt("Proxy password: ", false)],
    };

    /// <summary>The server behind, a new one for each login. Null refuses.</summary>
    public Func<ProxyUpstream?> Upstream { get; init; } = () => Inject(ClientFixture.Serve());

    public byte[]? AliceKey { get; init; }

    public ProxyPolicy? Policy { get; init; }

    public TimeSpan GraceTime { get; init; } = TimeSpan.FromSeconds(120);

    public TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>How the proxy ended.</summary>
    public Task Ended { get; private set; } = Task.CompletedTask;

    /// <summary>The login that the proxy makes, which the client knows nothing of.</summary>
    public static ProxyUpstream Inject(Stream stream, ClientConfig? config = null) =>
        new(stream, config ?? ClientFixture.Options().Config);

    public static SshClientOptions Alice(string password = "proxy-pass", params AuthMethodKind[] methods) => new(
        ClientFixture.Options().Config with
        {
            Credentials = new ClientCredentials("alice") { Password = password },
            AuthMethods = methods.Length == 0 ? [AuthMethodKind.Password] : methods,
        });

    public static SshClientOptions Alice(UserKey key) => new(ClientFixture.Options().Config with
    {
        Credentials = new ClientCredentials("alice") { PrivateKeys = [key] },
        AuthMethods = [AuthMethodKind.PublicKey],
    });

    /// <summary>The client's end of a connection to the proxy.</summary>
    public Stream Serve(Func<Stream, Stream>? wrap = null, int capacity = 256 * 1024)
    {
        var (client, stream) = DuplexStream.Create(capacity);
        ProxyFilter filter = new Filter(this);
        filter = Policy is null ? filter : new PolicyFilter(Policy, filter);
        var proxy = new SshProxy(Config) { LoginGraceTime = GraceTime, Clock = Clock };
        Ended = Task.Run(() => proxy.ServeAsync(wrap?.Invoke(stream) ?? stream, filter));
        return client;
    }

    public Task<SshClient> ConnectAsync(SshClientOptions? options = null) =>
        SshClient.ConnectAsync(Serve(), options ?? Alice()).WaitAsync(ClientFixture.Limit);

    /// <summary>Waits for lines of the journal that start like this.</summary>
    public async Task ExpectAsync(string start, int count = 1)
    {
        for (var i = 0; i < 10_000 && Count(start) < count; i++)
        {
            await Task.Delay(10);
        }

        Assert.True(Count(start) == count, $"{count} of `{start}` in:\n{string.Join('\n', Journal)}");
    }

    public int Count(string start) => Journal.Count(line => line.StartsWith(start, StringComparison.Ordinal));

    private sealed class Filter(ProxyFixture fixture) : ProxyFilter
    {
        private readonly Dictionary<ChannelId, (AsciicastRecorder Recorder, MemoryStream Output)> _recorders = [];

        public override ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            var method = attempt switch
            {
                AuthAttempt.Password { Value: "proxy-pass" } => "password",
                AuthAttempt.KeyboardInteractive { Answers: ["proxy-pass"] } => "keyboard-interactive",
                AuthAttempt.PublicKey key when IsAlice(key.Key) => "publickey",
                _ => null,
            };
            if (userName != "alice" || method is null)
            {
                return ValueTask.FromResult<ProxyUpstream?>(null);
            }

            Add($"login {method}");
            return ValueTask.FromResult(fixture.Upstream());
        }

        public override void OnUpstreamLoginFailed(string reason) => Add($"upstream {reason}");

        public override bool AllowChannel(ChannelType type) =>
            Judge(
                type is not (ChannelType.DirectTcpip { Host: "blocked" }
                    or ChannelType.ForwardedTcpip { OriginatorAddress: RefusedOriginator }),
                $"channel {type}");

        public override void OnChannelOpened(ChannelId channel, ChannelType type)
        {
            Add($"opened {type.Name}");
            var output = new MemoryStream();
            _recorders.Add(channel, (new AsciicastRecorder(output), output));
        }

        public override bool AllowChannelRequest(ChannelId channel, ChannelRequestKind request)
        {
            _recorders[channel].Recorder.AddRequest(request);
            return Judge(
                request is not (ChannelRequestKind.Exec { Command: "forbidden" } or ChannelRequestKind.Subsystem { SubsystemId: "nope" }),
                $"{request.Name} {request}");
        }

        public override bool AllowGlobalRequest(GlobalRequestKind request) =>
            Judge(request is not GlobalRequestKind.TcpipForward { Port: 7777 }, $"global {request}");

        public override void OnData(ChannelId channel, ProxyDirection direction, bool isStandardError, ReadOnlySpan<byte> data)
        {
            Interlocked.Add(
                ref direction == ProxyDirection.ToServer ? ref fixture.ToServer : ref fixture.ToClient, data.Length);
            _recorders[channel].Recorder.AddData(direction, isStandardError, data);
        }

        public override void OnChannelExit(ChannelId channel, ChannelRequestKind exit) => Add($"exit {exit}");

        public override bool AllowSftpRequest(ChannelId channel, uint id, SftpRequest request) => Judge(
            request is not SftpRequest.Remove { Path: var path } || !path.StartsWith("/protected", StringComparison.Ordinal),
            $"sftp {request}");

        public override void OnSftpResponse(ChannelId channel, uint id, SftpResponse response) => Add("answer");

        public override void OnChannelClosed(ChannelId channel)
        {
            _recorders.Remove(channel, out var recording);
            recording.Recorder.Dispose();
            fixture.Recordings.Enqueue(Encoding.UTF8.GetString(recording.Output.ToArray()));
            Add("closed");
        }

        public override void OnPolicyRefused(string what) => Add($"policy {what}");

        private bool IsAlice(byte[] key) => fixture.AliceKey?.AsSpan().SequenceEqual(key) == true
            || UserCertificates.Check(
                key, "alice", [Authority.PublicKeyBlob], [], DateTimeOffset.UtcNow, out _, NativeAlgorithms.Default)
            == UserCertificateError.None;

        private bool Judge(bool allowed, string what)
        {
            Add((allowed ? "" : "refused ") + what);
            return allowed;
        }

        private void Add(string line) => fixture.Journal.Enqueue(line);
    }
}
