using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>A share of a test server.</summary>
internal sealed record ShareSetup(string Name)
{
    /// <summary>Its directory, created in that of the fixture; that of the fixture itself by default.</summary>
    public string Subdirectory { get; init; } = "";

    public bool Encrypt { get; init; }

    public bool ReadOnly { get; init; }

    public bool Compress { get; init; }

    public bool ContinuouslyAvailable { get; init; }

    public bool DfsRoot { get; init; }

    public IReadOnlyList<(string Path, string[] Targets)> Links { get; init; } = [];
}

/// <summary>The settings of a test server.</summary>
internal sealed record ServerSetup
{
    public Dialect Minimum { get; init; } = Dialect.Smb202;

    public Dialect Maximum { get; init; } = Dialect.Smb311;

    public bool RequireSigning { get; init; }

    public bool EncryptSessions { get; init; }

    public bool AllowAnonymous { get; init; }

    public bool UnknownUsersAreGuests { get; init; }

    public bool LargeMtu { get; init; } = true;

    public uint MaxCredits { get; init; } = 512;

    public bool Leasing { get; init; } = true;

    public bool Multichannel { get; init; } = true;

    public bool Compression { get; init; } = true;

    public IReadOnlyList<Cipher> Ciphers { get; init; } = [];

    public IReadOnlyList<SigningAlgorithm> SigningAlgorithms { get; init; } = [];

    public TimeSpan? SessionLifetime { get; init; }

    public TimeSpan? BreakTimeout { get; init; }

    /// <summary>The users, <c>user</c> or <c>DOMAIN\user</c>, with their passwords.</summary>
    public IReadOnlyList<(string Name, string Password)> Users { get; init; } =
        [(TestServer.User, TestServer.Password)];

    /// <summary>To accept Kerberos too.</summary>
    public KerberosServiceKey? KerberosKey { get; init; }

    public IReadOnlyList<ShareSetup> Shares { get; init; } = [new ShareSetup(TestServer.Share)];
}

/// <summary>
/// A test server, on a free port, whose <c>data</c> share is a temporary directory: this library's, or the Rust one.
/// </summary>
internal abstract class TestServer : IAsyncDisposable
{
    public const string User = "alice";

    public const string Password = "Wonderland-2026";

    public const string Share = "data";

    /// <summary>
    /// The longest a test waits for something that must happen. Generous, so that a loaded machine slows the tests down
    /// without failing them; it only bounds a hang.
    /// </summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How long the servers and proxies of the tests give a login: longer than any test runs, however slow the machine.
    /// The tests of that limit set their own.
    /// </summary>
    public static readonly TimeSpan TimeToLogIn = TimeSpan.FromHours(1);

    private readonly DirectoryInfo _root;
    private readonly List<SmbClient> _clients = [];

    protected TestServer(DirectoryInfo root, IPEndPoint address)
    {
        _root = root;
        Address = address;
    }

    public IPEndPoint Address { get; }

    public static SmbCredential Credential { get; } = CredentialOf(User, Password);

    /// <summary>The options of a client of this server.</summary>
    public SmbClientOptions Options => new()
    {
        Host = Address.Address.ToString(),
        Port = Address.Port,
        Connector = TestNetwork.Instance,
        RequestTimeout = Patience,
    };

    public static SmbCredential CredentialOf(string user, string password) => new(user, password);

    /// <summary>The path of a file on the disk of the server.</summary>
    public string PathOf(string relative) => Path.Combine(_root.FullName, relative);

    /// <summary>Expires every session of the server now.</summary>
    public abstract Task ExpireSessionsAsync();

    public async Task<SmbClient> ConnectAsync(Func<SmbClientOptions, SmbClientOptions>? customize = null)
    {
        var client = await SmbClient.ConnectAsync("localhost", customize?.Invoke(Options) ?? Options);
        lock (_clients)
        {
            _clients.Add(client);
        }

        return client;
    }

    public async Task<SmbSession> AuthenticateAsync(Func<SmbClientOptions, SmbClientOptions>? customize = null) =>
        await (await ConnectAsync(customize)).AuthenticateAsync(Credential);

    public async Task<SmbTree> ConnectTreeAsync(
        Func<SmbClientOptions, SmbClientOptions>? customize = null, string share = Share) =>
        await (await AuthenticateAsync(customize)).ConnectTreeAsync(share);

    public async ValueTask DisposeAsync()
    {
        foreach (var client in _clients)
        {
            client.Dispose();
        }

        await StopAsync().WaitAsync(Patience);
        _root.Delete(true);
    }

    protected abstract Task StopAsync();

    /// <summary>The directory of a share, made in that of the server.</summary>
    protected static string DirectoryOf(ShareSetup share, DirectoryInfo root) =>
        Directory.CreateDirectory(Path.Combine(root.FullName, share.Subdirectory)).FullName;
}

/// <summary>The server of this library, in the process of the tests.</summary>
internal sealed class LocalServer : TestServer
{
    private readonly CancellationTokenSource _stop = new();
    private readonly TcpListener _listener;
    private readonly Task _serving;
    private readonly ConcurrentQueue<Task> _inMemory = new();

    private LocalServer(DirectoryInfo root, TcpListener listener, SmbServer server)
        : base(root, (IPEndPoint)listener.LocalEndpoint)
    {
        _listener = listener;
        Server = server;
        _serving = server.ListenAsync(listener, _stop.Token);
        TestNetwork.Listen(Address, stream =>
        {
            // Not as the Windows user whom the client may impersonate.
            using (ExecutionContext.SuppressFlow())
            {
                _inMemory.Enqueue(Task.Run(() => ServeAsync(stream)));
            }
        });
    }

    public SmbServer Server { get; }

    /// <param name="setup">The settings that the Rust server has too.</param>
    /// <param name="customize">The others.</param>
    public static LocalServer Start(
        ServerSetup? setup = null, Func<SmbServerOptions, SmbServerOptions>? customize = null)
    {
        var root = Directory.CreateTempSubdirectory("ironsmb");
        var options = OptionsOf(setup ?? new ServerSetup(), root);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new LocalServer(root, listener, new SmbServer(customize?.Invoke(options) ?? options));
    }

    public override Task ExpireSessionsAsync()
    {
        Server.ExpireSessions();
        return Task.CompletedTask;
    }

    protected override async Task StopAsync()
    {
        TestNetwork.Close(Address);
        await _stop.CancelAsync();
        await _serving;
        await Task.WhenAll(_inMemory);
        _listener.Dispose();
        Server.Dispose();
        _stop.Dispose();
    }

    /// <summary>Serves a connection as the listener does those over TCP: an error of one ends that one only.</summary>
    private async Task ServeAsync(Stream stream)
    {
        await Server.ServeAsync(stream, Address, cancellationToken: _stop.Token)
            .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private static SmbServerOptions OptionsOf(ServerSetup setup, DirectoryInfo root)
    {
        var options = new SmbServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Dialects = [.. Dialects.All.Where(dialect => dialect >= setup.Minimum && dialect <= setup.Maximum)],
            RequireSigning = setup.RequireSigning,
            EncryptSessions = setup.EncryptSessions,
            AllowAnonymous = setup.AllowAnonymous,
            UnknownUsersAreGuests = setup.UnknownUsersAreGuests,
            LargeMtu = setup.LargeMtu,
            MaxCredits = setup.MaxCredits,
            Leasing = setup.Leasing,
            Multichannel = setup.Multichannel,
            Compression = setup.Compression ? CompressionContext.Supported : null,
            SessionLifetime = setup.SessionLifetime,
            LoginTimeout = TimeToLogIn,
            Accounts = [.. setup.Users.Select(user => AccountOf(user.Name, user.Password))],
            KerberosKey = setup.KerberosKey,
            Shares =
            [
                .. setup.Shares.Select(share => new SmbShare(share.Name, DirectoryOf(share, root))
                {
                    Encrypt = share.Encrypt,
                    ReadOnly = share.ReadOnly,
                    CompressData = share.Compress,
                    ContinuouslyAvailable = share.ContinuouslyAvailable,
                    DfsRoot = share.DfsRoot,
                    DfsLinks = [.. share.Links.Select(link => new DfsLink(link.Path, link.Targets))],
                }),
            ],
            Pipes = new Dictionary<string, Func<IPipeHandler>> { ["echo"] = () => new EchoPipe() },
        };
        return options with
        {
            Ciphers = setup.Ciphers.Count == 0 ? options.Ciphers : setup.Ciphers,
            SigningAlgorithms =
                setup.SigningAlgorithms.Count == 0 ? options.SigningAlgorithms : setup.SigningAlgorithms,
            OplockBreakTimeout = setup.BreakTimeout ?? options.OplockBreakTimeout,
        };
    }

    private static NetworkCredential AccountOf(string name, string password) =>
        name.Split('\\') is [var domain, var user]
        ? new NetworkCredential(user, password, domain)
        : new NetworkCredential(name, password);
}

/// <summary>
/// The Rust test server. It is a program (<c>cargo build -p ironsmb-server --example test_server</c>) that
/// <see cref="Variable"/> names; the tests are skipped without it.
/// </summary>
internal sealed class RustServer : TestServer
{
    public const string Variable = "IRONSMB_TEST_RUST_SERVER";

    private readonly Process _process;

    private RustServer(Process process, DirectoryInfo root, IPEndPoint address)
        : base(root, address)
    {
        _process = process;
    }

    /// <summary>Where it listens on QUIC, if it does.</summary>
    public IPEndPoint? QuicAddress { get; private init; }

    /// <param name="setup">What to serve.</param>
    /// <param name="quic">
    /// The files of a certificate and its private key, in DER, separated by a comma: to listen on QUIC too, if the
    /// program was built with it (<c>--features quic</c>).
    /// </param>
    public static async Task<RustServer> StartAsync(ServerSetup? setup = null, string? quic = null)
    {
        var program = Environment.GetEnvironmentVariable(Variable);
        Skip.If(string.IsNullOrEmpty(program), $"{Variable} is not set");
        var root = Directory.CreateTempSubdirectory("ironsmb");
        var arguments = Arguments(setup ?? new ServerSetup(), root);
        if (quic is not null)
        {
            arguments.AddRange(["--quic", quic]);
        }

        var process = new Process
        {
            StartInfo = new ProcessStartInfo(program!, arguments)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        process.Start();
        async Task<IPEndPoint> ReadAddressAsync(string prefix)
        {
            var line = await process.StandardOutput.ReadLineAsync().WaitAsync(Patience);
            Assert.StartsWith(prefix, line, StringComparison.Ordinal);
            return IPEndPoint.Parse(line![prefix.Length..]);
        }

        return new RustServer(process, root, await ReadAddressAsync("listening on "))
        {
            QuicAddress = quic is null ? null : await ReadAddressAsync("QUIC on "),
        };
    }

    public override async Task ExpireSessionsAsync()
    {
        await _process.StandardInput.WriteLineAsync("expire");
        await _process.StandardInput.FlushAsync();
        Assert.Equal("done", await _process.StandardOutput.ReadLineAsync().WaitAsync(Patience));
    }

    protected override async Task StopAsync()
    {
        _process.StandardInput.Close();
        await _process.WaitForExitAsync();
        _process.Dispose();
    }

    private static List<string> Arguments(ServerSetup setup, DirectoryInfo root)
    {
        List<string> arguments = ["--dialects", $"{(ushort)setup.Minimum:X4}-{(ushort)setup.Maximum:X4}"];
        void Flag(string name, bool set)
        {
            if (set)
            {
                arguments.Add(name);
            }
        }

        void Time(string name, TimeSpan? value)
        {
            if (value is { } time)
            {
                arguments.Add(name);
                arguments.Add(((long)time.TotalMilliseconds).ToString(CultureInfo.InvariantCulture));
            }
        }

        Flag("--require-signing", setup.RequireSigning);
        Flag("--encrypt-sessions", setup.EncryptSessions);
        Flag("--allow-anonymous", setup.AllowAnonymous);
        Flag("--unknown-users-are-guests", setup.UnknownUsersAreGuests);
        Flag("--no-large-mtu", !setup.LargeMtu);
        Flag("--no-leasing", !setup.Leasing);
        Flag("--no-multichannel", !setup.Multichannel);
        Flag("--no-compression", !setup.Compression);
        arguments.AddRange(["--max-credits", $"{setup.MaxCredits}"]);
        Time("--session-lifetime", setup.SessionLifetime);
        Time("--break-timeout", setup.BreakTimeout);
        foreach (var cipher in setup.Ciphers)
        {
            arguments.AddRange(["--cipher", $"{(ushort)cipher.Id()}"]);
        }

        foreach (var algorithm in setup.SigningAlgorithms)
        {
            arguments.AddRange(["--signing", $"{(ushort)algorithm.Id()}"]);
        }

        foreach (var (name, password) in setup.Users)
        {
            arguments.AddRange(["--user", $"{name}:{password}"]);
        }

        if (setup.KerberosKey is { } key)
        {
            arguments.AddRange(
            [
                "--kerberos",
                string.Join(',', key.ServicePrincipalName, key.Realm, key.Account.UserName, key.Account.Password),
            ]);
        }

        foreach (var share in setup.Shares)
        {
            var value = $"{share.Name}={DirectoryOf(share, root)}"
                + (share.Encrypt ? ",encrypt" : "")
                + (share.ReadOnly ? ",read-only" : "")
                + (share.Compress ? ",compress" : "")
                + (share.ContinuouslyAvailable ? ",continuous" : "")
                + (share.DfsRoot ? ",dfs-root" : "");
            arguments.AddRange(["--share", value]);
            foreach (var (path, targets) in share.Links)
            {
                arguments.AddRange(["--link", $"{share.Name}:{path}={string.Join(';', targets)}"]);
            }
        }

        return arguments;
    }
}
