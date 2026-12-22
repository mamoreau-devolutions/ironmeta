using System.Diagnostics;
using System.Globalization;
using System.Net;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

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

    public bool LargeMtu { get; init; } = true;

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

    public IReadOnlyList<ShareSetup> Shares { get; init; } = [new ShareSetup(TestServer.Share)];
}

/// <summary>
/// The Rust test server, on a free port, whose <c>data</c> share is a temporary directory. It is a program
/// (<c>cargo build -p ironsmb-server --example test_server</c>) that <see cref="Variable"/> names; the tests are
/// skipped without it.
/// </summary>
internal sealed class TestServer : IAsyncDisposable
{
    public const string Variable = "IRONSMB_TEST_RUST_SERVER";

    public const string User = "alice";

    public const string Password = "Wonderland-2026";

    public const string Share = "data";

    /// <summary>
    /// The longest a test waits for something that must happen. Generous, so that a loaded machine slows the tests down
    /// without failing them; it only bounds a hang.
    /// </summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private readonly Process _process;
    private readonly DirectoryInfo _root;
    private readonly List<SmbClient> _clients = [];

    private TestServer(Process process, DirectoryInfo root, IPEndPoint address)
    {
        _process = process;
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
        RequestTimeout = Patience,
    };

    /// <summary>For Negotiate: the server takes NTLM inside SPNEGO only.</summary>
    public static SmbCredential CredentialOf(string user, string password) => new(user, password);

    public static async Task<TestServer> StartAsync(ServerSetup? setup = null)
    {
        var program = Environment.GetEnvironmentVariable(Variable);
        Skip.If(string.IsNullOrEmpty(program), $"{Variable} is not set");
        setup ??= new ServerSetup();
        var root = Directory.CreateTempSubdirectory("ironsmb");
        var process = new Process
        {
            StartInfo = new ProcessStartInfo(program!, Arguments(setup, root.FullName))
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        process.Start();
        var line = await process.StandardOutput.ReadLineAsync().WaitAsync(Patience);
        const string Prefix = "listening on ";
        Assert.StartsWith(Prefix, line, StringComparison.Ordinal);
        return new TestServer(process, root, IPEndPoint.Parse(line![Prefix.Length..]));
    }

    /// <summary>The path of a file on the disk of the server.</summary>
    public string PathOf(string relative) => Path.Combine(_root.FullName, relative);

    /// <summary>Expires every session of the server now.</summary>
    public void ExpireSessions() => Command("expire");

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

        _process.StandardInput.Close();
        using var limit = new CancellationTokenSource(Patience);
        await _process.WaitForExitAsync(limit.Token);
        _process.Dispose();
        _root.Delete(true);
    }

    private static List<string> Arguments(ServerSetup setup, string root)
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
        Flag("--no-large-mtu", !setup.LargeMtu);
        Flag("--no-leasing", !setup.Leasing);
        Flag("--no-multichannel", !setup.Multichannel);
        Flag("--no-compression", !setup.Compression);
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

        foreach (var share in setup.Shares)
        {
            var directory = Directory.CreateDirectory(Path.Combine(root, share.Subdirectory));
            var value = $"{share.Name}={directory.FullName}"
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

    private void Command(string command)
    {
        _process.StandardInput.WriteLine(command);
        _process.StandardInput.Flush();
    }
}
