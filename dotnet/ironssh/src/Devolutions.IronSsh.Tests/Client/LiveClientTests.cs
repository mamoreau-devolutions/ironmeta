using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Sftp;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The client against a real Windows server; see <see cref="Live"/>.</summary>
public class LiveClientTests
{
    internal static readonly AuthMethodKind[] PasswordOnly = [AuthMethodKind.Password];

    private static string User => Live.Require("RDP_USERNAME");

    internal static ClientConfig Config(AuthMethodKind[] methods, params UserKey[] keys) => new(
        new ClientCredentials(User)
        {
            Password = methods.Contains(AuthMethodKind.Password) ? Live.Require("RDP_PASSWORD") : null,
            PrivateKeys = keys,
        },
        new HostKeyPolicy.AcceptAny())
    {
        Algorithms = NativeAlgorithms.Default,
        AuthMethods = methods,
    };

    /// <summary>Connects again when the server drops the connection before the login, as it does when it has many of them.</summary>
    private static async Task<SshClient> ConnectAsync(SshClientOptions options)
    {
        var (host, port) = Live.Server();
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await SshClient.ConnectAsync(host, port, options);
            }
            catch (SshException e) when (e.Error is SshError.Network or SshError.Closed && attempt < 6)
            {
                await Task.Delay(200 * attempt);
            }
        }
    }

    internal static Task<SshClient> ConnectAsync() => ConnectAsync(new SshClientOptions(Config(PasswordOnly)));

    internal static async Task CheckAsync(SshClient client)
    {
        var result = await client.ExecuteAsync("echo ok");
        Assert.Equal(("ok", 0u), (Encoding.UTF8.GetString(result.Output).Trim(), result.Exit.Status));
    }

    // ---- Logins ----

    [SkippableFact]
    public async Task Passwords()
    {
        await using (var client = await ConnectAsync())
        {
            Assert.StartsWith("SSH-2.0-", client.ServerIdentification);
            await CheckAsync(client);
        }

        var config = Config(PasswordOnly);
        config = config with { Credentials = config.Credentials with { Password = "not the password" } };
        var error = await Assert.ThrowsAsync<SshException>(() => ConnectAsync(new SshClientOptions(config)));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
    }

    [SkippableFact]
    public async Task Keys()
    {
        var passphrase = Environment.GetEnvironmentVariable("IRONSSH_TEST_KEY_PASSPHRASE");
        foreach (var path in Live.Require("IRONSSH_TEST_KEYS").Split(Path.PathSeparator))
        {
            using var key = UserKey.Parse(await File.ReadAllTextAsync(path), passphrase, NativeAlgorithms.Default);
            await using var client = await ConnectAsync(new SshClientOptions(Config([AuthMethodKind.PublicKey], key)));
            await CheckAsync(client);
        }
    }

    /// <summary>
    /// The logins of an application that impersonates a user it may only identify, or the anonymous one: by password, and with
    /// each key of <c>IRONSSH_TEST_KEYS</c>, if there are any, which it loads as that user too.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task WhileImpersonating(WindowsUserKind kind)
    {
        var (host, port) = Live.Server();
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        var files = Environment.GetEnvironmentVariable("IRONSSH_TEST_KEYS") is { Length: > 0 } paths
            ? paths.Split(Path.PathSeparator).Select(File.ReadAllText).ToArray()
            : [];
        List<Func<SshClientOptions>> logins = [() => new(Config(PasswordOnly))];
        logins.AddRange(files.Select(text => (Func<SshClientOptions>)(() => new(
            Config([AuthMethodKind.PublicKey], UserKey.Parse(text, null, NativeAlgorithms.Default))))));

        foreach (var login in logins)
        {
            // First as the process's user, to load what the thread needs.
            await using (var first = await ConnectAsync(login()))
            {
                await CheckAsync(first);
            }

            // On the thread that impersonates, as far as the server answers in time.
            Task<SshClient>? connecting = null;
            WindowsUser.Run(kind, () =>
            {
                connecting = SshClient.ConnectAsync(host, port, login());
                connecting.Wait(ClientFixture.Limit);
            });
            await using (var client = await connecting!)
            {
                await CheckAsync(client);
                client.Rekey();
                await CheckAsync(client);
            }

            // On whichever thread, for as long as the connection lasts. The anonymous user has no token to give.
            if (WindowsUser.GetToken(kind) is { } token)
            {
                using (token)
                {
                    await WindowsIdentity.RunImpersonatedAsync(token, async () =>
                    {
                        await using var client = await SshClient.ConnectAsync(host, port, login());
                        await CheckAsync(client);
                        client.Rekey();
                        await CheckAsync(client);
                    });
                }
            }
        }
    }

    /// <summary>A certificate made on the spot, as by a proxy, and the key without it, which is refused.</summary>
    [SkippableFact]
    public async Task Certificates()
    {
        using var authority = UserKey.Parse(
            await File.ReadAllTextAsync(Live.Require("IRONSSH_TEST_USER_CA")), null, NativeAlgorithms.Default);
        var parts = User.Split('\\');
        string[] principals = parts.Length == 2 ? [User, parts[1], $"{parts[1]}@{parts[0]}"] : [User];
        principals = [.. principals.Concat(principals.Select(name => name.ToLowerInvariant())).Distinct()];
        using var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        var line = authority.SignUserCertificate(
            HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default),
            UserCertificateOptions.Create("ironssh live test", principals, TimeSpan.FromMinutes(5)));
        await Assert.ThrowsAsync<SshException>(
            () => ConnectAsync(new SshClientOptions(Config([AuthMethodKind.PublicKey], key))));
        await using var client = await ConnectAsync(new SshClientOptions(
            Config([AuthMethodKind.PublicKey], key.WithCertificate(line, NativeAlgorithms.Default))));
        await CheckAsync(client);
    }

    internal static SshKerberosOptions Kerberos(string kdc)
    {
        var realm = Live.Require("IRONSSH_TEST_KERBEROS_REALM").ToUpperInvariant();
        var account = User[(User.IndexOf('\\') + 1)..];
        return new SshKerberosOptions(
            new NetworkCredential($"{account}@{realm}", Live.Require("RDP_PASSWORD")),
            Live.Require("IRONSSH_TEST_KERBEROS_HOST"))
        {
            KdcUrl = new Uri(kdc),
            KdcCertificateAuthorities = Environment.GetEnvironmentVariable("IRONSSH_TEST_KDC_PROXY_CA") is { Length: > 0 } file
                ? [X509CertificateLoader.LoadCertificateFromFile(file)]
                : null,
        };
    }

    [SkippableTheory]
    [InlineData("IRONSSH_TEST_KDC")]
    [InlineData("IRONSSH_TEST_KDC_PROXY")]
    public async Task KerberosLogins(string variable)
    {
        var options = new SshClientOptions(Config([AuthMethodKind.GssapiWithMic])) { Kerberos = Kerberos(Live.Require(variable)) };
        await using var client = await ConnectAsync(options);
        await CheckAsync(client);
    }

    /// <summary>
    /// With the SSPI of Windows and the account, by both of its names. Windows finds the KDC itself, so this computer must.
    /// Asking for delegation is no obstacle where the domain does not trust the server for it.
    /// </summary>
    [SkippableTheory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task KerberosThroughWindows(bool isDomainApart, bool delegates)
    {
        var account = Kerberos(Live.Require("IRONSSH_TEST_KDC"));
        Skip.If(!OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var client = await ConnectAsync(new SshClientOptions(Config([AuthMethodKind.GssapiWithMic]))
        {
            Kerberos = new SshKerberosOptions(isDomainApart ? NetworkAccount(account) : account.Credential, account.ServiceHost)
            {
                Backend = SecurityBackend.System,
                Delegate = delegates,
            },
        });
        await CheckAsync(client);
    }

    /// <summary>
    /// As the current Windows user: a logon session that keeps the account for the network, as <c>runas /netonly</c> makes.
    /// Only an elevated process may act as another one; with <c>IRONSSH_TEST_CURRENT_USER</c>, the tests already run in it.
    /// </summary>
    [SkippableFact]
    public async Task KerberosAsTheCurrentUser()
    {
        var account = Kerberos(Live.Require("IRONSSH_TEST_KDC"));
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        if (Environment.GetEnvironmentVariable("IRONSSH_TEST_CURRENT_USER") is { Length: > 0 })
        {
            await LogInAsCurrentUserAsync(account.ServiceHost);
            return;
        }

        using var token = WindowsUser.LogOn(NetworkAccount(account));
        await LogInAsAsync(token, account.ServiceHost);
    }

    /// <summary>The logon session of that test, before any key is made: see <see cref="WindowsUser.LogOn"/>.</summary>
    [ModuleInitializer]
    internal static void OpenSession()
    {
        string[] needed =
        [
            "IRONSSH_TEST_KDC", "IRONSSH_TEST_KERBEROS_REALM", "IRONSSH_TEST_KERBEROS_HOST", "RDP_USERNAME", "RDP_PASSWORD",
        ];
        if (OperatingSystem.IsWindows()
            && needed.All(name => Environment.GetEnvironmentVariable(name) is { Length: > 0 })
            && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("IRONSSH_TEST_CURRENT_USER")))
        {
            WindowsUser.Prepare((NetworkAccount(Kerberos(Live.Require("IRONSSH_TEST_KDC"))), 0));
        }
    }

    /// <summary>The account as Windows logs it on: with the domain apart.</summary>
    private static NetworkCredential NetworkAccount(SshKerberosOptions options)
    {
        var parts = options.Credential!.UserName.Split('@');
        return new NetworkCredential(parts[0], options.Credential.Password, parts[1]);
    }

    private static async Task LogInAsCurrentUserAsync(string serviceHost)
    {
        foreach (var backend in new[] { SecurityBackend.Auto, SecurityBackend.System })
        {
            await using var client = await ConnectAsync(new SshClientOptions(Config([AuthMethodKind.GssapiWithMic]))
            {
                Kerberos = new SshKerberosOptions(null, serviceHost) { UseCurrentUser = true, Backend = backend },
            });
            await CheckAsync(client);
        }
    }

    [SupportedOSPlatform("windows")]
    private static Task LogInAsAsync(SafeAccessTokenHandle token, string serviceHost)
    {
        return WindowsIdentity.RunImpersonatedAsync(token, async () =>
        {
            CheckIdentity();
            await LogInAsCurrentUserAsync(serviceHost);
        });

        [SupportedOSPlatform("windows")]
        static void CheckIdentity()
        {
            using var identity = WindowsIdentity.GetCurrent();
            Skip.If(
                identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
                "Windows does not let this process act as another logon session");
        }
    }

    /// <summary>The account and the KDC come with the connection, over a client that knows neither.</summary>
    [SkippableFact]
    public async Task KerberosWithTheAccountOfTheConnection()
    {
        var account = Kerberos(Live.Require("IRONSSH_TEST_KDC_PROXY"));
        var config = Config([AuthMethodKind.GssapiWithMic]) with { Credentials = new ClientCredentials("nobody") };
        var (host, port) = Live.Server();
        var connection = await TcpStreamConnector.Instance.ConnectAsync(host, port);
        await using var client = await SshClient.ConnectAsync(
            connection with { Credential = account.Credential, KdcUrl = account.KdcUrl },
            new SshClientOptions(config)
            {
                Kerberos = new SshKerberosOptions(new NetworkCredential("nobody", "nothing"), account.ServiceHost)
                {
                    KdcCertificateAuthorities = account.KdcCertificateAuthorities,
                },
            });
        await CheckAsync(client);
    }

    /// <summary>
    /// The old key exchanges that OpenSSH's server still has by default. With <c>IRONSSH_TEST_OLD_SERVER</c>, those with SHA-1
    /// too, along with the other algorithms of old devices: the server must be set up to have them.
    /// </summary>
    [SkippableFact]
    public async Task LegacyAlgorithms()
    {
        _ = Live.Server();
        var isOld = Environment.GetEnvironmentVariable("IRONSSH_TEST_OLD_SERVER") is { Length: > 0 };
        var legacy = NativeAlgorithms.Default.WithLegacy();
        if (isOld)
        {
            legacy = legacy with
            {
                KeyTypes = [KeyType.RsaWithSha1],
                Ciphers = [CipherAlgorithm.Cbc(128)],
                Macs = [MacAlgorithm.HmacSha1],
            };
        }

        foreach (var method in SshAlgorithms.LegacyKexMethods.Where(method => method.Name.EndsWith("sha1") == isOld))
        {
            await using var client = await ConnectAsync(new SshClientOptions(
                Config(PasswordOnly) with
                {
                    Algorithms = legacy with { KexMethods = [method] },
                    HostKeyAlgorithms = isOld ? ["ssh-rsa"] : null,
                }));
            Assert.Equal(method, client.Algorithms.Kex);
            await CheckAsync(client);
            client.Rekey();
            await CheckAsync(client);
        }
    }

    // ---- Sessions ----

    [SkippableFact]
    public async Task Commands()
    {
        await using var client = await ConnectAsync();
        var result = await client.ExecuteAsync("echo out & echo err 1>&2 & exit 7");
        Assert.Equal(7u, result.Exit.Status);
        Assert.Contains("out", Encoding.UTF8.GetString(result.Output));
        Assert.Contains("err", Encoding.UTF8.GetString(result.ErrorOutput));

        var several = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => client.ExecuteAsync($"echo channel{i}")));
        Assert.All(several.Index(), item => Assert.Contains($"channel{item.Index}", Encoding.UTF8.GetString(item.Item.Output)));
        client.Rekey();
        await CheckAsync(client);
    }

    /// <summary>
    /// Input and output at once. OpenSSH for Windows (9.5) often hangs for good, for the Rust client too, once 128 KiB of output
    /// wait while it still has input: larger exchanges are only tested with the servers of this repository.
    /// </summary>
    [SkippableFact]
    public async Task InputAndOutputAtOnce()
    {
        var lines = string.Concat(Enumerable.Range(0, 5000).Select(i => $"line {i} ironssh\r\n"));
        await using var client = await ConnectAsync();
        using var channel = await client.StartAsync("findstr ironssh");
        var output = channel.StandardOutput.ReadToEndAsync();
        await channel.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(lines));
        channel.EndInput();
        Assert.Equal(lines, await output);
        Assert.Equal(0u, (await channel.WaitForExitAsync()).Status);
    }

    /// <summary>The server stops at the window while nobody reads.</summary>
    [SkippableFact]
    public async Task LargeOutputReadSlowly()
    {
        const int Length = 8 << 20;
        await using var client = await ConnectAsync();
        using var channel = await client.StartAsync(
            $"powershell -NoProfile -Command \"[Console]::Out.Write('x' * {Length}); [Console]::Out.Flush()\"");
        await Task.Delay(2000);
        var output = await channel.StandardOutput.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(120));
        Assert.Equal(Length, output.Length);
        Assert.Equal('x', Assert.Single(output.Distinct()));
        Assert.Equal(0u, (await channel.WaitForExitAsync()).Status);
    }

    [SkippableFact]
    public async Task AShell()
    {
        await using var client = await ConnectAsync();
        using var channel = await client.StartShellAsync(new SshTerminal("xterm", 200, 50));
        var shell = new SshExpect(channel.AsStream());
        Assert.NotNull(await shell.ExpectAsync(">", TimeSpan.FromSeconds(30)));
        await shell.SendAsync("set /a 6*7\r");
        Assert.NotNull(await shell.ExpectAsync(new Regex(@"\b42\b"), TimeSpan.FromSeconds(30)));
        channel.Resize(100, 30);
        await shell.SendAsync("exit\r");
        Assert.Equal(0u, (await channel.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30))).Status);
    }

    // ---- Files and forwardings ----

    [SkippableFact]
    public async Task Files()
    {
        await using var client = await ConnectAsync();
        await using var sftp = await client.OpenSftpAsync();
        var directory = $"{await sftp.GetRealPathAsync(".")}/ironssh-{Guid.NewGuid():N}";
        await sftp.CreateDirectoryAsync(directory);
        try
        {
            var data = new byte[5_000_001];
            Random.Shared.NextBytes(data);
            await sftp.WriteFileAsync($"{directory}/données.bin", data);
            Assert.Equal(data, await sftp.ReadFileAsync($"{directory}/données.bin"));
            await sftp.RenameAsync($"{directory}/données.bin", $"{directory}/b");
            Assert.Equal((ulong)data.Length, (await sftp.GetAttributesAsync($"{directory}/b")).Size);
            Assert.Equal(["b"], (await sftp.ListDirectoryAsync(directory)).Select(entry => entry.FileName));
            await sftp.DeleteFileAsync($"{directory}/b");
            var error = await Assert.ThrowsAsync<SshException>(() => sftp.ReadFileAsync($"{directory}/b"));
            Assert.Equal(SftpStatus.NoSuchFile, error.SftpStatus);
        }
        finally
        {
            foreach (var entry in await sftp.ListDirectoryAsync(directory))
            {
                await sftp.DeleteFileAsync($"{directory}/{entry.FileName}");
            }

            await sftp.DeleteDirectoryAsync(directory);
        }
    }

    [SkippableFact]
    public async Task Forwardings()
    {
        var port = Live.Server().Port;
        await using var client = await ConnectAsync();

        // To the server itself, whose first line comes back; then through that tunnel, a second login.
        using var local = client.ForwardLocal(new IPEndPoint(IPAddress.Loopback, 0), "127.0.0.1", port);
        await using (var inner = await SshClient.ConnectAsync(
            "127.0.0.1", ((IPEndPoint)local.LocalEndPoint!).Port, new SshClientOptions(Config(PasswordOnly))))
        {
            await CheckAsync(inner);
        }

        // A port of the server that comes back here, reached from the server.
        using var listener = await client.ListenAsync("127.0.0.1", 0);
        using var direct = await client.OpenDirectTcpAsync("127.0.0.1", (int)listener.Port);
        var connection = (await listener.AcceptAsync().WaitAsync(TimeSpan.FromSeconds(30)))!;
        await connection.Channel.StandardInput.WriteAsync("round trip"u8.ToArray());
        Assert.Equal("round trip"u8.ToArray(), await direct.StandardOutput.ReadBytesAsync(10));

        // OpenSSH refuses a port where nothing listens; on Windows, it accepts, then closes the channel.
        try
        {
            using var refused = await client.OpenDirectTcpAsync("127.0.0.1", 1);
            Assert.Equal("", await refused.StandardOutput.ReadToEndAsync());
        }
        catch (SshException e) when (e.Error == SshError.ChannelRefused)
        {
        }

        await CheckAsync(client);
    }

    // ---- The proxy ----

    /// <summary>The proxy logs in with the real account, which its client does not know; with Kerberos too, if it is set up.</summary>
    [SkippableTheory]
    [InlineData(null)]
    [InlineData("IRONSSH_TEST_KDC_PROXY")]
    public async Task TheProxy(string? kdc)
    {
        var (host, port) = Live.Server();
        var config = Config(kdc is null ? PasswordOnly : [AuthMethodKind.GssapiWithMic]);
        var kerberos = kdc is null ? null : Kerberos(Live.Require(kdc));
        var filter = new Injecting(async token => new ProxyUpstream(
            (await TcpStreamConnector.Instance.ConnectAsync(host, port, token)).Stream, config)
        {
            Kerberos = kerberos is null ? null : kerberos.CreateContext,
        });
        using var proxy = new TcpServer(stream => new SshProxy(new ServerConfig(ClientFixture.HostKey)
        {
            Algorithms = NativeAlgorithms.Default,
        }).ServeAsync(stream, new PolicyFilter(ProxyPolicy.AllowAll, filter)));
        await using var client = await SshClient.ConnectAsync("127.0.0.1", proxy.Port, new SshClientOptions(
            new ClientCredentials("anyone") { Password = "proxy-pass" }, new HostKeyPolicy.AcceptAny()));
        await CheckAsync(client);
        await using var sftp = await client.OpenSftpAsync();
        Assert.NotEmpty(await sftp.GetRealPathAsync("."));
    }

    internal sealed class Injecting(Func<CancellationToken, Task<ProxyUpstream>> connect) : ProxyFilter
    {
        public override async ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken) =>
            attempt is AuthAttempt.Password { Value: "proxy-pass" } ? await connect(cancellationToken) : null;
    }
}
