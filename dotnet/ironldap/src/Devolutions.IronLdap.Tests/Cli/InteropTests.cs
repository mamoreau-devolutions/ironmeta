using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Proxy;
using Devolutions.IronLdap.Tests.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Cli.Commands;

namespace Devolutions.IronLdap.Tests.Cli;

/// <summary>
/// The Rust and C# implementations against each other: the same commands print the same, whichever has the client, the
/// server or the proxy. The variables name the Rust programs; without them, these tests are skipped.
/// </summary>
public sealed class InteropTests : IDisposable
{
    /// <summary><c>cargo build -p ironldap-cli</c>: <c>target/debug/ironldap</c>.</summary>
    private const string ToolVariable = "IRONLDAP_TEST_RUST_CLI";

    /// <summary>
    /// <c>cargo build -p ironldap-server --example ldap_test_server</c>: <c>target/debug/examples/ldap_test_server</c>.
    /// </summary>
    private const string ServerVariable = "IRONLDAP_TEST_RUST_SERVER";

    private readonly Certificates _certificates = new();
    private readonly DirectoryInfo _files = Directory.CreateTempSubdirectory("ironldap");
    private readonly X509Certificate2 _certificate;

    public InteropTests()
    {
        _certificate = _certificates.Issue("127.0.0.1", "127.0.0.1");
        using var key = _certificate.GetECDsaPrivateKey()!;
        File.WriteAllBytes(PathOf("ca"), _certificates.Authority.RawData);
        File.WriteAllBytes(PathOf("cert"), _certificate.RawData);
        File.WriteAllBytes(PathOf("key"), key.ExportPkcs8PrivateKey());
    }

    /// <summary>Each kind of connection, and each kind of bind.</summary>
    public static TheoryData<LdapTlsMode, string> Connections => new()
    {
        { LdapTlsMode.None, "simple" },
        { LdapTlsMode.None, "ntlm" },
        { LdapTlsMode.None, "ntlm --plain" },
        { LdapTlsMode.None, "negotiate" },
        { LdapTlsMode.None, "sicily" },
        { LdapTlsMode.StartTls, "ntlm" },
        { LdapTlsMode.StartTls, "sicily" },
        { LdapTlsMode.Ldaps, "simple" },
        { LdapTlsMode.Ldaps, "ntlm" },
    };

    public void Dispose()
    {
        _certificate.Dispose();
        _certificates.Dispose();
        _files.Delete(true);
    }

    [SkippableTheory]
    [MemberData(nameof(Connections))]
    public async Task ClientsAndServers(LdapTlsMode tls, string method)
    {
        var (rustTool, rustServer) = Programs();
        string[] options =
        [
            "-u", method == "simple" ? Admin : @"EXAMPLE\admin",
            "--auth", .. method.Split(' '),
            "--ca", PathOf("ca"),
            .. tls == LdapTlsMode.StartTls ? ["--starttls"] : Array.Empty<string>(),
        ];
        var transcripts = await Task.WhenAll(
            RecordAsync(null, null),
            RecordAsync(rustTool, null),
            RecordAsync(null, rustServer),
            RecordAsync(rustTool, rustServer));

        // Not only failures.
        Assert.StartsWith($"$ whoami  \ndn:{Admin}\nexit code 0\n", transcripts[0].Text, StringComparison.Ordinal);
        transcripts[0].AssertSame(transcripts[1]);
        transcripts[0].AssertSame(transcripts[2]);
        transcripts[0].AssertSame(transcripts[3]);

        async Task<Recording> RecordAsync(string? tool, string? server)
        {
            await using var running = await StartAsync(server);
            var url = tls == LdapTlsMode.Ldaps
                ? $"ldaps://127.0.0.1:{running.TlsPort}"
                : $"ldap://127.0.0.1:{running.Port}";
            return await new Transcript(tool, url, options, Password, _files.FullName).RecordAsync();
        }
    }

    /// <summary>
    /// A proxy between a client and a server of the other implementation: relaying, or with credentials of its own.
    /// </summary>
    [SkippableTheory]
    [InlineData(false, LdapTlsMode.None)]
    [InlineData(false, LdapTlsMode.StartTls)]
    [InlineData(true, LdapTlsMode.None)]
    [InlineData(true, LdapTlsMode.StartTls)]
    public async Task Proxies(bool injects, LdapTlsMode tls)
    {
        var (rustTool, rustServer) = Programs();
        string[] options =
        [
            .. injects ? ["-u", "CN=Gateway", "--auth", "simple"] : Ntlm,
            "--ca", PathOf("ca"),
            .. tls == LdapTlsMode.StartTls ? ["--starttls"] : Array.Empty<string>(),
        ];
        var transcripts = await Task.WhenAll(
            RecordAsync(null, null, null),
            RecordAsync(null, rustTool, null),
            RecordAsync(rustTool, null, rustServer));
        Assert.StartsWith($"$ whoami  \ndn:{Admin}\nexit code 0\n", transcripts[0].Text, StringComparison.Ordinal);
        transcripts[0].AssertSame(transcripts[1]);
        transcripts[0].AssertSame(transcripts[2]);

        async Task<Recording> RecordAsync(string? tool, string? proxyTool, string? server)
        {
            await using var upstream = await StartAsync(server);
            var password = injects ? "token" : Password;
            if (proxyTool is null && server is null)
            {
                // All in memory: TCP is for the Rust programs.
                await using var here = StartProxy(upstream.Port, injects);
                return await RecordThroughAsync(here.Port);
            }

            string[] args =
            [
                "proxy", $"ldap://127.0.0.1:{upstream.Port}", "--listen", "127.0.0.1:0",
                "--proxy-cert", PathOf("cert"), "--proxy-key", PathOf("key"), "--ca", PathOf("ca"), "-v",
                .. injects ? ["--inject", .. Ntlm] : Array.Empty<string>(),
            ];
            await using var proxy = proxyTool is null
                ? await ServerProgram.StartAsync(
                    "dotnet",
                    false,
                    [Path.Combine(AppContext.BaseDirectory, "ironldap.dll"), .. args])
                : await ServerProgram.StartAsync(proxyTool, false, args);
            try
            {
                var recording = await RecordThroughAsync(proxy.Port);
                return recording with { Errors = $"{recording.Errors}\nThe end of the proxy's log:\n{EndOf(proxy.Log)}" };
            }
            catch (TimeoutException e)
            {
                throw new TimeoutException($"{e.Message}\nThe end of the proxy's log:\n{EndOf(proxy.Log)}", e);
            }

            static string EndOf(string log) => log[^Math.Min(4000, log.Length)..];

            Task<Recording> RecordThroughAsync(int port) => new Transcript(
                tool,
                $"ldap://127.0.0.1:{port}",
                options,
                password,
                _files.FullName).RecordAsync();
        }
    }

    /// <summary>Both tools against a domain controller, when there is one (see the live tests of the client).</summary>
    [SkippableTheory]
    [InlineData("ldap", "ntlm")]
    [InlineData("ldap", "sicily")]
    [InlineData("ldaps", "ntlm")]
    public async Task DomainController(string scheme, string method)
    {
        var (rustTool, _) = Programs();
        var host = Environment.GetEnvironmentVariable("IRONLDAP_TEST_SERVER")?.Split(':')[0];
        var user = Environment.GetEnvironmentVariable("IRONLDAP_TEST_USER");
        var password = Environment.GetEnvironmentVariable("IRONLDAP_TEST_PASSWORD");
        Skip.If(string.IsNullOrEmpty(host) || user is null || password is null, "no domain controller to test with");
        string dn;
        await using (var client = await LdapClient.ConnectAsync(new LdapClientOptions { ServerName = host }))
        {
            dn = (await client.ReadRootDseAsync()).DefaultNamingContext!;
        }

        string[] options = ["-u", user, "--auth", method, "--insecure"];
        var transcripts = await Task.WhenAll(new[] { null, rustTool }.Select(tool =>
            new Transcript(tool, $"{scheme}://{host}", options, password, _files.FullName).ReadAsync(dn)));

        // The names of the lab stay out of the message.
        Assert.True(transcripts[0].StartsWith("$ whoami  \nu:", StringComparison.Ordinal), "the bind failed");
        var difference = transcripts[0].Split('\n').Zip(transcripts[1].Split('\n')).ToList()
            .FindIndex(lines => lines.First != lines.Second);
        Assert.True(transcripts[0] == transcripts[1], $"the output differs at line {difference + 1}");
    }

    private static (string Tool, string Server) Programs()
    {
        var tool = Environment.GetEnvironmentVariable(ToolVariable);
        var server = Environment.GetEnvironmentVariable(ServerVariable);
        Skip.If(string.IsNullOrEmpty(tool), $"{ToolVariable} is not set");
        Skip.If(string.IsNullOrEmpty(server), $"{ServerVariable} is not set");
        return (tool!, server!);
    }

    private TestProxy StartProxy(int server, bool injects)
    {
        var options = new LdapProxyOptions
        {
            Upstream = new LdapClientOptions
            {
                ServerName = "127.0.0.1",
                Port = server,
                Authentication = injects ? TestServer.Ntlm() : null,
                Connector = TestListener.Connector,
                TlsOptions = new LdapTlsOptions { CertificateAuthorities = [_certificates.Authority] },
            },
            Certificate = System.Net.Security.SslStreamCertificateContext.Create(_certificate, null, true),
        };
        return injects ? TestProxy.Terminate(options) : TestProxy.Relay(options);
    }

    private string PathOf(string name) => Path.Combine(_files.FullName, name);

    /// <summary>A small domain, on the Rust server when there is a program.</summary>
    private async Task<RunningServer> StartAsync(string? program)
    {
        if (program is not null)
        {
            var process = await ServerProgram.StartAsync(
                program,
                true,
                ["--base", Base, "--password", Password, "--cert", PathOf("cert"), "--key", PathOf("key")]);
            return new RunningServer(process, process.Port, process.TlsPort);
        }

        var directory = WithAdmin(
            new LdapDirectory().PutNamingContext(Base, new PartialAttribute("objectClass", "domain")));
        var server = TestServer.Start(
            new LdapServerOptions
            {
                MaxValueRange = 2,
                Certificate = System.Net.Security.SslStreamCertificateContext.Create(_certificate, null, true),
            },
            directory);
        return new RunningServer(server, server.Port, server.Listen(isLdaps: true));
    }

    private sealed record RunningServer(IAsyncDisposable Server, int Port, int TlsPort) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => Server.DisposeAsync();
    }
}
