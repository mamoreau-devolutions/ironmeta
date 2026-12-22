using System.Collections.Concurrent;
using System.Diagnostics;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Interop;

/// <summary>
/// The Rust command-line client, <c>cargo build -p ironwmi-cli</c>, against the C# server and proxy.
/// <c>IRONWMI_TEST_RUST_CLI</c> names its program; without it, the tests are skipped.
/// </summary>
public class RustClientTests
{
    private const string Environment1 = "Win32_Environment.Name=\"A\",UserName=\"<SYSTEM>\"";

    private static WinRmServerOptions Options(Certificates? certificates, string user = "alice", string password = TestServer.Password) =>
        new()
        {
            Accounts = TestServer.Options(user, password).Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Certificate = certificates?.IssueServer(),
            RequireChannelBinding = certificates is not null,
        };

    private static async Task<(int Code, string Output)> RunAsync(int port, string password, params string[] arguments) =>
        await RunAsync($"127.0.0.1:{port}", password, arguments);

    private static async Task<(int Code, string Output)> RunAsync(string host, string password, string[] arguments)
    {
        var program = Environment.GetEnvironmentVariable("IRONWMI_TEST_RUST_CLI");
        Skip.If(string.IsNullOrEmpty(program), "IRONWMI_TEST_RUST_CLI is not set");
        var start = new ProcessStartInfo(program!, [arguments[0], host, .. arguments[1..]])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONWMI_PASSWORD"] = password;
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output + await error);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
    }

    /// <summary>Every command of the client that WinRM has, but <c>watch</c>, which does not end by itself.</summary>
    private static async Task CommandsAsync(TestServer server, Certificates? certificates, string authentication)
    {
        var files = Directory.CreateTempSubdirectory("ironwmi");
        try
        {
            string[] options = ["-u", "TEST\\alice", "-t", "winrm", "--auth", authentication];
            if (certificates is not null)
            {
                var authority = Path.Combine(files.FullName, "ca");
                await File.WriteAllBytesAsync(authority, certificates.Authority.RawData);
                options = ["-u", "TEST\\alice", "-t", "https", "--auth", authentication, "--ca", authority];
            }

            async Task<string> Run(params string[] arguments)
            {
                var (code, output) = await RunAsync(server.Port, TestServer.Password, [.. arguments, .. options]);
                Assert.True(code == 0, output);
                return output;
            }

            Assert.Contains("ironwmi test OS", await Run("query", "SELECT * FROM Win32_OperatingSystem"), StringComparison.Ordinal);
            var processes = await Run("query", "SELECT * FROM Win32_Process");
            Assert.Contains("p0.exe", processes, StringComparison.Ordinal);
            Assert.Contains("p249.exe", processes, StringComparison.Ordinal);
            Assert.Contains("p3.exe", await Run("get", "Win32_Process.Handle=\"1003\""), StringComparison.Ordinal);
            Assert.Contains("owner-of-p3.exe", await Run("call", "Win32_Process.Handle=\"1003\"", "GetOwner"), StringComparison.Ordinal);
            Assert.Contains("4242", await Run("call", "Win32_Process", "Create", "CommandLine=notepad.exe"), StringComparison.Ordinal);

            Assert.Contains("created", await Run("create", "Win32_Environment", "Name=A", "UserName=<SYSTEM>", "VariableValue=one"), StringComparison.Ordinal);
            Assert.Contains("updated", await Run("set", Environment1, "VariableValue=two"), StringComparison.Ordinal);
            Assert.Contains("two", await Run("get", Environment1), StringComparison.Ordinal);
            Assert.Contains("deleted", await Run("delete", Environment1), StringComparison.Ordinal);
            var (code, _) = await RunAsync(server.Port, TestServer.Password, ["get", Environment1, .. options]);
            Assert.NotEqual(0, code);

            var definition = await Run("class", "Win32_Process");
            Assert.Contains("CIM_Process", definition, StringComparison.Ordinal);
            Assert.Contains("GetOwner", definition, StringComparison.Ordinal);
            var identity = await Run("identify");
            Assert.Contains("ProductVendor = ironwmi", identity, StringComparison.Ordinal);
            Assert.Contains("SecurityProfile", identity, StringComparison.Ordinal);

            (code, _) = await RunAsync(server.Port, "wrong", ["identify", .. options]);
            Assert.NotEqual(0, code);
        }
        finally
        {
            files.Delete(true);
        }
    }

    [SkippableTheory]
    [InlineData(false, "ntlm")]
    [InlineData(false, "negotiate")]
    [InlineData(true, "ntlm")]
    [InlineData(true, "negotiate")]
    public async Task Server(bool isTls, string authentication)
    {
        using var certificates = isTls ? new Certificates() : null;
        await using var server = new TestServer(new WmiService(Repository()), Options(certificates));
        await CommandsAsync(server, certificates, authentication);
    }

    [SkippableTheory]
    [InlineData("alice", "kerberos", true)]
    [InlineData("alice", "negotiate", true)]
    [InlineData("bob", "kerberos", false)]
    public async Task Kerberos(string account, string authentication, bool isAccepted)
    {
        var key = new KerberosServiceKey
        {
            ServicePrincipalName = "HTTP/localhost",
            Realm = TestKdc.Realm,
            Account = new("svc-winrm", "service secret"),
        };
        var failures = new ConcurrentQueue<Exception>();
        await using var kdc = new TestKdc { Service = key };
        await using var server = new TestServer(new WmiService(Repository()), new WinRmServerOptions
        {
            Accounts = [new(account, "unrelated", TestKdc.Realm)],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            KerberosKey = key,
            OnFailure = failures.Enqueue,
        });

        // By name: the client negotiates NTLM with an address.
        var (code, output) = await RunAsync(
            $"localhost:{server.Port}",
            TestKdc.Client.Password,
            [
                "query", "SELECT * FROM Win32_OperatingSystem", "-u", $"{TestKdc.Client.UserName}@{TestKdc.Realm}",
                "-t", "winrm", "--auth", authentication, "--kdc", kdc.Url.ToString().TrimEnd('/'),
            ]);
        Assert.True(isAccepted == (code == 0), $"{output}{string.Join('\n', failures)}");
        Assert.Equal(isAccepted, output.Contains("ironwmi test OS", StringComparison.Ordinal));
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Proxy(bool isTls)
    {
        using var certificates = isTls ? new Certificates() : null;
        await using var host = new ProxyHost(repository: Repository())
            .Start(new DeniedClassesPolicy("Win32_Share"), Options(certificates));
        await CommandsAsync(host.Proxy, certificates, "negotiate");
        if (!isTls)
        {
            var (code, output) = await RunAsync(
                host.Proxy.Port,
                TestServer.Password,
                "query", "SELECT * FROM Win32_Share", "-u", "alice", "-t", "winrm");
            Assert.NotEqual(0, code);
            Assert.Contains("access to Win32_Share is denied", output, StringComparison.Ordinal);
        }
    }

    [SkippableFact]
    public async Task IdentifyWithoutAuthentication()
    {
        await using var server = new TestServer(new WmiService(Repository()));
        var (code, output) = await RunAsync(server.Port, "", "identify", "-t", "winrm");
        Assert.True(code == 0, output);
        Assert.Contains("ProductVendor = ironwmi", output, StringComparison.Ordinal);
        Assert.DoesNotContain("SecurityProfile", output, StringComparison.Ordinal);
    }

    /// <summary>The C# client through the C# proxy to the Rust server.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProxyToTheRustServer(bool isTls)
    {
        using var rust = await RustServer.StartAsync();
        var upstream = new WinRmOptions
        {
            ServerName = "127.0.0.1",
            Port = isTls ? rust.HttpsPort : rust.WinRmPort,
            UseTls = isTls,
            TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [rust.Certificate], ExcludeSystemRoots = true },
            Authentication = WinRmAuthentication.Ntlm,
            Credential = RustServer.Account,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        await using var proxy = new TestServer(new WinRmProxy(upstream, new ReadOnlyPolicy()), TestServer.Options("bob", "bob secret"));
        await using var client = new WinRmClient(proxy.Client("bob", "bob secret"));
        Assert.Equal(250, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        Assert.Equal("p3.exe", (await client.GetAsync("Win32_Process", [("Handle", "1003")])).Text("Name"));
        Assert.Equal(["Handle"], (await client.GetClassAsync("Win32_Process")).Keys());
        await Assert.ThrowsAsync<WsManFaultException>(
            () => client.InvokeAsync("Win32_Process", [("Handle", "1003")], "GetOwner"));
    }

    private static Repository Repository() => TestRepository.Create();
}
