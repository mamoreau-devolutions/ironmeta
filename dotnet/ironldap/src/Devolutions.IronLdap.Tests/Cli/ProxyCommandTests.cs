using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Cli;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Tests.Adws;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;
using static Devolutions.IronLdap.Tests.Cli.Commands;

namespace Devolutions.IronLdap.Tests.Cli;

/// <summary><c>ironldap proxy</c>, and the other commands through it.</summary>
public class ProxyCommandTests
{
    /// <summary>Read-only, with the client's own bind passed on.</summary>
    [Fact]
    public async Task ReadOnly()
    {
        await using var server = Start();
        await using var proxy = await RunningProxy.StartAsync(server, "--read-only", "-v");
        Assert.Equal(
            $"dn:{Admin}\n",
            (await RunAsync(["whoami", proxy.Url(), .. Ntlm, "--plain"])).Succeeded());

        // A sealing layer would hide the delete from the rules: the proxy closes the connection, and the entry stays.
        const string User = $"CN=User2,{Base}";
        const string Delete = $"dn: {User}\nchangetype: delete\n";
        Assert.Equal(1, (await RunAsync(["modify", proxy.Url(), "-", .. Ntlm], Delete)).Code);
        string[] simple = ["-u", Admin, "--auth", "simple"];
        (await RunAsync(["modify", proxy.Url(), "-", .. simple], Delete)).Failed("read-only");
        var found = await RunAsync(["search", proxy.Url($"{Base}?cn?one?(objectClass=user)"), .. simple]);
        Assert.Contains($"dn: {User}\n", found.Succeeded(), StringComparison.Ordinal);
        Assert.Contains("-> 2 DelRequest (denied: ", proxy.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SubtreeAndHiddenAttribute()
    {
        await using var server = Start();
        await using var proxy = await RunningProxy.StartAsync(server, "--subtree", Group, "--hide", "member");
        string[] user = [.. Ntlm, "--plain"];
        var allowed = (await RunAsync(["search", proxy.Url($"{Group}?cn,member?base"), .. user])).Succeeded();
        Assert.Contains($"dn: {Group}\n", allowed, StringComparison.Ordinal);
        Assert.DoesNotContain("member:", allowed, StringComparison.Ordinal);
        (await RunAsync(["search", proxy.Url($"{Base}?cn?base"), .. user])).Failed("part of the directory");

        // Nor can the hidden attribute be reached by its OID, or through an attribute scoped query.
        (await RunAsync(["search", proxy.Url($"{Group}?cn?base?(2.5.4.31=*)"), .. user]))
            .Failed("hides an attribute");
        (await RunAsync(["search", proxy.Url($"{Group}?cn?base"), "--asq", "member", .. user]))
            .Failed("hides an attribute");

        // A batch cannot carry a write outside the subtree past the proxy.
        var outside = $"dn: CN=Smuggled,{Base}\nobjectClass: contact\n";
        (await RunAsync(["modify", proxy.Url(), "-", "--atomic", .. user], outside)).Failed("part of the directory");
        Assert.Null(server.Entry($"CN=Smuggled,{Base}"));
    }

    /// <summary>
    /// The client binds with the token, the proxy as the administrator with NTLM; over TLS too, with the certificates
    /// in PEM or DER files.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CredentialInjection(bool der)
    {
        using var certificates = new Certificates();
        using var certificate = certificates.Issue("127.0.0.1", "localhost");
        var directory = Directory.CreateTempSubdirectory("ironldap");
        try
        {
            var (ca, cert, key) = (File("ca"), File("cert"), File("key"));
            using var privateKey = certificate.GetECDsaPrivateKey()!;
            if (der)
            {
                await System.IO.File.WriteAllBytesAsync(ca, certificates.Authority.RawData);
                await System.IO.File.WriteAllBytesAsync(cert, certificate.RawData);
                await System.IO.File.WriteAllBytesAsync(key, privateKey.ExportPkcs8PrivateKey());
            }
            else
            {
                await System.IO.File.WriteAllTextAsync(ca, certificates.Authority.ExportCertificatePem());
                await System.IO.File.WriteAllTextAsync(
                    cert,
                    $"{certificate.ExportCertificatePem()}\n{certificates.Authority.ExportCertificatePem()}");
                await System.IO.File.WriteAllTextAsync(key, privateKey.ExportECPrivateKeyPem());
            }

            await using var server = Start();
            await using var proxy = await RunningProxy.StartAsync(
                server,
                ["--inject", .. Ntlm, "--proxy-cert", cert, "--proxy-key", key]);
            string[] client = ["-u", "CN=Gateway", "--auth", "simple"];
            Assert.Equal(
                $"dn:{Admin}\n",
                (await RunAsync(["whoami", proxy.Url(), .. client], password: "token")).Succeeded());
            (await RunAsync(["whoami", proxy.Url(), .. client], password: "wrong")).Failed("wrong proxy token");
            var url = $"ldap://localhost:{proxy.Port}/";
            var overTls = await RunAsync(["whoami", url, "--starttls", "--ca", ca, .. client], password: "token");
            Assert.Equal($"dn:{Admin}\n", overTls.Succeeded());
            Assert.Equal("", overTls.Error);
            Assert.Equal(1, (await RunAsync(["whoami", url, "--starttls", .. client], password: "token")).Code);
        }
        finally
        {
            directory.Delete(true);
        }

        string File(string name) => Path.Combine(directory.FullName, name);
    }

    /// <summary>The web services: clients log on with the token, and the proxy as the admin.</summary>
    [Fact]
    public async Task WebServices()
    {
        await using var proxy = await RunningProxy.StartAsync(
            Adws.ClientTests.OptionsOf(TestForest.Create()).Connector,
            ["adws-proxy", "ldap://dc.example.com", "-u", @"EXAMPLE\admin", "--auth", "ntlm", "--read-only"]);
        AdwsClient Client(string password) => new(new AdwsClientOptions
        {
            ServerName = "127.0.0.1",
            Port = proxy.Port,
            Credentials = new LdapCredentials
            {
                Credential = new NetworkCredential("proxy", password, "PROXY"),
                Package = SecurityPackage.Ntlm,
            },
        });
        await using var client = Client("token");
        Assert.Equal(Base, (await client.GetAsync(Base)).Entry.ObjectName);
        var error = await Assert.ThrowsAsync<AdwsFaultException>(() => client.DeleteAsync(Base));
        Assert.Contains("read-only", error.Message, StringComparison.Ordinal);
        await using var refused = Client("wrong");
        await Assert.ThrowsAsync<AdwsLogonException>(() => refused.GetAsync(Base));
    }

    /// <summary>A proxy command in progress.</summary>
    private sealed class RunningProxy : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly StringWriter _log = new();
        private Task<int> _running = Task.FromResult(0);

        public int Port { get; private set; }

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

        public static Task<RunningProxy> StartAsync(TestServer server, params string[] args) =>
            StartAsync(TestListener.Connector, ["proxy", server.Url(), .. args]);

        public static async Task<RunningProxy> StartAsync(IStreamConnector connector, params string[] command)
        {
            var proxy = new RunningProxy();
            var output = new LineWriter();
            var tool = new Tool
            {
                Input = Stream.Null,
                Output = output,
                Error = proxy._log,
                Connector = connector,
                Variable = name => name == "IRONLDAP_PASSWORD" ? Password : "token",
            };
            proxy._running = tool.RunAsync([.. command, "--listen", "127.0.0.1:0"], proxy._stop.Token);
            var line = output.Lines.ReadAsync().AsTask();
            Assert.True(await Task.WhenAny(line, proxy._running) == line, proxy.Log);
            const string Start = "listening on 127.0.0.1:";
            Assert.StartsWith(Start, await line, StringComparison.Ordinal);
            proxy.Port = int.Parse((await line)[Start.Length..], System.Globalization.CultureInfo.InvariantCulture);
            return proxy;
        }

        public string Url(string path = "") => $"ldap://127.0.0.1:{Port}/{path}";

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => _running.WaitAsync(ScriptedServer.Patience));
            _stop.Dispose();
        }
    }

    /// <summary>Gives each line as soon as it is flushed.</summary>
    private sealed class LineWriter : StringWriter
    {
        private readonly Channel<string> _lines = Channel.CreateUnbounded<string>();

        public ChannelReader<string> Lines => _lines.Reader;

        public override Task FlushAsync()
        {
            var text = ToString();
            GetStringBuilder().Clear();
            foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                _lines.Writer.TryWrite(line);
            }

            return Task.CompletedTask;
        }
    }
}
