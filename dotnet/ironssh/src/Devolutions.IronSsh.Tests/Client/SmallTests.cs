using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The handshake of SOCKS, the <c>DISPLAY</c> variable, configuration files, and options.</summary>
public class SmallTests
{
    [Theory]
    [InlineData("0502020005010003076578616d706c6501bb", 5, "example", 443, "0500")]
    [InlineData("050100050100010a0000010016", 5, "10.0.0.1", 22, "0500")]
    [InlineData("0501000501000400000000000000000000000000000001" + "0050", 5, "::1", 80, "0500")]
    [InlineData("040100167f0000017573657200", 4, "127.0.0.1", 22, "")]
    [InlineData("0401000700000001006563686f00", 4, "echo", 7, "")]
    public async Task SocksRequests(string input, byte version, string host, ushort port, string answer)
    {
        var (request, output) = await HandshakeAsync(Convert.FromHexString(input));
        Assert.Equal(new SocksRequest(version, host, port), request);
        Assert.Equal(answer, output);
    }

    [Theory]
    [InlineData("050102", "05ff")] // Only with a password.
    [InlineData("050100050200017f0000010016", "050005070001000000000000")] // BIND.
    [InlineData("0501000501000900", "050005080001000000000000")] // An unknown type of address.
    [InlineData("050100040100017f0000010016", "0500")]
    [InlineData("05010005010003" + "02ffff0016", "0500")] // Not UTF-8.
    [InlineData("040200167f00000100", "005b000000000000")]
    [InlineData("03", "")]
    [InlineData("0401", "")] // Cut short.
    public async Task SocksRefusals(string input, string answer)
    {
        var (request, output) = await HandshakeAsync(Convert.FromHexString(input));
        Assert.Null(request);
        Assert.Equal(answer, output);
    }

    [Fact]
    public async Task LongSocksFields()
    {
        var (request, _) = await HandshakeAsync([4, 1, 0, 7, 0, 0, 0, 1, .. Enumerable.Repeat((byte)'a', 300), 0]);
        Assert.Null(request);
    }

    /// <summary>A client that stops anywhere in its handshake, and leaves its connection open, kept it for good.</summary>
    [Theory]
    [InlineData("05010005010003046563686f0007")]
    [InlineData("0401000700000001757365720065636800")]
    public async Task UnfinishedSocksHandshakes(string input)
    {
        var bytes = Convert.FromHexString(input);
        await Task.WhenAll(Enumerable.Range(0, bytes.Length).Select(async length =>
        {
            var (ours, theirs) = DuplexStream.Create();
            await using var _ = ours;
            await using var __ = theirs;
            await theirs.WriteAsync(bytes.AsMemory(0, length));
            var accepting = SocksRequest.AcceptAsync(ours, CancellationToken.None, TimeSpan.FromMilliseconds(200));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => accepting.WaitAsync(ClientFixture.Limit));
        }));
    }

    private static async Task<(SocksRequest? Request, string Output)> HandshakeAsync(byte[] input)
    {
        var (ours, theirs) = DuplexStream.Create();
        await theirs.WriteAsync(input);
        theirs.EndWriting();
        SocksRequest? request = null;
        try
        {
            request = await SocksRequest.AcceptAsync(ours, CancellationToken.None);
        }
        catch (Exception e) when (e is InvalidDataException or EndOfStreamException)
        {
        }

        await ours.DisposeAsync();
        using var output = new MemoryStream();
        await theirs.CopyToAsync(output);
        return (request, Convert.ToHexString(output.ToArray()).ToLowerInvariant());
    }

    /// <summary>Also Rust, round 6: a host in brackets, and the socket path of macOS.</summary>
    [Theory]
    [InlineData(":0", "127.0.0.1", 6000, "/tmp/.X11-unix/X0", 0u)]
    [InlineData("unix:1.2", "127.0.0.1", 6001, "/tmp/.X11-unix/X1", 2u)]
    [InlineData("localhost:10.1", "localhost", 6010, null, 1u)]
    [InlineData("::1:2", "::1", 6002, null, 0u)]
    [InlineData("[::1]:2.1", "::1", 6002, null, 1u)]
    [InlineData("/tmp/launch-x/org.xquartz:0", "127.0.0.1", 6000, "/tmp/launch-x/org.xquartz:0", 0u)]
    [InlineData("/tmp/launch-x/org.xquartz:0.1", "127.0.0.1", 6000, "/tmp/launch-x/org.xquartz:0", 1u)]
    public void Displays(string text, string host, int port, string? path, uint screen)
    {
        Assert.True(X11Display.TryParse(text, out var display));
        Assert.Equal(new X11Display(host, port, path, screen), display);
    }

    [Theory]
    [InlineData("nodisplay")]
    [InlineData(":x")]
    [InlineData(":0.x")]
    [InlineData(":-1")]
    [InlineData(":60000")]
    public void NotDisplays(string text) => Assert.False(X11Display.TryParse(text, out _));

    [Theory]
    [InlineData("*", "anything", true)]
    [InlineData("*.conf", "a.conf", true)]
    [InlineData("*.conf", "a.confx", false)]
    [InlineData("?-[0-9]", "a-5", true)]
    [InlineData("?-[0-9]", "a-x", false)]
    [InlineData("[!a-c]x", "dx", true)]
    [InlineData("[^a-c]x", "bx", false)]
    [InlineData("[]a]", "]", true)]
    [InlineData("[]a]", "b", false)]
    [InlineData("[a-]", "-", true)]
    [InlineData("a[b", "a[b", true)]
    [InlineData("a*b*c", "aXbYbc", true)]
    [InlineData("", "a", false)]
    public void Wildcards(string pattern, string name, bool matches) =>
        Assert.Equal(matches, SshConfigFile.MatchesWildcard(pattern, name));

    /// <summary>Includes with wildcards, in order; hidden files are left out, and bytes that are not UTF-8 do no harm.</summary>
    [Fact]
    public void ConfigurationFiles()
    {
        var directory = Directory.CreateTempSubdirectory("ironssh");
        try
        {
            string Write(string name, string text)
            {
                var path = Path.Combine(directory.FullName, name);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllBytes(path, Encoding.Latin1.GetBytes(text));
                return path;
            }

            Write("conf.d/20-b.conf", "Host b\n  User second\n  Port 22\n");
            Write("conf.d/10-a.conf", "# d\u00e9j\u00e0 vu\nHost b\n  User first\n");
            Write("conf.d/.05-a.conf", "Host b\n  User hidden\n");
            Write("conf.d/30-c.txt", "Host b\n  Port 33\n");
            var path = Write("config", $"Include \"{directory.FullName.Replace('\\', '/')}/conf.d/*.conf\"\nHost *\n  Port 44\n  Nonsense x\n");
            var config = SshConfigFile.Load(path, out var warnings);
            Assert.Single(warnings);
            var host = config.Resolve("b");
            Assert.Equal(("first", 22), (host.User, host.Port ?? 0));
            Assert.Throws<FileNotFoundException>(() => SshConfigFile.Load(path + "x", out _));
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public void HomeDirectory()
    {
        var home = SshConfigFile.ExpandHome("~");
        Assert.NotEqual("~", home);
        Assert.StartsWith(home, SshConfigFile.DefaultPath);
        Assert.Equal("~other/x", SshConfigFile.ExpandHome("~other/x"));
        Assert.Equal("/etc/x", SshConfigFile.ExpandHome("/etc/x"));
    }

    [Fact]
    public void PrintingShowsNoSecret()
    {
        var kerberos = new SshKerberosOptions(new NetworkCredential("user", "hunter2"), "server.example")
        {
            KdcUrl = new Uri("https://user:hunter2@gateway.example:7171/jet/KdcProxy/token-hunter2"),
        };
        var options = ClientFixture.Options("hunter2") with { Kerberos = kerberos };
        Assert.DoesNotContain("hunter2", options.ToString());
        Assert.Contains("https://gateway.example:7171", kerberos.ToString());
    }

    /// <summary>A Kerberos context that fails leaves the other methods, and its error is not lost.</summary>
    [Fact]
    public async Task AFailedKerberosContext()
    {
        var options = ClientFixture.Options();
        options = options with
        {
            Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic, AuthMethodKind.Password] },
            Kerberos = new SshKerberosOptions(new NetworkCredential("user", "x"), "server") { ContextFactory = new NoContexts() },
        };
        var server = ClientFixture.ServerConfig() with { AcceptGssapi = true };
        await using (var client = await ClientFixture.ConnectAsync(server, options))
        {
            Assert.Equal(("password\n", 0u), await client.RunAsync("echo password"));
        }

        options = options with { Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] } };
        var error = await Assert.ThrowsAsync<SshException>(() => ClientFixture.ConnectAsync(server, options));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
        Assert.Contains("no KDC here", error.Message);
    }

    private sealed class NoContexts : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            throw new SecurityContextException(SecurityError.Other, "no KDC here");

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
