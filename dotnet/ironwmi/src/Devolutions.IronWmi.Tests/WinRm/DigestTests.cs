using System.Collections.Concurrent;
using System.Net;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Interop;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary>
/// HTTP Digest, and requests as a server that is not Windows takes them, such as Intel AMT: straight to the test servers, and
/// through the proxy, which has the password of the server.
/// </summary>
public class DigestTests
{
    private const string Rfc = """
        Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"
        """;

    /// <summary>The power state asked for, and the machine that the reference names.</summary>
    private const string Change =
        "10 http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem Name=ManagedSystem";

    /// <summary>The example of RFC 7616 3.9.1.</summary>
    [Theory]
    [InlineData(false, "8ca523f5e9506fed4657c9700eebdbec")]
    [InlineData(true, "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1")]
    public void RfcExample(bool hasSha256, string response)
    {
        var headers = new List<(string, string)> { ("Www-Authenticate", "Negotiate"), ("Www-Authenticate", Rfc) };
        if (hasSha256)
        {
            headers.Add(("WWW-Authenticate", Rfc.Replace("MD5", "SHA-256", StringComparison.Ordinal)));
        }

        var challenge = DigestChallenge.Best(headers)!;
        Assert.Equal(hasSha256, challenge.IsSha256);
        var field = challenge.Authorization(
            "Mufasa", "Circle of Life", "GET", "/dir/index.html", 1, "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ");
        Assert.Contains($"response=\"{response}\"", field, StringComparison.Ordinal);
        var answer = DigestAnswer.Parse(field)!;
        Assert.Equal(("Mufasa", 1u), (answer.User, answer.Count));
        Assert.True(answer.IsValid(challenge, "Circle of Life", "GET", "/dir/index.html"));
        Assert.False(answer.IsValid(challenge, "circle of life", "GET", "/dir/index.html"));
        Assert.False(answer.IsValid(challenge, "Circle of Life", "POST", "/dir/index.html"));
        Assert.False(answer.IsValid(challenge, "Circle of Life", "GET", "/"));
    }

    /// <summary>The example of RFC 2069, with the response that its erratum gives.</summary>
    [Fact]
    public void ServerWithoutQop()
    {
        const string Field = "Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"";
        var challenge = DigestChallenge.Parse(Field)!;
        Assert.Equal(challenge, DigestChallenge.Parse(challenge.Header()));
        var answer = challenge.Authorization("Mufasa", "CircleOfLife", "GET", "/dir/index.html", 1, "c");
        Assert.Contains("response=\"1949323746fe6a43ef61f9606e7febea\"", answer, StringComparison.Ordinal);
        Assert.DoesNotContain("nc=", answer, StringComparison.Ordinal);
        Assert.DoesNotContain("qop", answer, StringComparison.Ordinal);
    }

    /// <summary>A server may put all its challenges in one header field.</summary>
    [Theory]
    [InlineData("Digest realm=\"r, Basic x\", qop=\"auth, auth-int\", nonce=\"n\", Basic realm=\"b\"")]
    [InlineData("Basic realm=\"b\\\"\", Digest realm=\"r, Basic x\", qop = auth, nonce=\"n\"")]
    [InlineData("Negotiate, NTLM TlRMTVNTUAA==, Digest nonce=n, qop=\"auth\", realm=\"r, Basic x\",, Basic realm=\"b\"")]
    public void ChallengesInOneField(string field)
    {
        var challenge = DigestChallenge.Best([("WWW-Authenticate", field)]);
        Assert.Equal(new DigestChallenge("r, Basic x", "n"), challenge);
    }

    [Fact]
    public void SessionsQuotesAndCounts()
    {
        const string Field = """digest REALM="a \"b\" \\c",nonce="n" , qop=auth,algorithm=md5-sess,stale=TRUE""";
        var challenge = DigestChallenge.Parse(Field)!;
        Assert.Equal("a \"b\" \\c", challenge.Realm);
        Assert.True(challenge.IsStale);
        Assert.Equal(challenge, DigestChallenge.Parse(challenge.Header()));
        var state = new DigestState();
        Assert.Null(state.Authorization("a\"b", "p", "POST", "/wsman"));

        // A stale nonce: the password was not refused.
        Assert.True(state.Challenged(challenge, wasAnswered: true));
        for (var count = 1u; count < 3; count++)
        {
            var answer = DigestAnswer.Parse(state.Authorization("a\"b", "p", "POST", "/wsman")!)!;
            Assert.Equal(("a\"b", count), (answer.User, answer.Count));
            Assert.True(answer.IsValid(challenge, "p", "POST", "/wsman"));
        }

        Assert.False(state.Challenged(DigestChallenge.Parse(Rfc), wasAnswered: true));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Digest")]
    [InlineData("Basic realm=\"x\"")]
    [InlineData("Digest realm=\"x\"")]
    [InlineData("Digest realm=\"x\", nonce=\"n\", algorithm=MD5-sess")]
    [InlineData("Digest realm=\"x\", nonce=\"n\", qop=\"auth-int\"")]
    [InlineData("Digest realm=\"x\", nonce=\"n\", qop=\"auth\", algorithm=SHA-512-256")]
    [InlineData("Digest realm=\"x\", realm=\"y\", nonce=\"n\", qop=\"auth\"")]
    [InlineData("Digest realm=\"x\", nonce=\"n, qop=auth")]
    [InlineData("Digest realm=\"x\\")]
    [InlineData("Digest realm=")]
    [InlineData("Digest é")]
    public void WhatIsNoChallenge(string field) => Assert.Null(DigestChallenge.Parse(field));

    /// <summary>
    /// With a limit, the server closes the connection after the enumeration, which is the fourth request: the client goes on with
    /// an old nonce on the next one.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData(4)]
    public async Task StraightToTheServer(int? requestsPerConnection)
    {
        var changes = new ConcurrentQueue<string>();
        await using var server = new TestServer(
            new WmiService(Computer(changes)), Options("admin", "a secret", requestsPerConnection));
        await UseComputerAsync(Digest(server, "admin", "a secret"));
        Assert.Equal([Change], changes);
        foreach (var (user, password) in new[] { ("admin", "A secret"), ("other", "a secret") })
        {
            await using var client = new WinRmClient(Digest(server, user, password));
            var error = await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
            Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
        }
    }

    [Fact]
    public async Task ServerWithoutDigest()
    {
        await using var server = new TestServer(new WmiService(TestRepository.CreateSmall()));
        await using var client = new WinRmClient(Digest(server, "alice", TestServer.Password));
        var error = await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationNotOffered, error.Error);
    }

    [Fact]
    public async Task ThroughTheProxy()
    {
        var changes = new ConcurrentQueue<string>();
        await using var server = new TestServer(new WmiService(Computer(changes)), Options("admin", "a secret"));
        var policy = new NoOptIn();
        await using var proxy = new TestServer(
            new WinRmProxy(Digest(server, "admin", "a secret"), policy), Options("alice", "proxy secret"));
        await UseComputerAsync(Digest(proxy, "alice", "proxy secret"));
        Assert.Equal([Change], changes);
        await using var client = new WinRmClient(Digest(proxy, "alice", "proxy secret"));
        var refused = await Assert.ThrowsAnyAsync<Exception>(() => client.GetAsync("IPS_OptInService", null));
        Assert.Contains("not this one", refused.ToString(), StringComparison.Ordinal);
        foreach (var envelope in policy.Envelopes)
        {
            foreach (var extra in new[] { "msftwinrm", "MaxEnvelopeSize", "Locale", "OptionSet", "xsi:nil" })
            {
                Assert.DoesNotContain(extra, envelope, StringComparison.Ordinal);
            }
        }
    }

    /// <summary>The Rust server offers Digest over TLS.</summary>
    [SkippableFact]
    public async Task RustServerOverTls()
    {
        using var server = await RustServer.StartAsync();
        var options = new WinRmOptions
        {
            ServerName = "127.0.0.1",
            Port = server.HttpsPort,
            UseTls = true,
            TlsOptions = new() { CertificateAuthorities = [server.Certificate] },
            Authentication = WinRmAuthentication.Digest,
            Credential = new NetworkCredential("alice", RustServer.Password),
        };
        await using (var client = new WinRmClient(options))
        {
            Assert.NotEmpty(await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync());
        }

        await using var wrong = new WinRmClient(options with { Credential = new NetworkCredential("alice", "wrong") });
        var error = await Assert.ThrowsAsync<WinRmException>(() => wrong.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
    }

    /// <summary>What a remote control of computers does with Intel AMT.</summary>
    private static async Task UseComputerAsync(WinRmOptions options)
    {
        await using var client = new WinRmClient(options);
        var kvm = await client.GetAsync("CIM_KVMRedirectionSAP", null);
        Assert.Equal("6", kvm.Text("EnabledState"));
        var power = await client.EnumerateAsync(
            "CIM_AssociatedPowerManagementService", new EnumerateOptions { Optimize = false, MaxElements = 1 }).ToListAsync();
        Assert.Equal(["2", "8"], power.Select(p => p.Text("PowerState")));

        var machine = Reference.At(WmiInspect.StandardResourceUri("CIM_ComputerSystem")!, [("Name", "ManagedSystem")]);
        var output = await client.InvokeAsync(
            "CIM_PowerManagementService",
            null,
            "RequestPowerStateChange",
            [("PowerState", Value.Text("10")), ("ManagedElement", new Value.ReferenceValue(machine))]);
        Assert.Equal("0", output.Text("ReturnValue"));

        var boot = await client.GetAsync("AMT_BootSettingData", null);
        await client.PutAsync(
            "AMT_BootSettingData",
            null,
            [.. boot.Properties.Select(p => p.Name == "UseSOL" ? (p.Name, Value.Text("true")) : (p.Name, p.Value))]);
        Assert.Equal("true", (await client.GetAsync("AMT_BootSettingData", null)).Text("UseSOL"));
    }

    private static Repository Computer(ConcurrentQueue<string> changes)
    {
        var repository = new Repository();
        foreach (var instance in new[]
        {
            Instance.New("CIM_KVMRedirectionSAP", "").With("EnabledState", Value.Text("6")),
            Instance.New("CIM_AssociatedPowerManagementService", "").With("PowerState", Value.Text("2")),
            Instance.New("CIM_AssociatedPowerManagementService", "").With("PowerState", Value.Text("8")),
            Instance.New("IPS_OptInService", "").With("OptInRequired", Value.Text("1")),
            Instance.New("AMT_BootSettingData", "")
                .With("InstanceID", Value.Text("Intel(r) AMT:BootSettingData 0"))
                .With("UseSOL", Value.Text("false"))
                .With("RSEPassword", Value.Null),
        })
        {
            repository.Add(TestRepository.Namespace, instance);
        }

        repository.OnMethod(TestRepository.Namespace, "CIM_PowerManagementService", "RequestPowerStateChange", call =>
        {
            var machine = Assert.IsType<Value.ReferenceValue>(call.Input.Get("ManagedElement")).Reference;
            var selectors = string.Join(',', machine.Selectors.Select(s => $"{s.Name}={s.Value}"));
            changes.Enqueue($"{call.Input.Text("PowerState")} {machine.ResourceUri} {selectors}");
            return [("ReturnValue", Value.Text("0"))];
        });
        return repository;
    }

    private static WinRmServerOptions Options(string user, string password, int? requestsPerConnection = null)
    {
        var options = TestServer.Options(user, password);
        return new()
        {
            Accounts = options.Accounts,
            SecurityContextFactory = options.SecurityContextFactory,
            AllowDigest = true,
            AllowUnencrypted = true,
            RequestsPerConnection = requestsPerConnection,
        };
    }

    private static WinRmOptions Digest(TestServer server, string user, string password) =>
        server.Client(user, password) with
        {
            Authentication = WinRmAuthentication.Digest,
            SecurityContextFactory = null,
        };

    /// <summary>Refuses one class, and keeps the requests.</summary>
    private sealed class NoOptIn : IWinRmPolicy
    {
        public ConcurrentQueue<string> Envelopes { get; } = [];

        public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
        {
            Envelopes.Enqueue(envelope);
            return request.Class == "IPS_OptInService" ? Decision.Deny("not this one") : Decision.Allow;
        }
    }
}
