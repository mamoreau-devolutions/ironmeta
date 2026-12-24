using System.Net;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Interop;

/// <summary>The C# client against the Rust server.</summary>
public class WinRmClientTests
{
    private static WinRmOptions Http(RustServer server) => new()
    {
        ServerName = "127.0.0.1",
        Port = server.WinRmPort,
        Authentication = WinRmAuthentication.Ntlm,
        Credential = RustServer.Account,
    };

    private static WinRmOptions Https(RustServer server) => Http(server) with
    {
        Port = server.HttpsPort,
        UseTls = true,
        TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [server.Certificate], ExcludeSystemRoots = true },
    };

    [SkippableFact]
    public async Task QueriesAndMethods()
    {
        using var server = await RustServer.StartAsync();
        await using var client = new WinRmClient(Http(server));
        var os = Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal("ironwmi test OS", os.Text("Caption"));

        // Several pages.
        Assert.Equal(250, (await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync()).Count);

        // A caller that stops early.
        Assert.Equal("p0.exe", (await client.QueryAsync("SELECT * FROM Win32_Process").FirstAsync()).Text("Name"));
        var typed = Assert.Single(await client.QueryTypedAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal(new CimValue.Uint32(3), typed.Get("NumberOfUsers"));
        Assert.Equal(new CimValue.DateTime("20261220084529.557429-300"), typed.Get("LastBootUpTime"));
        Assert.Equal(new CimValue.Array([new CimValue.String("en-US")]), typed.Get("MUILanguages"));

        var process = await client.GetAsync("Win32_Process", [("Handle", "1003")]);
        Assert.Equal("p3.exe", process.Text("Name"));
        var output = await client.InvokeTypedAsync("Win32_Process", [("Handle", "1003")], "getowner");
        Assert.Equal(("ReturnValue", (CimValue?)new CimValue.Uint32(0)), output[0]);
        Assert.Equal(("User", (CimValue?)new CimValue.String("owner-of-p3.exe")), output[1]);
        output = await client.InvokeTypedAsync(
            "Win32_Process",
            null,
            "Create",
            [("CommandLine", new CimValue.String("notepad.exe"))]);
        Assert.Equal(("ProcessId", (CimValue?)new CimValue.Uint32(4242)), output[1]);

        var fault = await Assert.ThrowsAsync<WsManFaultException>(() => client.GetClassAsync("Win32_Nothing"));

        // As Windows, which gives no reason here.
        Assert.Equal(("w:InternalError", ""), (fault.Fault.Subcode, fault.Fault.Reason));
        Assert.Contains("Win32_Nothing", fault.Fault.Message, StringComparison.Ordinal);
        Assert.NotEmpty((await client.IdentifyAsync()).ProductVersion);
    }

    [SkippableFact]
    public async Task CredSsp()
    {
        using var server = await RustServer.StartAsync();
        var options = Http(server) with { Authentication = WinRmAuthentication.CredSsp, AllowNtlmDelegation = true };
        await using (var client = new WinRmClient(options))
        {
            Assert.Equal(250, (await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync()).Count);

            // Sealed in several parts.
            var name = new string('n', 40_000);
            var reference = await client.CreateAsync(
                "Win32_Environment",
                [("Name", Value.Text(name)), ("UserName", Value.Text("u")), ("VariableValue", Value.Text("1"))]);
            Assert.Equal(name, (await client.GetAsync("Win32_Environment", reference.Selectors)).Text("Name"));
        }

        await using var refused = new WinRmClient(options with { Credential = new NetworkCredential("alice", "wrong", "TEST") });
        var error = await Assert.ThrowsAsync<WinRmException>(() => refused.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationFailed, error.Error);

        // The server has no Kerberos.
        await using var ntlm = new WinRmClient(options with { AllowNtlmDelegation = false });
        await Assert.ThrowsAsync<AuthenticationException>(() => ntlm.ConnectAsync());

        await using var notOffered = new WinRmClient(Https(server) with { Authentication = WinRmAuthentication.CredSsp });
        error = await Assert.ThrowsAsync<WinRmException>(() => notOffered.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationNotOffered, error.Error);
    }

    [SkippableFact]
    public async Task CreatePutDelete()
    {
        using var server = await RustServer.StartAsync();
        await using var client = new WinRmClient(Http(server));
        var reference = await client.CreateAsync(
            "Win32_Environment",
            [("Name", Value.Text("A<b>&\"'\r\n\t\u00e9\ud83d\ude00")), ("UserName", Value.Text("u")), ("VariableValue", Value.Text("1"))]);
        Assert.Equal(2, reference.Selectors.Count);
        var changed = await client.PutAsync("Win32_Environment", reference.Selectors, [("VariableValue", Value.Text("2"))]);
        Assert.Equal("2", changed.Text("VariableValue"));
        await client.DeleteAsync("Win32_Environment", reference.Selectors);
        await Assert.ThrowsAsync<WsManFaultException>(() => client.GetAsync("Win32_Environment", reference.Selectors));
    }

    [SkippableFact]
    public async Task Subscriptions()
    {
        using var server = await RustServer.StartAsync();
        await using var client = new WinRmClient(Http(server));
        await using var events = await client.SubscribeAsync(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1",
            TimeSpan.FromMinutes(2));
        Assert.NotNull(events.Lifetime);
        Assert.Empty(await events.NextAsync(TimeSpan.FromMilliseconds(100)));
        await events.UnsubscribeAsync();
    }

    [SkippableTheory]
    [InlineData(WinRmAuthentication.Negotiate)]
    [InlineData(WinRmAuthentication.Ntlm)]
    [InlineData(WinRmAuthentication.Basic)]
    public async Task HttpsWithChannelBinding(WinRmAuthentication authentication)
    {
        using var server = await RustServer.StartAsync();
        var options = Https(server) with { Authentication = authentication };
        await using (var client = new WinRmClient(options))
        {
            Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        }

        if (authentication == WinRmAuthentication.Basic)
        {
            return;
        }

        // The server requires the binding.
        await using var unbound = new WinRmClient(options with { ChannelBinding = false });
        var error = await Assert.ThrowsAsync<WinRmException>(() => unbound.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
    }

    [SkippableFact]
    public async Task CertificatesAreChecked()
    {
        using var server = await RustServer.StartAsync();
        await using (var client = new WinRmClient(Https(server) with { TlsOptions = new WinRmTlsOptions() }))
        {
            await Assert.ThrowsAnyAsync<System.Security.Authentication.AuthenticationException>(() => client.ConnectAsync());
        }

        // The user may take longer to answer than the connection may take.
        var asked = 0;
        await using var asking = new WinRmClient(Https(server) with
        {
            ConnectTimeout = TimeSpan.FromSeconds(3),
            TlsOptions = new WinRmTlsOptions
            {
                CertificateValidationCallback = (_, certificate, _, _) =>
                {
                    asked++;
                    Thread.Sleep(3500);
                    return certificate!.GetCertHashString() == server.Certificate.Thumbprint;
                },
            },
        });
        await asking.ConnectAsync();
        Assert.Equal(1, asked);
    }

    [SkippableFact]
    public async Task WrongPasswords()
    {
        using var server = await RustServer.StartAsync();
        foreach (var authentication in new[] { WinRmAuthentication.Ntlm, WinRmAuthentication.Negotiate, WinRmAuthentication.Basic })
        {
            await using var client = new WinRmClient(Https(server) with
            {
                Authentication = authentication,
                Credential = new NetworkCredential("alice", "wrong"),
            });
            var error = await Assert.ThrowsAsync<WinRmException>(() => client.IdentifyAsync());
            Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
        }

        await using var kerberos = new WinRmTransport(Http(server) with { Authentication = WinRmAuthentication.Basic, AllowCleartextPassword = true });
        var refused = await Assert.ThrowsAsync<WinRmException>(() => kerberos.SendAsync(Request.IdentifyEnvelope()));
        Assert.Equal(WinRmError.AuthenticationNotOffered, refused.Error);
    }

    [SkippableFact]
    public async Task IdentifiesWithoutCredentials()
    {
        using var server = await RustServer.StartAsync();
        var identity = await WinRmTransport.IdentifyAsync(new WinRmOptions { ServerName = "127.0.0.1", Port = server.WinRmPort });
        Assert.NotEmpty(identity.ProductVendor);
        Assert.Empty(identity.SecurityProfiles);
    }

    [SkippableFact]
    public async Task ConcurrentRequestsShareConnections()
    {
        using var server = await RustServer.StartAsync();
        await using var transport = new WinRmTransport(Http(server) with
        {
            MaxConnections = 3,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        var client = new WinRmClient(transport, "root/cimv2");
        var names = await Task.WhenAll(Enumerable.Range(0, 40).Select(async i =>
            (await client.GetAsync("Win32_Process", [("Handle", $"{1000 + i}")])).Text("Name")));
        Assert.Equal(Enumerable.Range(0, 40).Select(i => $"p{i}.exe"), names);
    }
}
