using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Live;

/// <summary>
/// Large answers, many instances, large parameters, events and refusals of Windows, on each way to it: itself over HTTP and
/// HTTPS, through the proxies of this repository and <see cref="TestGateway"/>, and over DCOM. The variables are those of
/// the other live tests.
/// </summary>
public class RouteTests
{
    private const uint LocalMachine = 0x8000_0002;
    private const string Registry = "StdRegProv";
    private const string EventQuery =
        "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'PING.EXE'";

    public enum Route
    {
        Http,
        HttpKerberos,
        Https,
        Proxy,
        ProxyHttps,
        ProxyKerberosHttpsUpstream,
        Gateway,
        GatewayInjection,
        GatewayInjectionKerberos,
        GatewayInjectionHttps,
    }

    public enum DcomRoute
    {
        Direct,
        Proxy,
        Gateway,
        GatewayInjection,
    }

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static NetworkCredential Credential()
    {
        var user = Variable("IRONWMI_TEST_USER").Split('\\', 2);
        return new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : "");
    }

    /// <summary>The options of a client on the route, and what it goes through.</summary>
    private static (WinRmOptions Options, IAsyncDisposable? Proxy) Open(Route route, NetworkCredential account)
    {
        var isHttps = route is Route.Https or Route.ProxyKerberosHttpsUpstream or Route.GatewayInjectionHttps;
        var isKerberos = route is Route.HttpKerberos or Route.ProxyKerberosHttpsUpstream;
        var server = new WinRmOptions
        {
            ServerName = Variable(isHttps ? "IRONWMI_WINRM_HTTPS_SERVER" : "IRONWMI_WINRM_SERVER").Split(':')[0],
            Credential = account,
            UseTls = isHttps,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
            Authentication = isKerberos ? WinRmAuthentication.Kerberos : WinRmAuthentication.Negotiate,
            KdcUrl = isKerberos ? new Uri(Variable("IRONWMI_TEST_KDC")) : null,
        };
        switch (route)
        {
            case Route.Http or Route.HttpKerberos or Route.Https:
                return (server, null);
            case Route.Gateway:
                return (server with { Connector = TestGateway.Connector("winrm-http") }, null);
            case Route.GatewayInjection or Route.GatewayInjectionKerberos or Route.GatewayInjectionHttps:
                return (server with
                {
                    // The client speaks HTTP to the gateway in any case.
                    UseTls = false,
                    Port = isHttps ? 5986 : 5985,
                    Credential = null,
                    Authentication = route == Route.GatewayInjectionKerberos
                        ? WinRmAuthentication.Kerberos
                        : WinRmAuthentication.Ntlm,
                    Connector = TestGateway.Connector(isHttps ? "winrm-https" : "winrm-http", account),
                }, null);
        }

        using var certificates = new Certificates();
        var options = new WinRmServerOptions
        {
            Accounts = [new NetworkCredential("alice", TestServer.Password, "TEST")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Certificate = route == Route.ProxyHttps
                ? SslStreamCertificateContext.Create(certificates.Issue("proxy", "localhost"), null, offline: true)
                : null,
        };
        var proxy = new TestServer(
            new WinRmProxy(server with { SecurityContextFactory = SspiSecurityContextFactory.Instance }, new AllowAll()),
            options);
        return (proxy.Client() with { TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true } }, proxy);
    }

    private static CimValue Text(string value) => new CimValue.String(value);

    private static CimValue Bytes(byte[] value) =>
        new CimValue.Array([.. value.Select(octet => (CimValue)new CimValue.Uint8(octet))]);

    private static byte[] Bytes(CimValue? value) =>
        [.. Assert.IsType<CimValue.Array>(value).Items.Select(item => Assert.IsType<CimValue.Uint8>(item).Value)];

    /// <summary>What XML escapes or changes, over the size of one packet, message or chunk.</summary>
    private static string LongText(int length) =>
        string.Concat(Enumerable.Repeat("<&>\"' \u00e9\u4e2d\U0001F600\t\r\n]]> ", length / 20 + 1));

    private static byte[] Random(int length)
    {
        var octets = new byte[length];
        new Random(1).NextBytes(octets);
        return octets;
    }

    [SkippableTheory]
    [InlineData(Route.Http)]
    [InlineData(Route.HttpKerberos)]
    [InlineData(Route.Https)]
    [InlineData(Route.Proxy)]
    [InlineData(Route.ProxyHttps)]
    [InlineData(Route.ProxyKerberosHttpsUpstream)]
    [InlineData(Route.Gateway)]
    [InlineData(Route.GatewayInjection)]
    [InlineData(Route.GatewayInjectionKerberos)]
    [InlineData(Route.GatewayInjectionHttps)]
    public async Task WinRm(Route route)
    {
        var (options, proxy) = Open(route, Credential());
        await using (proxy)
        {
            await using var client = new WinRmClient(options);

            // Answers as large as Windows makes them.
            await using var large = new WinRmClient(options) { BatchSize = 5000, MaxEnvelopeSize = 8 * 1024 * 1024 };
            var threads = await large.QueryTypedAsync("SELECT * FROM Win32_Thread").ToListAsync();
            Assert.InRange(threads.Count, 500, int.MaxValue);
            Assert.All(threads, thread => Assert.IsType<CimValue.Uint32>(thread.Get("ThreadState")));

            // Many small ones.
            await using var small = new WinRmClient(options) { BatchSize = 3 };
            var services = await client.QueryAsync("SELECT Name FROM Win32_Service").ToListAsync();
            Assert.Equal(services.Count, await small.QueryAsync("SELECT * FROM Win32_Service").CountAsync());

            // Several at once.
            var counts = await Task.WhenAll(Enumerable.Range(0, 4).Select(
                _ => client.QueryAsync("SELECT * FROM Win32_Service").CountAsync().AsTask()));
            Assert.All(counts, count => Assert.Equal(services.Count, count));

            var key = $@"SOFTWARE\IronWmiTest{Environment.ProcessId}{route}";
            await CheckRegistryAsync(key, 12_000, async (method, parameters) =>
            {
                var output = await large.InvokeTypedAsync(Registry, null, method, parameters);
                return name => output.Single(p => p.Name == name).Value;
            });

            await using (var events = await client.SubscribeAsync(EventQuery))
            {
                await client.InvokeTypedAsync(
                    "Win32_Process", null, "Create", [("CommandLine", Text("ping.exe -n 8 127.0.0.1"))]);
                var count = 0;
                for (var i = 0; i < 5 && count == 0; i++)
                {
                    count = (await events.NextAsync(TimeSpan.FromSeconds(5))).Count;
                }

                Assert.NotEqual(0, count);
            }

            var error = await Assert.ThrowsAnyAsync<Exception>(
                async () => await client.QueryAsync("SELECT * FROM Win32_Nope").ToListAsync());
            Assert.Equal(0x8033_801A, (uint)WmiError.HResultOf(error));

            // Which the client goes on after.
            Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());

            var nobody = new NetworkCredential("ironwmi-nobody", "wrong", Credential().Domain);
            if (options.Credential is null)
            {
                // The server refuses what the gateway injects.
                (options, _) = Open(route, nobody);
                await using var client2 = new WinRmClient(options);
                await Assert.ThrowsAnyAsync<Exception>(() => client2.IdentifyAsync());
                return;
            }

            await using var refused = new WinRmClient(
                options with { Credential = nobody, Authentication = WinRmAuthentication.Ntlm });
            error = await Assert.ThrowsAnyAsync<Exception>(() => refused.ConnectAsync());
            Assert.Equal(WmiError.AccessDenied, WmiError.HResultOf(error));
        }
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, DcomRoute.Direct)]
    [InlineData(SecurityPackage.Kerberos, DcomRoute.Direct)]
    [InlineData(SecurityPackage.Ntlm, DcomRoute.Proxy)]
    [InlineData(SecurityPackage.Kerberos, DcomRoute.Proxy)]
    [InlineData(SecurityPackage.Ntlm, DcomRoute.Gateway)]
    [InlineData(SecurityPackage.Ntlm, DcomRoute.GatewayInjection)]
    [InlineData(SecurityPackage.Kerberos, DcomRoute.GatewayInjection)]
    public async Task Dcom(SecurityPackage package, DcomRoute route)
    {
        var name = Variable("IRONWMI_TEST_SERVER");
        var kdc = package == SecurityPackage.Kerberos ? new Uri(Variable("IRONWMI_TEST_KDC")) : null;
        var options = new WmiClientOptions
        {
            ServerName = name,
            Credential = Credential(),
            Authentication = package,
            KdcUrl = kdc,
        };
        DcomProxyHost? proxy = null;
        if (route == DcomRoute.Proxy)
        {
            proxy = new DcomProxyHost(new DcomUpstream(name, new RpcConnectionOptions
            {
                Credential = Credential(),
                Package = package,
                KdcUrl = kdc,
                TargetName = $"host/{name}",
            }));
            options = proxy.Client(135);
        }
        else if (route != DcomRoute.Direct)
        {
            var isInjected = route == DcomRoute.GatewayInjection;
            options = options with
            {
                Credential = isInjected ? null : options.Credential,
                KdcUrl = isInjected ? null : kdc,
                Connector = TestGateway.Connector("msrpc", isInjected ? Credential() : null),
            };
        }

        await using (proxy)
        {
            await using var client = await WmiClient.ConnectAsync(options with { BatchSize = 5000 });
            var threads = await client.QueryAsync("SELECT * FROM Win32_Thread").ToListAsync();
            Assert.InRange(threads.Count, 500, int.MaxValue);
            Assert.All(threads, thread => Assert.IsType<CimValue.Uint32>(thread.Get("ThreadState")));

            await using var small = await WmiClient.ConnectAsync(options with { BatchSize = 3 });
            var services = await client.QueryAsync("SELECT Name FROM Win32_Service").ToListAsync();
            var counts = await Task.WhenAll(Enumerable.Range(0, 4).Select(
                _ => small.QueryAsync("SELECT * FROM Win32_Service").CountAsync().AsTask()));
            Assert.All(counts, count => Assert.Equal(services.Count, count));

            // More than one fragment each way.
            var key = $@"SOFTWARE\IronWmiTest{Environment.ProcessId}{package}{route}";
            await CheckRegistryAsync(key, 400_000, async (method, parameters) =>
            {
                var output = await client.InvokeAsync(Registry, method, parameters);
                return property => output!.Get(property);
            });

            await using (var events = await client.SubscribeAsync(EventQuery))
            {
                await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text("ping.exe -n 8 127.0.0.1"))]);
                Assert.NotEmpty(await events.NextAsync(TimeSpan.FromSeconds(20)));
            }

            var error = await Assert.ThrowsAsync<WmiException>(
                async () => await client.QueryAsync("SELECT * FROM Win32_Nope").ToListAsync());
            Assert.Equal(WbemStatus.InvalidClass, error.Status);
            Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());

            var nobody = new NetworkCredential("ironwmi-nobody", "wrong", Credential().Domain);
            if (options.Credential is null)
            {
                // The server refuses what the gateway injects.
                options = options with { Connector = TestGateway.Connector("msrpc", nobody) };
                await Assert.ThrowsAnyAsync<Exception>(() => WmiClient.ConnectAsync(options));
                return;
            }

            var refused = options with { Credential = nobody, Authentication = SecurityPackage.Ntlm };
            Assert.Equal(
                WmiError.AccessDenied,
                WmiError.HResultOf(await Assert.ThrowsAnyAsync<Exception>(() => WmiClient.ConnectAsync(refused))));
        }
    }

    /// <summary>Writes large values in a key of its own, reads them back, and removes the key.</summary>
    private static async Task CheckRegistryAsync(
        string key,
        int size,
        Func<string, IReadOnlyList<(string Name, CimValue Value)>, Task<Func<string, CimValue?>>> callAsync)
    {
        async Task<Func<string, CimValue?>> InvokeAsync(string method, params (string, CimValue)[] parameters)
        {
            var output = await callAsync(
                method, [("hDefKey", new CimValue.Uint32(LocalMachine)), ("sSubKeyName", Text(key)), .. parameters]);
            Assert.Equal(new CimValue.Uint32(0), output("ReturnValue"));
            return output;
        }

        var (octets, text) = (Random(size), LongText(size));
        await InvokeAsync("CreateKey");
        try
        {
            await InvokeAsync("SetBinaryValue", ("sValueName", Text("b")), ("uValue", Bytes(octets)));
            Assert.Equal(octets, Bytes((await InvokeAsync("GetBinaryValue", ("sValueName", Text("b"))))("uValue")));
            await InvokeAsync("SetStringValue", ("sValueName", Text("s")), ("sValue", Text(text)));
            Assert.Equal(Text(text), (await InvokeAsync("GetStringValue", ("sValueName", Text("s"))))("sValue"));
        }
        finally
        {
            await InvokeAsync("DeleteKey");
        }
    }
}
