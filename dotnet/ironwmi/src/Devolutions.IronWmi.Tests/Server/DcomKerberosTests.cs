using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Proxy;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>Kerberos clients of the DCOM server and proxy, with the tickets of a KDC in memory.</summary>
[Collection(NativeHttpTests.Name)]
public class DcomKerberosTests
{
    private const string Query = "SELECT * FROM Win32_Process";

    private static readonly KerberosServiceKey Key = ServiceKey("host/testserver");

    /// <summary>The account's password is not that of the user: Kerberos does not check it.</summary>
    private static readonly NetworkCredential Account = new("alice", "unrelated", TestKdc.Realm);

    private static KerberosServiceKey ServiceKey(string name) => new()
    {
        ServicePrincipalName = name,
        Realm = TestKdc.Realm,
        Account = new NetworkCredential("svc-dcom", "Another 7 staple ü"),
    };

    private static WmiClientOptions Client(
        WmiClientOptions options, TestKdc kdc, SecurityPackage package = SecurityPackage.Kerberos) => options with
        {
            Authentication = package,
            Credential = TestKdc.Client,
            KdcUrl = kdc.MemoryUrl,
        };

    [Theory]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy)]
    public async Task ServerAccepts(SecurityPackage package, AuthLevel level)
    {
        await using var kdc = new TestKdc { Service = Key };
        await using var host = new DcomHost(kerberosKey: Key, account: Account);
        await using var client = await WmiClient.ConnectAsync(
            Client(host.Client, kdc, package) with { AuthenticationLevel = level });
        Assert.Equal(25, await client.QueryAsync(Query).CountAsync());
        Assert.NotNull(await client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner"));
    }

    /// <summary>A valid ticket is not enough.</summary>
    [Theory]
    [InlineData("bob", TestKdc.Realm, true)]
    [InlineData("alice", "OTHER.COM", true)]
    [InlineData("alice", TestKdc.Realm, false)]
    public async Task ServerRefuses(string user, string domain, bool hasKey)
    {
        await using var kdc = new TestKdc { Service = Key };
        await using var host = new DcomHost(
            kerberosKey: hasKey ? Key : null, account: new NetworkCredential(user, "unrelated", domain));
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var client = await WmiClient.ConnectAsync(Client(host.Client, kdc));
        });
        Assert.Equal(0, host.Server.LiveObjects);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProxyInjectsCredentials(bool isKerberosUpstream)
    {
        await using var kdc = new TestKdc { Service = Key };
        await using var host = isKerberosUpstream ? new DcomHost(kerberosKey: Key, account: Account) : new DcomHost();
        var upstream = DcomProxyHost.To(host);
        if (isKerberosUpstream)
        {
            upstream = upstream with
            {
                Connection = upstream.Connection with
                {
                    Package = SecurityPackage.Kerberos,
                    Credential = TestKdc.Client,
                    KdcUrl = kdc.MemoryUrl,
                },
            };
        }

        await using var proxy = new DcomProxyHost(
            (_, _) => ValueTask.FromResult<DcomUpstream?>(upstream),
            new DeniedClassesPolicy("Win32_Tpm"),
            kerberosKey: Key,
            account: Account);
        await using var client = await WmiClient.ConnectAsync(Client(proxy.Client(host.Port), kdc));
        Assert.Equal(25, await client.QueryAsync(Query).CountAsync());
        var error = await Assert.ThrowsAsync<RpcException>(
            async () => await client.EnumerateAsync("Win32_Tpm").CountAsync());
        Assert.Equal(RpcStatus.ErrorAccessDenied, error.Status);
        Assert.All(proxy.Clients, c => Assert.Equal("alice@EXAMPLE.COM", c.Name));
        Assert.NotEmpty(proxy.Clients);
    }

    [Fact]
    public async Task ProxyRefuses()
    {
        await using var kdc = new TestKdc { Service = Key };
        await using var host = new DcomHost();
        var upstream = DcomProxyHost.To(host);
        await using var proxy = new DcomProxyHost(
            (_, _) => ValueTask.FromResult<DcomUpstream?>(upstream),
            kerberosKey: Key,
            account: new NetworkCredential("alice", "unrelated", "OTHER.COM"));
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var client = await WmiClient.ConnectAsync(Client(proxy.Client(host.Port), kdc));
        });
        Assert.Empty(proxy.Clients);
    }

    /// <summary>The Rust client.</summary>
    [SkippableTheory]
    [InlineData("alice", "kerberos", true)]
    [InlineData("alice", "negotiate", true)]
    [InlineData("bob", "kerberos", false)]
    public async Task RustClient(string account, string authentication, bool isAccepted)
    {
        var tool = Environment.GetEnvironmentVariable("IRONWMI_TEST_RUST_CLI");
        Skip.If(string.IsNullOrEmpty(tool), "IRONWMI_TEST_RUST_CLI is not set");
        var key = ServiceKey("host/localhost");
        await using var kdc = new TestKdc { Service = key };
        await using var host = new DcomHost(
            kerberosKey: key, account: new NetworkCredential(account, "unrelated", TestKdc.Realm));
        var start = new ProcessStartInfo(
            tool!,
            [
                "query", $"localhost:{host.Port}", Query, "-u", $"{TestKdc.Client.UserName}@{TestKdc.Realm}",
                "-t", "dcom", "--auth", authentication, "--kdc", kdc.Url.ToString().TrimEnd('/'),
            ])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONWMI_PASSWORD"] = TestKdc.Client.Password;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using var process = Process.Start(start)!;
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            Assert.True(isAccepted == (process.ExitCode == 0), await output + await error);
            Assert.Equal(isAccepted, (await output).Contains("p24.exe", StringComparison.Ordinal));
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
    }
}
