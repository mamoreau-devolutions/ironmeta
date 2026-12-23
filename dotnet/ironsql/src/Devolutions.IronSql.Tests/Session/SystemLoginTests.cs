using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Logins of given accounts with Windows' own security library.</summary>
public sealed class SystemLoginTests
{
    private const string Password = "Correct horse 9 battery";

    /// <summary>A pool opens several connections of one account at once: none disturbs another.</summary>
    [SkippableTheory]
    [InlineData(SspiPackage.Ntlm)]
    [InlineData(SspiPackage.Negotiate)]
    public async Task One_account_logs_in_on_many_connections_at_once(SspiPackage package)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        await using var server = new EchoServer();
        await using var proxy = ProxyFixture.Terminate(
            new SqlProxyOptions { Upstream = ProxyFixture.UpstreamConfig(server.Address) },
            accounts: new LoginAccounts
            {
                WindowsUsers = [new NetworkCredential("alice", Password, "EXAMPLE")],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
        var config = ProxyFixture.ClientConfig(proxy.Address) with
        {
            Credentials = new SqlCredentials.Integrated(new SspiCredentials
            {
                Package = package,
                Backend = SecurityBackend.System,
                UserName = "alice",
                Domain = "EXAMPLE",
                Password = Password,
                ChannelBinding = true,
            }),
        };
        var failures = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            var failed = new List<string>();
            for (var i = 0; i < 25; i++)
            {
                try
                {
                    await using var client = await ProxyFixture.ConnectAsync(config);
                }
                catch (SqlException e)
                {
                    failed.Add(e.Message);
                }
            }

            return failed;
        })));
        var all = failures.SelectMany(failed => failed).ToList();
        Assert.True(all.Count == 0, $"{all.Count} of 200 logins failed: {all.FirstOrDefault()}");
    }
}
