using System.Diagnostics;
using System.Net;
using System.Reflection;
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
        await using var proxy = Serve(server, "alice");
        var config = Config(proxy, "alice", package);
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

    /// <summary>
    /// The logins take turns with those of the other clients in the process that use the account, such as SMB's: Windows can
    /// fail a login when somebody acquires credentials of its user during the first step.
    /// </summary>
    /// <param name="package">The package of the login.</param>
    /// <param name="acquires">Whether the other client acquires credentials, or does the first step of a login.</param>
    [SkippableTheory]
    [InlineData(SspiPackage.Ntlm, true)]
    [InlineData(SspiPackage.Ntlm, false)]
    [InlineData(SspiPackage.Negotiate, true)]
    [InlineData(SspiPackage.Negotiate, false)]
    public async Task A_login_waits_for_the_other_clients_of_the_account(SspiPackage package, bool acquires)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");

        // No other test has this account.
        var user = $"carol-{package}-{acquires}";
        await using var server = new EchoServer();
        await using var proxy = Serve(server, user);
        Task<Client> login;
        using (await Turns.EnterAsync(user, acquires))
        {
            login = ProxyFixture.ConnectAsync(Config(proxy, user, package));
            var patience = Stopwatch.StartNew();
            while (Turns.CountWaiters(user) == 0)
            {
                Assert.False(login.IsCompleted, "the login did not wait for its turn");
                Assert.True(patience.Elapsed < TimeSpan.FromSeconds(10), "the login does not come to its turn");
                await Task.Delay(5);
            }

            Assert.False(login.IsCompleted);
        }

        await using var client = await login;
        Assert.Equal(0, Turns.CountWaiters(user));
    }

    private static Listener Serve(EchoServer server, string user) => ProxyFixture.Terminate(
        new SqlProxyOptions { Upstream = ProxyFixture.UpstreamConfig(server.Address) },
        accounts: new LoginAccounts
        {
            WindowsUsers = [new NetworkCredential(user, Password, "EXAMPLE")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });

    private static SqlConfig Config(Listener proxy, string user, SspiPackage package) =>
        ProxyFixture.ClientConfig(proxy.Address) with
        {
            Credentials = new SqlCredentials.Integrated(new SspiCredentials
            {
                Package = package,
                Backend = SecurityBackend.System,
                UserName = user,
                Domain = "EXAMPLE",
                Password = Password,
                ChannelBinding = true,
            }),
        };

    /// <summary>The turns of the shared library, which it does not show: a test takes one in the place of another client.</summary>
    private static class Turns
    {
        private const BindingFlags Any = BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public;
        private static readonly Assembly s_library = typeof(SspiSecurityContextFactory).Assembly;
        private static readonly Type s_gate = s_library.GetType("Devolutions.IronMeta.Security.AccountGate", throwOnError: true)!;
        private static readonly Type s_name = s_library.GetType("Devolutions.IronMeta.Security.AccountName", throwOnError: true)!;

        public static async Task<IDisposable> EnterAsync(string user, bool acquires) =>
            await (ValueTask<IDisposable>)s_gate.GetMethod("EnterAsync", Any)!
                .Invoke(null, [Name(user), acquires, CancellationToken.None])!;

        public static int CountWaiters(string user) =>
            (int)s_gate.GetMethod("CountWaiters", Any)!.Invoke(null, [Name(user)])!;

        private static object Name(string user) =>
            s_name.GetMethod("Of", Any)!.Invoke(null, [new NetworkCredential(user, "", "EXAMPLE")])!;
    }
}
