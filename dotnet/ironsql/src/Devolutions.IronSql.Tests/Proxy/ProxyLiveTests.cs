using System.Collections.Concurrent;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Session;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>Both kinds of proxy in front of a real SQL Server: see <see cref="LiveTests"/>.</summary>
public class ProxyLiveTests
{
    private const string Connection =
        "SELECT auth_scheme + ' ' + encrypt_option + ' ' + SUSER_SNAME() FROM sys.dm_exec_connections WHERE session_id = @@SPID";

    /// <summary>
    /// Clients log in to the proxy with its own accounts, and it logs in to SQL Server with those of the lab. Every mix of
    /// encryptions works: SQL Server sees the account and the method of the proxy.
    /// </summary>
    [SkippableTheory]
    [InlineData(SspiPackage.Ntlm, "Mandatory")]
    [InlineData(SspiPackage.Kerberos, "Mandatory")]
    [InlineData(SspiPackage.Ntlm, "Strict")]
    [InlineData(SspiPackage.Kerberos, "Strict")]
    public async Task Terminates_in_front_of_sql_server(SspiPackage package, string encrypt)
    {
        var upstream = LiveTests.Lab($"Encrypt={encrypt};Connect Timeout=30", package);
        var user = ((SqlCredentials.Integrated)upstream.Credentials).Options.UserName.Split('@')[0];
        await using var proxy = Terminate(
            new SqlProxyOptions { Upstream = upstream },
            accounts: new LoginAccounts
            {
                SqlLogins = Accounts.SqlLogins,
                WindowsUsers = [new NetworkCredential("bob", "Bob-Passw0rd", "PROXY")],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
        foreach (var (mode, expected) in new[]
        {
            (EncryptionMode.On, NegotiatedEncryption.Full),
            (EncryptionMode.Strict, NegotiatedEncryption.Strict),
            (EncryptionMode.NotSupported, NegotiatedEncryption.None),
        })
        {
            foreach (var windows in new[] { false, true })
            {
                var config = ClientConfig(proxy.Address, mode) with { PacketSize = 32_767 };
                if (windows)
                {
                    config = config with
                    {
                        Credentials = new SqlCredentials.Integrated(new SspiCredentials
                        {
                            Backend = SecurityBackend.Portable,
                            UserName = "bob",
                            Domain = "PROXY",
                            Password = "Bob-Passw0rd",
                        }),
                    };
                }

                await using var client = await ConnectAsync(config);
                Assert.Equal(expected, client.Info.Encryption);
                var seen = (await ScalarAsync(client, Connection)).Split(' ');
                Assert.Equal([package.ToString().ToUpperInvariant(), "TRUE"], seen[..2]);
                Assert.True(seen[2].EndsWith($@"\{user}", StringComparison.OrdinalIgnoreCase), "another account");

                // Large requests and responses: SQL Server ends a session whose TLS records are not packets.
                foreach (var length in new[] { 8_000, 16_384, 200_000 })
                {
                    var text = new string('x', length);
                    Assert.Equal(length.ToString(), await ScalarAsync(client, $"SELECT CAST(LEN(N'{text}') AS nvarchar(20))"));
                    Assert.Equal(length, (await ScalarAsync(client, $"SELECT REPLICATE(CAST(N'y' AS nvarchar(max)), {length})")).Length);
                }
            }
        }
    }

    /// <summary>A client that asks for MARS through a relay, which turns it off so that it goes on seeing the requests.</summary>
    [SkippableFact]
    public async Task Relays_to_sql_server_without_mars()
    {
        var config = LiveTests.Lab("Encrypt=Optional", SspiPackage.Ntlm);
        var log = new ConcurrentQueue<string>();
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = config });
        await using var relay = new Listener((client, token) => proxy.RelayAsync(client, new TestFilter(log), token));
        await using var client = await ConnectAsync(config with { Host = $"{relay.Address.Address}", Port = relay.Address.Port, Mars = true });
        Assert.False(client.Info.Mars);
        Assert.Equal("new", await ScalarAsync(client, "SELECT 'old'"));
        Assert.Contains("> Batch", log);
    }
}
