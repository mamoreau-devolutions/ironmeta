using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>
/// This implementation against the Rust one: its client, its proxy and its server take the place of the other's. The
/// variables name the Rust programs; without them, these tests are skipped.
/// </summary>
public class InteropTests
{
    /// <summary>
    /// <c>cargo build -p ironsql-proxy --example tds_test_server</c>: <c>target/debug/examples/tds_test_server</c>.
    /// </summary>
    private const string ServerVariable = "IRONSQL_TEST_RUST_SERVER";

    /// <summary><c>cargo build -p ironsql-cli</c>: <c>target/debug/ironsql</c>.</summary>
    private const string ToolVariable = "IRONSQL_TEST_RUST_CLI";

    private const string UserName = "carol";
    private const string Password = "Carol-Passw0rd";

    public static TheoryData<EncryptionMode, bool> Modes()
    {
        var modes = new TheoryData<EncryptionMode, bool>();
        foreach (var mode in Enum.GetValues<EncryptionMode>())
        {
            modes.Add(mode, false);
            modes.Add(mode, true);
        }

        return modes;
    }

    /// <summary>Requests of every kind and size, with a Windows login or not.</summary>
    [SkippableTheory]
    [MemberData(nameof(Modes))]
    public async Task Client_of_the_rust_server(EncryptionMode mode, bool windows)
    {
        await using var rust = await RustServer.StartAsync();
        foreach (var mars in new[] { false, true })
        {
            await using var client = await ConnectAsync(Login(rust.Server, mode, windows) with { Mars = mars });
            Assert.Equal(mars, client.Info.Mars);
            await UseAsync(client);
            if (mars)
            {
                await using var session = await client.OpenSessionAsync();
                await UseAsync(session);
            }

            // The connection still works after a cancellation.
            var response = await client.QueryAsync("WAIT");
            Assert.IsType<QueryItem.ResultSet>(await response.NextAsync());
            client.Cancel();
            await Assert.ThrowsAsync<SqlException>(() => response.CompleteAsync().AsTask().WaitAsync(Limit));
            Assert.Equal("SELECT 2", await ScalarAsync(client, "SELECT 2"));
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Modes))]
    public async Task Client_of_the_rust_proxy(EncryptionMode mode, bool windows)
    {
        await using var rust = await RustServer.StartAsync();
        await using var client = await ConnectAsync(Login(rust.Proxy, mode, windows));
        await UseAsync(client);
    }

    /// <summary>The session comes back after the server broke the connection, to the server itself and through the proxy.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Recovers_a_session_of_the_rust_server(bool proxy)
    {
        await using var rust = await RustServer.StartAsync();
        var config = Login(proxy ? rust.Proxy : rust.Server, EncryptionMode.On, windows: false);
        await using var client = await ConnectAsync(config with { ConnectRetryCount = 3 });
        Assert.Equal("0", (await FirstAsync(client, "RECOVERED")).ToString());
        await using (var other = await ConnectAsync(Login(rust.Server, EncryptionMode.On, windows: false)))
        {
            await ErrorAsync(() => other.ExecuteAsync("DROP CONNECTIONS"));
        }

        await UntilClosedAsync(client);
        Assert.Equal("1", (await FirstAsync(client, "RECOVERED")).ToString());
        Assert.Equal(1, client.Reconnections);
    }

    /// <summary>The proxy of this library in front of the Rust server, for the Rust client.</summary>
    [SkippableTheory]
    [InlineData("Strict")]
    [InlineData("Mandatory")]
    [InlineData("Optional")]
    [InlineData("NotSupported")]
    public async Task Proxy_between_the_rust_client_and_server(string encrypt)
    {
        var tool = Environment.GetEnvironmentVariable(ToolVariable);
        Skip.If(string.IsNullOrEmpty(tool), $"{ToolVariable} is not set");
        await using var rust = await RustServer.StartAsync();
        await using var proxy = Terminate(
            new SqlProxyOptions { Upstream = Login(rust.Server, EncryptionMode.On, windows: false) },
            new TestFilter(new()),
            overSockets: true);
        var text = new string('x', 100_000);
        using var process = Start(tool!, []);
        await process.StandardInput.WriteAsync($"SELECT 'old'\nGO\n{text}\nGO\nDROP TABLE t\nGO\nLOGIN");
        process.StandardInput.Close();
        var error = process.StandardError.ReadToEndAsync();
        var output = await process.StandardOutput.ReadToEndAsync().WaitAsync(Limit);
        await process.WaitForExitAsync().WaitAsync(Limit);
        Assert.True(process.ExitCode == 0, await error);
        Assert.Contains(text, output);
        Assert.Contains("interop", output);
        Assert.Contains("denied", await error, StringComparison.OrdinalIgnoreCase);

        Process Start(string path, string[] args)
        {
            var start = Redirected(path, args);

            // Strict encryption validates the certificate, trusted or not.
            start.Environment["IRONSQL_CONNECTION"] =
                $"Server=127.0.0.1,{proxy.Address.Port};User Id={ProxyUser};Password={ProxyPassword};"
                + $"Encrypt={encrypt};TrustServerCertificate=True;Application Name=interop;"
                + $"Server Certificate SHA256={TestTdsClient.Certificate.GetCertHashString(HashAlgorithmName.SHA256)}";
            return Process.Start(start)!;
        }
    }

    private static async Task UseAsync(Client client)
    {
        Assert.Equal("dbo.p", await CallAsync(client, new RpcCall("dbo.p")));
        var size = client.Info.PacketSize;
        foreach (var length in new[] { 1, (size / 2) - 16, (size / 2) - 15, (size / 2) - 14, 16_384, 100_000 })
        {
            var text = new string('x', length);
            Assert.Equal(text, await ScalarAsync(client, text));
        }

        await client.BeginTransactionAsync(TdsIsolationLevel.ReadCommitted);
        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
        await client.CommitAsync();
    }

    private static async Task<SqlValue> FirstAsync(Client client, string sql) =>
        (await (await client.QueryAsync(sql)).ToListAsync().WaitAsync(Limit))[0][0][0];

    private static SqlConfig Login(IPEndPoint address, EncryptionMode mode, bool windows) =>
        Config(address, mode, UserName, Password) with
        {
            Credentials = windows
                ? new SqlCredentials.Integrated(new SspiCredentials
                {
                    Backend = SecurityBackend.Portable,
                    UserName = UserName,
                    Domain = "EXAMPLE",
                    Password = Password,
                })
                : new SqlCredentials.Login(UserName, Password),
        };

    private static ProcessStartInfo Redirected(string path, IEnumerable<string> args) => new(path, args)
    {
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };

    private sealed class RustServer(Process process, IPEndPoint server, IPEndPoint proxy) : IAsyncDisposable
    {
        public IPEndPoint Server => server;

        /// <summary>The terminating proxy in front of it.</summary>
        public IPEndPoint Proxy => proxy;

        public static async Task<RustServer> StartAsync()
        {
            var path = Environment.GetEnvironmentVariable(ServerVariable);
            Skip.If(string.IsNullOrEmpty(path), $"{ServerVariable} is not set");
            var files = Directory.CreateTempSubdirectory("ironsql");
            try
            {
                var certificate = Path.Combine(files.FullName, "certificate");
                var key = Path.Combine(files.FullName, "key");
                await File.WriteAllBytesAsync(certificate, TestTdsClient.Certificate.RawData);
                using (var rsa = TestTdsClient.Certificate.GetRSAPrivateKey()!)
                {
                    await File.WriteAllBytesAsync(key, rsa.ExportPkcs8PrivateKey());
                }

                var start = Redirected(
                    path!, ["--user", UserName, "--password", Password, "--cert", certificate, "--key", key]);
                start.RedirectStandardError = false;
                var process = Process.Start(start)!;
                return new RustServer(process, await ReadAsync("server "), await ReadAsync("proxy "));

                async Task<IPEndPoint> ReadAsync(string prefix)
                {
                    var line = await process.StandardOutput.ReadLineAsync().WaitAsync(Limit);
                    Assert.StartsWith(prefix, line);
                    return IPEndPoint.Parse(line![prefix.Length..]);
                }
            }
            finally
            {
                files.Delete(true);
            }
        }

        public async ValueTask DisposeAsync()
        {
            process.StandardInput.Close();
            await process.WaitForExitAsync().WaitAsync(Limit);
            process.Dispose();
        }
    }
}
