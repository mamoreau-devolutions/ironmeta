using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>
/// An application that impersonates a Windows user, whom Windows may refuse TLS: TLS is the process's, and the rest the user's.
/// </summary>
public sealed class ImpersonationTests
{
    static ImpersonationTests() => WindowsLoginTests.LoadAssemblies();

    /// <summary>Who impersonates, whether other threads do too, and the settings of the connection.</summary>
    public static TheoryData<WindowsUserKind, bool, string> Connections
    {
        get
        {
            var connections = new TheoryData<WindowsUserKind, bool, string>();
            foreach (var kind in Enum.GetValues<WindowsUserKind>())
            {
                foreach (var encrypt in new[] { "Optional", "Mandatory", "Strict" })
                {
                    connections.Add(kind, false, encrypt);
                    if (kind != WindowsUserKind.Anonymous)
                    {
                        connections.Add(kind, true, encrypt);
                    }
                }
            }

            return connections;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Connections))]
    public async Task Connects_with_TLS(WindowsUserKind kind, bool flows, string encrypt)
    {
        RequireWindows();
        await using var server = Start();
        foreach (var async in new[] { true, false })
        {
            (string?, TokenImpersonationLevel)? caller = null;
            var asked = new ConcurrentQueue<(string?, TokenImpersonationLevel)>();
            var options = new ClientOptions
            {
                StreamConnector = MemoryNetwork.Instance,
                CertificateValidation = (_, _, _, _) =>
                {
                    asked.Enqueue(Current());
                    return true;
                },
            };
            var length = await RunAsync(kind, flows, async () =>
            {
                caller = Current();
                await using var client = await Client.Connect(
                    async, ClientTests.Config(server, $"Encrypt={encrypt};TrustServerCertificate=False"), options, default);
                return client.Info.PacketSize;
            });
            Assert.NotEqual(0, length);

            // Without encryption after the login, nobody is asked. Nothing passes the user of a thread on to the others.
            Assert.Equal(encrypt == "Optional" ? 0 : 1, asked.Count);
            if (flows || !async)
            {
                Assert.All(asked, user => Assert.Equal(caller, user));
            }
        }
    }

    /// <summary>TLS is the process's, but the login after it is that of the current user, who is the caller.</summary>
    [SkippableTheory]
    [InlineData("Mandatory")]
    [InlineData("Strict")]
    public async Task Logs_in_as_the_caller_over_TLS(string encrypt)
    {
        RequireWindows();
        await using var server = Start();
        foreach (var kind in Enum.GetValues<WindowsUserKind>())
        {
            foreach (var async in new[] { true, false })
            {
                (string?, TokenImpersonationLevel)? caller = null;
                var users = new ConcurrentQueue<(string?, TokenImpersonationLevel)>();
                var options = new ClientOptions
                {
                    StreamConnector = MemoryNetwork.Instance,
                    CertificateValidation = (_, _, _, _) => true,
                    SecurityContextFactory = new WindowsLoginTests.Factory(_ =>
                    {
                        users.Enqueue(Current());
                        return DispatchProxy.Create<ISecurityContext, WindowsLoginTests.Accepted>();
                    }),
                };
                var config = ClientTests.Config(server, $"Encrypt={encrypt}") with
                {
                    Credentials = new SqlCredentials.Integrated(new SspiCredentials { UseCurrentUser = true }),
                };
                await RunAsync(kind, flows: false, async () =>
                {
                    caller = Current();
                    await using var client = await Client.Connect(async, config, options, default);
                    return true;
                });
                Assert.Equal(caller, Assert.Single(users));
            }
        }
    }

    /// <summary>The handler of the application is still the caller's.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, EncryptionMode.On)]
    [InlineData(WindowsUserKind.Identified, EncryptionMode.Strict)]
    [InlineData(WindowsUserKind.LoggedOn, EncryptionMode.On)]
    [InlineData(WindowsUserKind.LoggedOn, EncryptionMode.Strict)]
    public async Task Serves_with_TLS(WindowsUserKind kind, EncryptionMode encryption)
    {
        RequireWindows();
        var users = new ConcurrentQueue<(string?, TokenImpersonationLevel)>();
        var (accepted, connected) = MemoryListener.CreatePair();
        (string?, TokenImpersonationLevel)? caller = null;
        var serving = RunAsync(kind, flows: true, async () =>
        {
            caller = Current();
            await using var server = new SqlServer(
                new DelegateHandler((_, _) => [])
                {
                    OnLogin = _ =>
                    {
                        users.Enqueue(Current());
                        return new LoginDecision.Accept();
                    },
                },
                new SqlServerOptions { Certificate = TestTdsClient.Certificate });
            await server.ServeAsync(accepted);
            return true;
        });
        var connecting = TestTdsClient.ConnectAsync(connected, TestTdsClient.Config(encryption));
        await await Task.WhenAny(serving, connecting);
        (await connecting).Dispose();
        await connected.DisposeAsync();
        await serving;
        Assert.Equal(caller, Assert.Single(users));
    }

    /// <summary>
    /// The tickets that a server sends after the handshake of TLS 1.3 come with its first answer, which the caller reads.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task Takes_the_tickets_after_the_handshake(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        using var certificate = new ServerCertificate(TestTdsClient.Certificate);
        await using var listener = new MemoryListener((stream, stop) => ProcessUser.RunAsync(async () =>
        {
            await using var tls = new TlsStream(stream);
            await tls.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = certificate.Context,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")],
                },
                stop);

            // The answer to PRELOGIN: version 16.0. It ends in the login, which is after it.
            var buffer = new byte[4096];
            Assert.NotEqual(0, await tls.ReadAsync(buffer, stop));
            await tls.WriteAsync(
                Convert.FromHexString("0401001A00000100" + "00000B0006" + "0100110001" + "FF" + "100000000000" + "01"), stop);
            Assert.NotEqual(0, await tls.ReadAsync(buffer, stop));
        }));
        foreach (var async in new[] { true, false })
        {
            var options = new ClientOptions { StreamConnector = listener, CertificateValidation = (_, _, _, _) => true };
            var expected = await ConnectAsync();
            Assert.Contains("login process", expected, StringComparison.Ordinal);
            Assert.Equal(expected, await RunAsync(kind, flows, ConnectAsync));

            async Task<string> ConnectAsync()
            {
                var config = SqlConfig.FromConnectionString("Server=tcp:memory;User Id=a;Password=b;Encrypt=Strict");
                var error = await Assert.ThrowsAsync<SqlException>(() => Client.Connect(async, config, options, default).AsTask());
                return $"{error.Message} {error.InnerException?.Message}";
            }
        }
    }

    /// <summary>
    /// A connection at rest is for the user who opened it only: who may be only identified could not log in themself, though the
    /// process has the same name.
    /// </summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Pooled_connections_are_of_one_user(bool async)
    {
        RequireWindows();
        await using var server = Start();
        var users = new ConcurrentQueue<(string?, TokenImpersonationLevel)>();
        await using var connection = new SqlConnection($"Server={server.DataSource};Integrated Security=True;Encrypt=Optional")
        {
            Options = new ClientOptions
            {
                StreamConnector = MemoryNetwork.Instance,
                SecurityContextFactory = new WindowsLoginTests.Factory(_ =>
                {
                    users.Enqueue(Current());
                    return DispatchProxy.Create<ISecurityContext, WindowsLoginTests.Accepted>();
                }),
            },
        };
        List<(string?, TokenImpersonationLevel)> expected = [Current()];
        await OpenAndClose();
        foreach (var kind in Enum.GetValues<WindowsUserKind>())
        {
            await RunAsync(kind, flows: false, () =>
            {
                expected.Add(Current());
                return OpenAndClose();
            });
            Assert.Equal(expected, users);
        }

        // That of the process waits for the process.
        await OpenAndClose();
        Assert.Equal(expected, users);

        async Task<bool> OpenAndClose()
        {
            if (async)
            {
                await connection.OpenAsync();
            }
            else
            {
                connection.Open();
            }

            await connection.CloseAsync();
            return true;
        }
    }

    /// <summary>
    /// The names of hosts are looked up as the process, with one of this computer: those of a server, of the SQL Server Browser
    /// that knows its instances, and the full one of a server. Nothing answers at any of them.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task Finds_hosts(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        var host = Environment.MachineName;
        Assert.Equal(
            await HostNames.FindAddressesAsync(host, default),
            await RunAsync(kind, flows, () => HostNames.FindAddressesAsync(host, default)));
        Assert.Equal(
            await HostNames.FindCanonicalAsync(host, default),
            await RunAsync(kind, flows, () => HostNames.FindCanonicalAsync(host, default)));
        foreach (var server in new[] { $"{host},1", $@"{host}\NONE" })
        {
            foreach (var async in new[] { true, false })
            {
                await RunAsync(kind, flows, async () =>
                {
                    var config = SqlConfig.FromConnectionString(
                        $"Server=tcp:{server};User Id=a;Password=b;Connect Timeout=1;ConnectRetryCount=0");
                    var error = await Assert.ThrowsAsync<SqlException>(
                        () => Client.Connect(async, config, new ClientOptions(), default).AsTask());
                    for (Exception? inner = error; inner is not null; inner = inner.InnerException)
                    {
                        Assert.NotEqual(
                            SocketError.HostNotFound, (inner as SocketException)?.SocketErrorCode ?? SocketError.Success);
                    }

                    return true;
                });
            }
        }
    }

    private static TestServer Start() => TestServer.Start(
        new DelegateHandler((_, _) => []) { OnLogin = _ => new LoginDecision.Accept() },
        new SqlServerOptions { Certificate = TestTdsClient.Certificate });

    private static (string? User, TokenImpersonationLevel Level) Current() =>
        OperatingSystem.IsWindows() ? WindowsUser.Current : throw WindowsOnly();

    private static Task<T> RunAsync<T>(WindowsUserKind kind, bool flows, Func<Task<T>> work) =>
        OperatingSystem.IsWindows() ? WindowsUser.RunAsync(kind, flows, work) : throw WindowsOnly();

    private static void RequireWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }
    }

    private static SkipException WindowsOnly() => new("only Windows has users to impersonate");
}
