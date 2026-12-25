using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Server;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>The terminating proxy between the client and the test server.</summary>
public class TerminateTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Injects_credentials_and_sees_everything(bool dials)
    {
        // Over sockets when it dials: the other tests are in memory.
        await using var server = new EchoServer(overSockets: dials);
        var log = new ConcurrentQueue<string>();
        using var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            Certificate = TestTdsClient.Certificate,
            Messages = new RelayOptions { FilterResponses = true },
        });
        await using var listener = new Listener(async (client, token) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            if (dials)
            {
                await proxy.TerminateAsync(client, authenticator, new TestFilter(log), token);
                return;
            }

            var upstream = await MemoryNetwork.Instance.ConnectAsync($"{server.Address.Address}", server.Address.Port, token);
            await proxy.TerminateAsync(client, upstream, authenticator, new TestFilter(log), token);
        }, overSockets: dials);
        foreach (var mode in new[] { EncryptionMode.Strict, EncryptionMode.On, EncryptionMode.Off, EncryptionMode.NotSupported })
        {
            var config = ClientConfig(listener.Address, mode) with { Database = "sales", ApplicationName = "report" };
            await using var client = await ConnectAsync(config);

            // The proxy's credentials, with the client's database and application.
            var seen = server.TakeLogin();
            Assert.Equal(EchoServer.UserName, seen.UserName);
            Assert.Equal("sales", seen.Login.Database);
            Assert.Equal("report", seen.Login.AppName);
            Assert.Equal("sales", client.Database);

            Assert.Equal("SELECT 'new'", await ScalarAsync(client, "SELECT 'old'"));
            Assert.Equal(50001, await ErrorAsync(() => client.ExecuteAsync("DROP TABLE t")));
            Assert.Equal("dbo.new_name", await CallAsync(client, new RpcCall("dbo.old_name")));
        }

        Assert.Contains("< Response", log);

        // The proxy checks the client itself: no filter sees its password.
        Assert.DoesNotContain("> Login", log);
        foreach (var connection in listener.Connections)
        {
            await connection.WaitAsync(Limit);
        }
    }

    /// <summary>The reset of a pooled connection, on a request that the filter denies, still happens.</summary>
    [Fact]
    public async Task Resets_the_session_after_a_denied_request()
    {
        await using var server = new EchoServer();
        await using var proxy = Terminate(server.Address, new TestFilter(new()));
        await using var client = await ConnectAsync(ClientConfig(proxy.Address));
        Assert.Equal("0", await ScalarAsync(client, "RESETS"));
        await client.Recycle(async: true);
        Assert.Equal(50001, await ErrorAsync(() => client.ExecuteAsync("DROP TABLE t")));
        Assert.Equal("1", await ScalarAsync(client, "RESETS"));
        Assert.Equal("1", await ScalarAsync(client, "RESETS"));
    }

    /// <summary>
    /// The client gets the features that the server acknowledged, not those that the proxy knows: with column encryption, it
    /// would look for keys that the server does not send.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Acknowledges_the_features_of_the_server(bool supported)
    {
        await using var server = new EchoServer(new() { FeatureAcks = supported ? null : [] });
        await using var proxy = Terminate(server.Address);
        await using var client = await ConnectAsync(ClientConfig(proxy.Address) with
        {
            ColumnEncryption = new ColumnEncryption(),
            Features = new SqlFeatures { DataClassification = true, Json = false },
        });
        var asked = server.TakeLogin().Login.Features.Select(feature => feature.Id).ToList();
        Assert.Contains(FeatureId.ColumnEncryption, asked);
        Assert.Contains(FeatureId.DataClassification, asked);
        Assert.DoesNotContain(FeatureId.JsonSupport, asked);
        foreach (var id in new[] { FeatureId.ColumnEncryption, FeatureId.DataClassification, FeatureId.Utf8Support })
        {
            Assert.Equal(supported ? 1 : 0, client.Info.FeatureVersion(id));
        }

        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
    }

    [Fact]
    public async Task Rejects_unknown_clients_and_streams_responses()
    {
        await using var server = new EchoServer();
        var log = new ConcurrentQueue<string>();
        await using var proxy = Terminate(server.Address, new TestFilter(log));

        // The credentials of the server mean nothing to the proxy.
        Assert.Equal(18456, await ErrorAsync(() => ConnectAsync(UpstreamConfig(proxy.Address))));
        Assert.False(server.HasLogins);

        await using var client = await ConnectAsync(ClientConfig(proxy.Address));
        var text = new string('x', 100_000);
        Assert.Equal(text, await ScalarAsync(client, text));
        Assert.DoesNotContain("< Response", log);
    }

    /// <summary>The proxy checks the certificate of the server, which decides nothing about the client's own check.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Checks_a_pinned_certificate_of_the_server(bool pinned)
    {
        await using var server = new EchoServer();
        var hash = SHA256.HashData(pinned ? TestTdsClient.Certificate.RawData : [7]);
        var failures = new ConcurrentQueue<Exception>();
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address) with { TrustServerCertificate = false, ServerCertificateSha256 = hash },
            Client = new ClientOptions { CertificateValidation = (_, _, _, _) => false },
            OnUpstreamFailure = failures.Enqueue,
        });
        if (!pinned)
        {
            var error = await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(ClientConfig(proxy.Address)));
            Assert.Equal(18456, error.Number);
            Assert.Equal("Login failed: the proxy could not reach the server.", error.Message);
            Assert.IsType<SqlException>(Assert.Single(failures));
            return;
        }

        await using var client = await ConnectAsync(ClientConfig(proxy.Address));
        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
    }

    /// <summary>
    /// The client is not told the account of the proxy, which the server names in its errors, but it is told that its database
    /// cannot be opened.
    /// </summary>
    [Theory]
    [InlineData(18456, "Login failed for user 'vault-account'.", "Login failed: the server refused the login of the proxy.")]
    [InlineData(
        916,
        "The server principal \"vault-account\" is not able to access the database \"sales\".",
        "Login failed: the server refused the login of the proxy.")]
    [InlineData(
        4060,
        "Cannot open database \"sales\" requested by the login. The login failed.",
        "Cannot open database \"sales\" requested by the login. The login failed.")]
    public async Task Hides_the_account_the_server_refuses(int number, string message, string expected)
    {
        await using var server = TestServer.Start(new DelegateHandler((_, _) => [])
        {
            OnLogin = _ => new LoginDecision.Reject(number, message),
        });
        var failures = new ConcurrentQueue<Exception>();
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = Config(server.LocalEndPoint, EncryptionMode.NotSupported, "vault-account", "secret"),
            OnUpstreamFailure = failures.Enqueue,
        });
        var error = await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(ClientConfig(proxy.Address)));
        Assert.Equal(18456, error.Number);
        Assert.Equal(expected, error.Message);
        Assert.Equal(message, Assert.Single(failures).Message);
    }

    /// <summary>
    /// The proxy checks the client's login as SQL Server would, alone or with NTLM, then logs in with the credentials of that
    /// identity. One without credentials, a wrong password and an unknown user are refused.
    /// </summary>
    [Theory]
    [InlineData(EncryptionMode.Strict)]
    [InlineData(EncryptionMode.On)]
    public async Task Maps_verified_clients_to_credentials(EncryptionMode mode)
    {
        await using var server = new EchoServer();
        var identities = new ConcurrentQueue<ClientIdentity>();
        await using var proxy = Terminate(
            new SqlProxyOptions
            {
                Upstream = Config(server.Address, EncryptionMode.On, "nobody", ""),
                CredentialsFor = (identity, _, _) =>
                {
                    identities.Enqueue(identity);
                    return ValueTask.FromResult<SqlCredentials?>(identity.Name == "bob"
                        ? null
                        : new SqlCredentials.Login(EchoServer.UserName, EchoServer.Password));
                },
            },
            accounts: new LoginAccounts
            {
                SqlLogins = [new NetworkCredential("carol", "Carol-Passw0rd")],
                WindowsUsers =
                [
                    new NetworkCredential("alice", "Alice-Passw0rd", "EXAMPLE"),
                    new NetworkCredential("bob", "Bob-Passw0rd", "EXAMPLE"),
                ],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });

        await AcceptedAsync(Config(proxy.Address, mode, "carol", "Carol-Passw0rd"), new(LoginMethod.SqlServer, "carol"));
        foreach (var package in new[] { SspiPackage.Ntlm, SspiPackage.Negotiate })
        {
            await AcceptedAsync(
                Windows(proxy.Address, mode, package, "alice", "Alice-Passw0rd"),
                new(LoginMethod.Ntlm, "alice", "EXAMPLE"));
        }

        await RefusedAsync(Windows(proxy.Address, mode, SspiPackage.Ntlm, "bob", "Bob-Passw0rd"), 18456);
        await RefusedAsync(Windows(proxy.Address, mode, SspiPackage.Ntlm, "alice", "wrong"), 18452);
        await RefusedAsync(Windows(proxy.Address, mode, SspiPackage.Negotiate, "mallory", "x"), 18452);
        await RefusedAsync(Config(proxy.Address, mode, "carol", "wrong"), 18456);

        async Task AcceptedAsync(SqlConfig config, ClientIdentity expected)
        {
            identities.Clear();
            await using var client = await ConnectAsync(config);
            Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
            Assert.Equal(expected, Assert.Single(identities));
            Assert.Equal(EchoServer.UserName, server.TakeLogin().UserName);
        }

        async Task RefusedAsync(SqlConfig config, int number)
        {
            Assert.Equal(number, await ErrorAsync(() => ConnectAsync(config)));
            Assert.False(server.HasLogins);
        }
    }

    /// <summary>
    /// A login that is bound to a TLS channel must be bound to that of the proxy: one relayed from another channel is
    /// refused.
    /// </summary>
    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    public async Task Checks_channel_bindings(bool ownCertificate, bool binds, bool accepted)
    {
        await using var server = new EchoServer();
        using var other = TestTdsClient.CreateCertificate();
        await using var proxy = Terminate(
            new SqlProxyOptions { Upstream = UpstreamConfig(server.Address) },
            accounts: new LoginAccounts
            {
                WindowsUsers = [new NetworkCredential("alice", "Alice-Passw0rd", "EXAMPLE")],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                ChannelCertificate = (ownCertificate ? TestTdsClient.Certificate : other).RawData,
                RequireChannelBinding = true,
            });
        foreach (var mode in new[] { EncryptionMode.Strict, EncryptionMode.On })
        {
            foreach (var package in new[] { SspiPackage.Ntlm, SspiPackage.Negotiate })
            {
                var config = Windows(proxy.Address, mode, package, "alice", "Alice-Passw0rd", binds);
                if (accepted)
                {
                    await using var client = await ConnectAsync(config);
                    Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
                }
                else
                {
                    Assert.Equal(18452, await ErrorAsync(() => ConnectAsync(config)));
                }
            }
        }
    }

    /// <summary>
    /// Kerberos, alone or in SPNEGO: a ticket tells who the client is, and the accounts whether that is enough. The identity
    /// chooses the credentials for the server.
    /// </summary>
    [Theory]
    [InlineData(SspiPackage.Kerberos, EncryptionMode.On)]
    [InlineData(SspiPackage.Kerberos, EncryptionMode.Strict)]
    [InlineData(SspiPackage.Negotiate, EncryptionMode.On)]
    [InlineData(SspiPackage.Negotiate, EncryptionMode.Strict)]
    public async Task Accepts_kerberos(SspiPackage package, EncryptionMode mode)
    {
        const string Service = "MSSQLSvc/proxy.example.com:1433";
        await using var kdc = new TestKdc
        {
            Service = new KerberosServiceKey
            {
                ServicePrincipalName = Service,
                Realm = TestKdc.Realm,
                Account = new NetworkCredential("svc-proxy", "Pr0xy-Passw0rd"),
            },
        };
        await using var server = new EchoServer();
        var identities = new ConcurrentQueue<ClientIdentity>();
        var options = new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            CredentialsFor = (identity, _, _) =>
            {
                identities.Enqueue(identity);
                return new(new SqlCredentials.Login(EchoServer.UserName, EchoServer.Password));
            },
        };
        var config = Windows(IPEndPoint.Parse("127.0.0.1:1433"), mode, package, "alice", TestKdc.Client.Password);
        var credentials = ((SqlCredentials.Integrated)config.Credentials).Options with
        {
            Domain = TestKdc.Realm,
            Spn = Service,
            KdcUrl = kdc.Url.OriginalString,
        };

        await using (var proxy = Terminate(options, accounts: Accounts("alice", TestTdsClient.Certificate)))
        {
            await using var client = await ConnectWithKerberosAsync(To(proxy));
            Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
            Assert.Equal(new ClientIdentity(LoginMethod.Kerberos, "alice", TestKdc.Realm), Assert.Single(identities));
            Assert.Equal(EchoServer.UserName, server.TakeLogin().UserName);
        }

        // Another user of the domain, and a login bound to another channel.
        await using (var proxy = Terminate(options, accounts: Accounts("bob", TestTdsClient.Certificate)))
        {
            Assert.Equal(18456, await ErrorAsync(() => ConnectWithKerberosAsync(To(proxy))));
        }

        using var other = TestTdsClient.CreateCertificate();
        await using (var proxy = Terminate(options, accounts: Accounts("alice", other)))
        {
            Assert.Equal(18452, await ErrorAsync(() => ConnectWithKerberosAsync(To(proxy))));
        }

        // Without a key for the service, a ticket is worth nothing.
        await using (var proxy = Terminate(options, accounts: Accounts(null, TestTdsClient.Certificate)))
        {
            Assert.Equal(18452, await ErrorAsync(() => ConnectWithKerberosAsync(To(proxy))));
        }

        Assert.Single(identities);

        SqlConfig To(Listener proxy) =>
            ClientConfig(proxy.Address, mode) with { Credentials = new SqlCredentials.Integrated(credentials) };

        LoginAccounts Accounts(string? user, X509Certificate2 certificate) => new()
        {
            WindowsUsers = user is null ? [] : [new NetworkCredential(user, "not used")],
            Kerberos = user is null ? null : new KerberosLogins(kdc.Service),
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            ChannelCertificate = certificate.RawData,
            RequireChannelBinding = true,
        };
    }

    /// <summary>
    /// The user of the same name in a realm that the service's own trusts is someone else, and gets nothing: neither the login
    /// nor the credentials for the server.
    /// </summary>
    [Theory]
    [InlineData("alice", "", TestKdc.Realm, true)]
    [InlineData("alice", "example.com", TestKdc.Realm, true)]
    [InlineData("alice", "CORP", TestKdc.Realm, true)]
    [InlineData("alice", "OTHER", TestKdc.Realm, false)]
    [InlineData("alice", "", "CORP.TEST", false)]
    [InlineData("alice", "CORP", "CORP.TEST", false)]
    [InlineData("alice", "CORP.TEST", "CORP.TEST", false)]
    [InlineData("alice", TestKdc.Realm, "CORP.TEST", true)]
    public async Task Compares_the_realm_of_kerberos_clients(string user, string domain, string serviceRealm, bool isAccepted)
    {
        await using var kdc = new TestKdc();
        await using var server = new EchoServer();
        var asked = new ConcurrentQueue<ClientIdentity>();
        var chosen = 0;
        var accounts = new LoginAccounts
        {
            WindowsUsers = [new NetworkCredential(user, "not used", domain)],
            NetBiosDomainName = "CORP",
            Kerberos = new KerberosLogins(new KerberosServiceKey
            {
                ServicePrincipalName = kdc.Service.ServicePrincipalName,
                Realm = serviceRealm,
                Account = kdc.Service.Account,
                Salt = TestKdc.Realm + kdc.Service.Account.UserName,
            })
            {
                Accepts = who =>
                {
                    asked.Enqueue(who);
                    return false;
                },
            },
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        var options = new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            CredentialsFor = (_, _, _) =>
            {
                Interlocked.Increment(ref chosen);
                return new(new SqlCredentials.Login(EchoServer.UserName, EchoServer.Password));
            },
        };
        await using var proxy = Terminate(options, accounts: accounts);
        var config = Windows(proxy.Address, EncryptionMode.On, SspiPackage.Negotiate, "alice", TestKdc.Client.Password);
        config = config with
        {
            Credentials = new SqlCredentials.Integrated(((SqlCredentials.Integrated)config.Credentials).Options with
            {
                Domain = TestKdc.Realm,
                Spn = kdc.Service.ServicePrincipalName,
                KdcUrl = kdc.Url.OriginalString,
            }),
        };
        if (isAccepted)
        {
            await using var client = await ConnectWithKerberosAsync(config);
            Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
            Assert.Empty(asked);
        }
        else
        {
            Assert.Equal(18456, await ErrorAsync(() => ConnectWithKerberosAsync(config)));
            Assert.Equal(new ClientIdentity(LoginMethod.Kerberos, "alice", TestKdc.Realm), Assert.Single(asked));
        }

        Assert.Equal(isAccepted ? 1 : 0, chosen);
    }

    /// <summary>With a service key, the users of NTLM still log in, alone or in SPNEGO.</summary>
    [Theory]
    [InlineData(SspiPackage.Ntlm)]
    [InlineData(SspiPackage.Negotiate)]
    public async Task Accepts_ntlm_beside_kerberos(SspiPackage package)
    {
        await using var server = new EchoServer();
        await using var proxy = Terminate(
            new SqlProxyOptions { Upstream = UpstreamConfig(server.Address) },
            accounts: new LoginAccounts
            {
                WindowsUsers = [new NetworkCredential("alice", "Alice-Passw0rd", "EXAMPLE")],
                Kerberos = new KerberosLogins(
                    new KerberosServiceKey
                    {
                        ServicePrincipalName = "MSSQLSvc/proxy.example.com:1433",
                        Realm = "EXAMPLE.COM",
                        Account = new NetworkCredential("svc-proxy", "Pr0xy-Passw0rd"),
                    }),
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
        await using var client = await ConnectAsync(
            Windows(proxy.Address, EncryptionMode.On, package, "alice", "Alice-Passw0rd"));
        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
    }

    /// <summary>Something else, such as a gateway, already runs TLS with the client: TDS 8.0 without TLS of the proxy.</summary>
    [Fact]
    public async Task Serves_a_client_whose_transport_is_tls()
    {
        await using var server = new EchoServer();
        using var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            Client = TrustAnyCertificate,
            ClientTransportIsTls = true,
        });
        var (accepted, stream) = MemoryListener.CreatePair();
        using var authenticator = new LoginAuthenticator(Accounts);
        var serving = proxy.TerminateAsync(accepted, authenticator);
        var config = new SqlConfig
        {
            Host = "sql.example.com",
            Encryption = EncryptionMode.Strict,
            Credentials = new SqlCredentials.Login(ProxyUser, ProxyPassword),
        };
        await using (var client = await Client.ConnectAsync(new ConnectedStream(stream, IsTlsTerminated: true), config))
        {
            Assert.Equal(NegotiatedEncryption.Strict, client.Info.Encryption);
            Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
        }

        Assert.Equal(EchoServer.UserName, server.TakeLogin().UserName);
        await serving.WaitAsync(Limit);
    }

    /// <summary>
    /// The server drops its connections, as in a failover. The client's next request connects to the proxy again, which
    /// passes on what the client says of its session, with the injected credentials. In memory, the client learns of the end
    /// of its connection when the test says so.
    /// </summary>
    [Fact]
    public async Task Lets_session_recovery_through()
    {
        await using var server = new EchoServer();
        await using var target = new MemoryListener(server.Server.ServeAsync);
        var databases = new ConcurrentQueue<string>();
        using var terminator = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            CredentialsFor = (_, request, _) =>
            {
                databases.Enqueue(request.Login.Database);
                return ValueTask.FromResult<SqlCredentials?>(
                    new SqlCredentials.Login(EchoServer.UserName, EchoServer.Password));
            },
            Certificate = TestTdsClient.Certificate,
            Client = TrustAnyCertificate with { StreamConnector = target },
        });
        await using var proxy = new MemoryListener(async (near, token) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            await terminator.TerminateAsync(near, authenticator, null, token);
        });
        var streams = new KeptStreams(proxy);
        await using var client = await Client.ConnectAsync(
            ClientConfig(server.Address, EncryptionMode.NotSupported) with { ConnectRetryCount = 1 },
            TrustAnyCertificate with { StreamConnector = streams }).WaitAsync(Limit);
        Assert.Equal("no", await ScalarAsync(client, "RECOVERED"));
        await target.DropConnectionsAsync().WaitAsync(Limit);
        await Task.WhenAny(proxy.Connections).WaitAsync(Limit);
        await streams.Last!.DisposeAsync();
        Assert.Equal("yes", await ScalarAsync(client, "RECOVERED"));
        Assert.Equal(1, client.Reconnections);

        // What chooses the credentials knows which database the recovered session is in.
        Assert.Equal(["", "master"], databases);
        Assert.Equal(EchoServer.UserName, server.TakeLogin().UserName);
    }

    /// <summary>The proxy logs in with a token of the injected identity, which it keeps for the next client.</summary>
    [Fact]
    public async Task Logs_in_with_an_entra_token()
    {
        await using var server = new EchoServer(new AcceptorOptions
        {
            FedAuthInfo = new FedAuthInfoToken("https://login.example.com/tenant", "https://database.example.com/"),
        });
        var requests = new ConcurrentQueue<EntraTokenRequest>();
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address) with
            {
                Credentials = new SqlCredentials.Entra(new EntraCredentials(
                    EntraMethod.ServicePrincipal, $"app-{Guid.NewGuid():N}", "injected-secret")),
            },
            Client = new ClientOptions
            {
                TokenProvider = (request, _) =>
                {
                    requests.Enqueue(request);
                    return ValueTask.FromResult(new EntraToken("eyJ.injected", DateTimeOffset.UtcNow.AddHours(1)));
                },
            },
        });
        for (var i = 0; i < 2; i++)
        {
            await using var client = await ConnectAsync(ClientConfig(proxy.Address));
            var token = Assert.IsType<LoginCredentials.AccessToken>(server.TakeLogin().Request.Credentials);
            Assert.Equal("eyJ.injected", token.Token);
        }

        Assert.Single(requests);
    }

    /// <summary>A token never goes to the server in clear text: without encryption, the login fails.</summary>
    [Theory]
    [InlineData(EncryptionMode.Off, true)]
    [InlineData(EncryptionMode.NotSupported, false)]
    public async Task A_token_is_not_sent_in_clear_text(EncryptionMode mode, bool accepted)
    {
        const string Marker = "secret-token-";
        await using var server = new EchoServer();
        using var sent = new MemoryStream();
        await using var tap = Tap(server.Address, sent);
        var token = string.Concat(Enumerable.Repeat(Marker, 400));
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(tap.Address, mode) with { Credentials = new SqlCredentials.AccessToken(token) },
        });
        if (accepted)
        {
            await using var client = await ConnectAsync(ClientConfig(proxy.Address));
        }
        else
        {
            Assert.Equal(18456, await ErrorAsync(() => ConnectAsync(ClientConfig(proxy.Address))));
        }

        Assert.False(Holds(sent, Marker));
    }

    /// <summary>
    /// Each side has the packet size that its own encryption allows, and messages of any size cross. The test server refuses
    /// a TLS record that is not one packet.
    /// </summary>
    [Theory]
    [InlineData(EncryptionMode.NotSupported, EncryptionMode.NotSupported, 32_767, 32_767)]
    [InlineData(EncryptionMode.NotSupported, EncryptionMode.On, 32_767, 16_383)]
    [InlineData(EncryptionMode.NotSupported, EncryptionMode.Strict, 32_767, 16_383)]
    [InlineData(EncryptionMode.On, EncryptionMode.NotSupported, 16_383, 16_383)]
    [InlineData(EncryptionMode.Strict, EncryptionMode.On, 16_383, 16_383)]
    public async Task Sizes_packets_for_each_side(EncryptionMode near, EncryptionMode far, int nearSize, int farSize)
    {
        await using var server = new EchoServer();
        foreach (var filtered in new[] { false, true })
        {
            await using var proxy = Terminate(new SqlProxyOptions
            {
                Upstream = UpstreamConfig(server.Address, far),
                Messages = new RelayOptions { FilterResponses = filtered },
            });
            await using var client = await ConnectAsync(ClientConfig(proxy.Address, near) with { PacketSize = 32_767 });
            Assert.Equal(nearSize, client.Info.PacketSize);
            Assert.Equal((uint)farSize, server.TakeLogin().Login.PacketSize);
            foreach (var length in new[] { 2_048, 8_180, 16_384, 50_000 })
            {
                var text = new string('x', length);
                Assert.Equal(text, await ScalarAsync(client, text));
            }
        }
    }

    /// <summary>
    /// With login-only encryption, the first packet of LOGIN7 is encrypted and the others are not ([MS-TDS] 3.2.5.3). To the
    /// server, through a relay and through the terminating proxy.
    /// </summary>
    [Fact]
    public async Task A_long_login_with_login_only_encryption()
    {
        await using var server = new EchoServer();
        await using var relay = Relay(server.Address, new());
        await using var proxy = Terminate(server.Address);
        foreach (var (target, user, password) in new[]
        {
            (server.Address, EchoServer.UserName, EchoServer.Password),
            (relay.Address, EchoServer.UserName, EchoServer.Password),
            (proxy.Address, ProxyUser, ProxyPassword),
        })
        {
            using var sent = new MemoryStream();
            await using var tap = Tap(target, sent);
            var config = Config(tap.Address, EncryptionMode.Off, user, password) with
            {
                ApplicationName = new string('a', 5_000) + "the end",
            };
            await using var client = await ConnectAsync(config);
            Assert.Equal(NegotiatedEncryption.LoginOnly, client.Info.Encryption);
            Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
            Assert.Equal(config.ApplicationName, server.TakeLogin().Login.AppName);
            Assert.True(Holds(sent, "the end"));
            Assert.False(Holds(sent, user));
        }
    }

    /// <summary>
    /// The client learns the language of the session that the server opened, or session recovery would restore another. Its
    /// read-only intent reaches the server.
    /// </summary>
    [Fact]
    public async Task Reports_the_language_and_passes_the_intent()
    {
        await using var server = new EchoServer(new() { DefaultLanguage = "Français" });
        await using var proxy = Terminate(server.Address);
        await using (var client = await ConnectAsync(ClientConfig(proxy.Address)))
        {
            Assert.Equal("Français", client.Info.Language);
            Assert.Equal(LoginTypeFlags.None, server.TakeLogin().Login.TypeFlags & LoginTypeFlags.ReadOnlyIntent);
        }

        await using (var client = await ConnectAsync(ClientConfig(proxy.Address) with
        {
            Language = "Deutsch",
            ApplicationIntent = ApplicationIntent.ReadOnly,
        }))
        {
            Assert.Equal("Deutsch", client.Info.Language);
            Assert.NotEqual(LoginTypeFlags.None, server.TakeLogin().Login.TypeFlags & LoginTypeFlags.ReadOnlyIntent);
        }
    }

    /// <summary>
    /// A message that the client abandoned reaches the server abandoned, and unseen by the filter: it must not run.
    /// </summary>
    [Fact]
    public async Task An_abandoned_message_does_not_run()
    {
        await using var server = new EchoServer();
        var log = new ConcurrentQueue<string>();
        await using var proxy = Terminate(server.Address, new TestFilter(log));
        await using var stream = MemoryNetwork.Instance.Connect(proxy.Address);
        var config = ClientConfig(proxy.Address, EncryptionMode.NotSupported);
        using var client = await TestTdsClient.ConnectAsync(stream, config).WaitAsync(Limit);
        var batch = new SqlBatch(new AllHeaders(), "SELECT 'abandoned'").Encode();
        var message = new TdsMessage(PacketType.SqlBatch, batch).ToPackets(Packet.DefaultSize);
        message[1] |= (byte)PacketStatus.Ignore;
        await client.Current.WriteAsync(message);
        var tokens = await client.ReadTokensAsync().WaitAsync(Limit);
        Assert.DoesNotContain(tokens, token => token is RowToken);
        Assert.DoesNotContain("> Batch", log);
        Assert.Contains(await client.BatchAsync("SELECT 1").WaitAsync(Limit), token => token is RowToken);
    }

    /// <summary>The reset asked for by an abandoned request is still to be done.</summary>
    [Fact]
    public async Task An_abandoned_message_leaves_its_reset_to_the_next()
    {
        await using var server = new EchoServer();
        await using var proxy = Terminate(server.Address, new TestFilter(new()));
        await using var stream = MemoryNetwork.Instance.Connect(proxy.Address);
        var config = ClientConfig(proxy.Address, EncryptionMode.NotSupported);
        using var client = await TestTdsClient.ConnectAsync(stream, config).WaitAsync(Limit);
        var message = new TdsMessage(
            PacketType.SqlBatch,
            new SqlBatch(new AllHeaders(), "SELECT 1").Encode(),
            PacketStatus.ResetConnection).ToPackets(Packet.DefaultSize);
        message[1] |= (byte)PacketStatus.Ignore;
        await client.Current.WriteAsync(message);
        await client.ReadTokensAsync().WaitAsync(Limit);
        var row = (await client.BatchAsync("RESETS").WaitAsync(Limit)).OfType<RowToken>().Single();
        Assert.Equal("1", row.Values[0].AsString());
    }

    /// <summary>What the server would not do must not look done.</summary>
    [Theory]
    [InlineData("version", "TDS 7.3")]
    [InlineData("password", "passwords")]
    [InlineData("file", "databases")]
    public async Task Refuses_logins_it_cannot_pass_on(string what, string reason)
    {
        await using var server = new EchoServer();
        await using var proxy = Terminate(server.Address, new TestFilter(new()));
        await using var stream = MemoryNetwork.Instance.Connect(proxy.Address);
        using var client = new TestTdsClient(stream);
        await client.SendAsync(PacketType.PreLogin, new PreLogin { Encryption = PreLoginEncryption.NotSupported }.Encode());
        await client.ReadMessageAsync().WaitAsync(Limit);
        var login = new Login7
        {
            TdsVersion = what == "version" ? TdsVersion.V7_1 : TdsVersion.V7_4,
            UserName = ProxyUser,
            Password = ProxyPassword,
            ChangePassword = what == "password" ? "new" : "",
            AttachDbFile = what == "file" ? "c:\\data.mdf" : "",
        };
        await client.SendAsync(PacketType.Login7, login.Encode());
        var tokens = TestTdsClient.Decode(await client.ReadMessageAsync().WaitAsync(Limit));
        Assert.Contains(reason, Assert.IsType<MessageToken>(tokens[0]).Message.Message);
        Assert.False(server.HasLogins);
    }

    /// <summary>An account that the connector gives for a connection replaces the proxy's own, and so does its KDC.</summary>
    [Fact]
    public async Task Uses_the_account_of_the_connection()
    {
        await using var server = new EchoServer();
        using var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = Config(server.Address, EncryptionMode.On, "nobody", ""),
            Client = TrustAnyCertificate with { StreamConnector = new AccountConnector() },
            Certificate = TestTdsClient.Certificate,
        });
        await using var listener = new Listener(async (stream, token) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            await proxy.TerminateAsync(stream, authenticator, null, token);
        });
        await using var client = await ConnectAsync(ClientConfig(listener.Address));
        Assert.Equal(EchoServer.UserName, server.TakeLogin().UserName);
    }

    /// <summary>Connects with a ticket, or fails: see <see cref="KerberosContextFactory"/>. Several tries take their time.</summary>
    private static Task<Client> ConnectWithKerberosAsync(SqlConfig config) => Client.ConnectAsync(
        config with { ConnectTimeout = TimeSpan.FromMinutes(1) },
        TrustAnyCertificate with { SecurityContextFactory = KerberosContextFactory.Instance });

    private static SqlConfig Windows(
        IPEndPoint address,
        EncryptionMode mode,
        SspiPackage package,
        string user,
        string password,
        bool binds = true) => ClientConfig(address, mode) with
        {
            Credentials = new SqlCredentials.Integrated(new SspiCredentials
            {
                Package = package,
                Backend = SecurityBackend.Portable,
                UserName = user,
                Domain = "EXAMPLE",
                Password = password,
                ChannelBinding = binds,
            }),
        };

    /// <summary>The connections of a client, for a test to close them on its side.</summary>
    private sealed class KeptStreams(MemoryListener listener) : IStreamConnector
    {
        public Stream? Last { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            Last = listener.Connect();
            return new(new ConnectedStream(Last));
        }
    }

    private sealed class AccountConnector : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            await MemoryNetwork.Instance.ConnectAsync(host, port, cancellationToken) with
            {
                Credential = new NetworkCredential(EchoServer.UserName, EchoServer.Password),
            };
    }
}
