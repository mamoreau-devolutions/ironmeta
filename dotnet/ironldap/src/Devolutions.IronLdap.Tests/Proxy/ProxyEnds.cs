using System.Net;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>How a client connects to a proxy, and binds.</summary>
public enum Way
{
    Simple,
    Sealed,
    StartTls,
    Ldaps,
}

/// <summary>
/// Large searches through a proxy to their end, and what ends them before: the client that leaves, and the connection to
/// the server that breaks. With this client, or that of Windows.
/// </summary>
/// <param name="plain">The options of a connection to the server.</param>
/// <param name="ldapsPort">Its port for LDAPS.</param>
/// <param name="account">An account of the server.</param>
/// <param name="simpleName">The name of a simple bind for this account.</param>
/// <param name="dn">A subtree of the server with a thousand entries and more.</param>
/// <param name="sealsTogether">
/// Whether the server seals the results of a search in one buffer, as Active Directory does: over a megabyte, of which
/// nothing can be read before its end.
/// </param>
internal sealed class ProxyEnds(
    LdapClientOptions plain, int ldapsPort, NetworkCredential account, string simpleName, string dn, bool sealsTogether)
{
    private const string All = "(objectClass=*)";
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(90);
    private static readonly NetworkCredential s_operator = new("operator", "operator-secret", "GATEWAY");

    public async Task CheckAsync(bool terminates, Way way, bool isWindows)
    {
        using var certificates = new Certificates();
        var connector = new Breaking(plain.Connector);
        var isUpstreamTls = way == Way.Ldaps || (way == Way.Simple && !terminates);
        var options = new LdapProxyOptions
        {
            Upstream = plain with
            {
                Tls = isUpstreamTls ? LdapTlsMode.Ldaps : LdapTlsMode.None,
                Port = isUpstreamTls ? ldapsPort : plain.Port,
                TlsOptions = new LdapTlsOptions { TrustServerCertificate = true },
                Connector = connector,
                Authentication = terminates ? Sasl(account) : null,
            },
            Certificate = certificates.IssueServer(),
            ClientAccounts = terminates ? [s_operator] : [],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        await using var proxy = terminates
            ? TestProxy.Terminate(options, authenticator: new Anyone())
            : TestProxy.Relay(options);
        var port = way == Way.Ldaps ? proxy.Listen(isLdaps: true) : proxy.Port;
        var tls = way switch
        {
            Way.StartTls => LdapTlsMode.StartTls,
            Way.Ldaps => LdapTlsMode.Ldaps,
            _ => LdapTlsMode.None,
        };
        var fewest = sealsTogether && !isUpstreamTls ? 0 : 20;
        int expected;
        await using (var direct = await LdapClient.ConnectAsync(plain with { Authentication = Sasl(account) }))
        {
            expected = await CountAsync(direct);
        }

        Assert.True(expected > 1000, $"only {expected} entries");
        if (isWindows)
        {
            await Task.Run(CheckWindows).WaitAsync(s_patience * 2);
        }
        else
        {
            await CheckAsync();
        }

        async Task CheckAsync()
        {
            await using (var client = await ConnectAsync())
            {
                Assert.Equal(expected, await CountAsync(client));
            }

            await connector.WaitForTheEndAsync();

            // The client leaves with the search still running.
            await using (var client = await ConnectAsync())
            {
                using var search = client.Search(Everything);
                for (var i = 0; i < 20; i++)
                {
                    Assert.IsType<SearchItem.Entry>(await search.ReadAsync());
                }
            }

            await connector.WaitForTheEndAsync();
            foreach (var isReset in new[] { false, true })
            {
                await using var client = await ConnectAsync();
                connector.BreakAfter(300_000, isReset);
                var taken = 0;
                using var search = client.Search(Everything);
                var error = await Record.ExceptionAsync(async () =>
                {
                    while (await search.ReadAsync().AsTask().WaitAsync(s_patience) is not null)
                    {
                        taken++;
                    }
                });
                if (terminates)
                {
                    // The proxy answers what the server no longer does, and can connect again.
                    Assert.Equal(ResultCode.Unavailable, Assert.IsType<LdapResultException>(error).ResultCode);
                }
                else
                {
                    Assert.IsType<LdapConnectionClosedException>(error);
                }

                Assert.InRange(taken, fewest, 999);
                await connector.WaitForTheEndAsync();
            }
        }

        void CheckWindows()
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException();
            }

            using (var client = Connect())
            {
                Assert.Equal(expected, client.CountPaged(dn, All, 1000));
            }

            connector.WaitForTheEndAsync().GetAwaiter().GetResult();
            using (var client = Connect())
            {
                Assert.True(client.Take(dn, All, 20, out _));
            }

            connector.WaitForTheEndAsync().GetAwaiter().GetResult();
            foreach (var isReset in new[] { false, true })
            {
                using var client = Connect();
                connector.BreakAfter(300_000, isReset);
                Assert.False(client.Take(dn, All, int.MaxValue, out var taken));
                Assert.InRange(taken, fewest, 999);
                connector.WaitForTheEndAsync().GetAwaiter().GetResult();
            }

            WindowsLdap Connect()
            {
                var client = new WindowsLdap(port, tls);
                var user = terminates ? s_operator : account;
                if (way == Way.Sealed)
                {
                    client.BindNegotiate(user.Domain, user.UserName, user.Password, true);
                }
                else if (terminates)
                {
                    client.BindSimple(TestProxy.Gateway, "token");
                }
                else
                {
                    client.BindSimple(simpleName, account.Password);
                }

                return client;
            }
        }

        async Task<LdapClient> ConnectAsync()
        {
            var authentication = way == Way.Sealed
                ? Sasl(terminates ? s_operator : account)
                : terminates ? TestProxy.Token() : LdapAuthentication.Simple(simpleName, account.Password);
            var client = await LdapClient.ConnectAsync(new LdapClientOptions
            {
                ServerName = "localhost",
                Host = "127.0.0.1",
                Port = port,
                Tls = tls,
                TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
                Authentication = authentication,
                AllowCleartextPassword = true,
            });
            Assert.Equal(way == Way.Sealed, client.HasSaslLayer);
            return client;
        }
    }

    private SearchRequest Everything => new(dn, SearchScope.WholeSubtree, Filter.MatchAll);

    private static LdapAuthentication Sasl(NetworkCredential credential) => LdapAuthentication.Sasl(new LdapCredentials
    {
        Credential = credential,
        Package = SecurityPackage.Ntlm,
    });

    private async Task<int> CountAsync(LdapClient client)
    {
        using var paged = client.SearchPaged(Everything, 1000);
        var count = 0;
        await foreach (var item in paged)
        {
            count += item is SearchItem.Entry ? 1 : 0;
        }

        return count;
    }

    private sealed class Anyone : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name, ReadOnlyMemory<byte> password, CancellationToken cancellationToken) =>
            Encoding.UTF8.GetString(password.Span) == "token"
                ? default
                : throw Refuse(ResultCode.InvalidCredentials, "wrong gateway token");
    }

    /// <summary>Breaks its last connection when told to, and tells when its user has closed it.</summary>
    private sealed class Breaking(IStreamConnector inner) : IStreamConnector
    {
        private volatile Connection? _last;

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var connected = await inner.ConnectAsync(host, port, cancellationToken);
            _last = new Connection(connected.Stream);
            return new ConnectedStream(_last);
        }

        public void BreakAfter(int count, bool isReset) => _last!.BreakAfter(count, isReset);

        public Task WaitForTheEndAsync() => _last!.Closed.WaitAsync(ScriptedServer.Patience);

        private sealed class Connection(Stream stream) : DelegatingStream(stream)
        {
            private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private volatile bool _isReset;
            private int _left = int.MaxValue;

            public Task Closed => _closed.Task;

            public void BreakAfter(int count, bool isReset)
            {
                _isReset = isReset;
                Volatile.Write(ref _left, count);
            }

            public override async ValueTask<int> ReadAsync(
                Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (Volatile.Read(ref _left) <= 0)
                {
                    return _isReset ? throw new IOException("reset") : 0;
                }

                var count = await base.ReadAsync(buffer, cancellationToken);
                Interlocked.Add(ref _left, -count);
                return count;
            }

            protected override void Dispose(bool disposing)
            {
                base.Dispose(disposing);
                _closed.TrySetResult();
            }
        }
    }
}
