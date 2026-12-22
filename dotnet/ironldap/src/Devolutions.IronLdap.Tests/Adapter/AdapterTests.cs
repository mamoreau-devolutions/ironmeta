using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronLdap.Tests.Discovery;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Adapter;

/// <summary>
/// What the applications of Devolutions do with their own LDAP client, done with this library: a test for each of their
/// needs, in the shape of their calls.
/// </summary>
public class AdapterTests
{
    private const string Disabled = "(userAccountControl:1.2.840.113556.1.4.803:=2)";

    private static readonly NetlogonResponse Ping = new()
    {
        DnsDomainName = "example.com",
        NetBiosDomainName = "EXAMPLE",
        DnsHostName = "dc1.example.com",
        Flags = DomainControllerFlags.Writable | DomainControllerFlags.ClosestSite,
    };

    private static readonly Authentication AdminNtlm = new("admin", Password, "EXAMPLE", BindMethod.SaslNtlm);

    private static SessionFactory Direct(TestServer server) => new((_, _) => To(server.Port));

    private static RecordingConnector To(int port) => new((_, _) => new IPEndPoint(IPAddress.Loopback, port));

    private static SessionOptions Options(Authentication? authentication = null, bool useTls = false) =>
        new(new Endpoint("dc1.example.com", useTls ? 636 : 389, useTls))
        { Authentication = authentication ?? AdminNtlm };

    /// <summary>The console: opens a session, browses, creates, renames, moves and deletes.</summary>
    [Fact]
    public async Task ConsoleOperations()
    {
        await using var server = Start();
        using var session = Direct(server).Open(Options());
        var ldap = session.Connection;
        Assert.Equal([Base], session.BaseDns);
        Assert.Contains(Base, ldap.RootDse!.NamingContexts);
        Assert.Equal("Admin", ldap.GetEntry(Admin, "cn")!["cn"].StringValue);

        var dn = $"CN=New,{Users}";
        Assert.Equal(0u, ldap.AddEntry(dn, new("objectClass", "user"), new("description", "a")).ResultCode);
        Assert.Equal(68u, ldap.AddEntry(dn, new PartialAttribute("objectClass", "user")).ResultCode);
        Assert.Equal(
            0u,
            ldap.ModifyEntry(dn, Change.Replace("description", "b"),
                Change.Add("telephoneNumber", "1", "2")).ResultCode);
        Assert.Equal(0u, ldap.ModifyEntry(dn, Change.Delete("telephoneNumber", "1")).ResultCode);
        var entry = ldap.GetEntry(dn)!;
        Assert.Equal(("b", "2"), (entry["description"].StringValue, entry["TelephoneNumber"].StringValue));

        // A missing attribute is an empty value.
        Assert.Equal(("", 0, null), (entry["mail"].StringValue, entry["mail"].IntValue, entry["mail"].SidValue));

        // Names with commas, which split no more.
        const string Name = "Doe, \"Jane\" + #1 \\ é";
        Assert.Equal(0u, ldap.Rename(dn, Name).ResultCode);
        dn = $"CN={DistinguishedName.Escape(Name)},{Users}";
        entry = ldap.GetEntry(dn)!;
        Assert.Equal(Name,
            DistinguishedName.ParseRdn(DistinguishedName.Split(entry.DistinguishedName)[0])!.Value.Value);
        Assert.Equal(Name, entry["cn"].StringValue);
        Assert.Equal(Users, DistinguishedName.Parent(entry.DistinguishedName));

        Assert.Equal(0u,
            ldap.AddEntry($"OU=Other,{Base}", new PartialAttribute("objectClass", "organizationalUnit")).ResultCode);
        Assert.Equal(0u, ldap.ModifyDn(dn, "CN=Moved", $"OU=Other,{Base}").ResultCode);
        Assert.Equal(0u, ldap.DeleteEntry($"CN=Moved,OU=Other,{Base}").ResultCode);
        var missing = ldap.DeleteEntry($"CN=Moved,OU=Other,{Base}");
        Assert.Equal((32u, $"OU=Other,{Base}"), (missing.ResultCode, missing.MatchedDn));
    }

    [Fact]
    public async Task SearchesPagingAndSorting()
    {
        var directory = Directory();
        for (var i = 0; i < 2500; i++)
        {
            directory.Put($"CN=PC{i:D4},{Base}", new("objectClass", "computer"), new("cn", $"PC{i:D4}"));
        }

        await using var server = Start(null, directory);
        using var session = Direct(server).Open(Options());
        var ldap = session.Connection;
        Assert.Equal(2500,
            ldap.SearchLoadAll(Base, SearchScope.WholeSubtree, "(objectClass=computer)", "cn").Entries.Count);

        // A size limit gives code 4 with the entries found, for paging by key: from a name on, sorted.
        var names = new List<string>();
        for (var from = ""; names.Count < 30; from = names[^1])
        {
            var filter = from.Length == 0
                ? "(cn=PC*)"
                : $"(&(cn=PC*)(cn>={Filter.Escape(from)})(!cn={Filter.Escape(from)}))";
            var page = ldap.Search(
                Base, SearchScope.WholeSubtree, filter,
                    [Control.Create(new SortRequest(new SortKey("cn")), true)], 10, "cn");
            Assert.Equal((4u, 10), (page.ResultCode, page.Entries.Count));
            names.AddRange(page.Entries.Select(e => e["cn"].StringValue));
        }

        Assert.Equal(Enumerable.Range(0, 30).Select(i => $"PC{i:D4}"), names);
        var last = ldap.Search(
            Base,
            SearchScope.WholeSubtree,
            "(cn=PC*)",
            [Control.Create(new SortRequest(new SortKey("cn", ReverseOrder: true)), true)],
            1,
            "cn");
        Assert.Equal("PC2499", Assert.Single(last.Entries)["cn"].StringValue);
        Assert.Equal(ResultCode.Success, last.Controls.Find<SortResponse>()!.SortResult);

        // Code 12, after which the console does without the control.
        Assert.Equal(
            12u, ldap.Search(Base, SearchScope.BaseObject, Disabled, [new Control("1.2.3", true, null)]).ResultCode);
    }

    /// <summary>The filters of the applications, and those that their users write.</summary>
    [Fact]
    public async Task Filters()
    {
        byte[] sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        await using var server = Start(null, Directory().Put(
            $"CN=System,{Users}",
            new("objectClass", "group"),
            new("whenChanged", "20261220120000.0Z"),
            new("objectSid", [sid])));
        using var session = Direct(server).Open(Options());
        int Count(string filter) => session.Connection.Search(Base, SearchScope.WholeSubtree, filter).Entries.Count;
        Assert.Equal(4, Count(Disabled));
        Assert.Equal(4, Count(Disabled.Trim('(', ')')));
        Assert.Equal(3, Count("&(cn=*user*)(!userAccountControl:1.2.840.113556.1.4.803:=2)"));
        Assert.Equal(1, Count("(|(objectSid=S-1-5-18)(samAccountName=S-1-5-18)(userPrincipalName=S-1-5-18))"));
        var day = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(1, Count($"(whenChanged>={ActiveDirectory.FormatGeneralizedTime(day)})"));

        // Values from elsewhere are escaped, or the filter is made of objects.
        Assert.Equal(0, Count($"(cn={Filter.Escape("*)(objectClass=*")})"));
        Assert.Throws<FilterParseException>(() => Count("(&(cn=a)((cn=b)(cn=c)))"));

        var entry = session.Connection.GetEntry($"CN=System,{Users}")!;
        Assert.Equal("S-1-5-18", entry["objectSid"].SidValue);
        Assert.Equal(day.AddHours(12), entry["whenChanged"].DateValue);
        var flags = (UserAccountControl)session.Connection.GetEntry(User(0))!["userAccountControl"].IntValue;
        Assert.Equal(UserAccountControl.NormalAccount | UserAccountControl.AccountDisabled, flags);
    }

    /// <summary>A member list that is cut would make a synchronization delete memberships.</summary>
    [Fact]
    public async Task LargeGroups()
    {
        await using var server = Start(new LdapServerOptions { MaxValueRange = 3 });
        using var session = Direct(server).Open(Options());
        Assert.Empty(session.Connection.GetEntry(Group, "member")!["member"].Bytes);
        Assert.Equal(7, session.Connection.GetAllValues(Group, "member").Strings.Distinct().Count());
        Assert.Empty(session.Connection.GetAllValues(Group, "description").Bytes);
    }

    /// <summary>Rotation of a password: code 53 means that the policy refuses it.</summary>
    [Fact]
    public async Task PasswordReset()
    {
        await using var server = Start();
        using var session = Direct(server).Open(Options());
        Assert.Equal(0u, session.Connection.ResetPassword(User(1), "N3w-password").ResultCode);
        Assert.Equal("0", session.Connection.GetEntry(User(1))!["lockoutTime"].StringValue);
        Assert.Equal(0u, session.Connection.ModifyEntry(User(1), Change.Add("sAMAccountName", "user1")).ResultCode);
        Direct(server).Open(Options(AdminNtlm with { UserName = "user1", Password = "N3w-password" })).Dispose();
        Assert.Equal(53u, session.Connection.ModifyEntry(User(1), Change.Add("unicodePwd", "\"x\"")).ResultCode);

        // The Win32 error in the text of Active Directory tells more than the code.
        Assert.Equal(0x52Du,
            ActiveDirectory.Win32Error("0000052D: SvcErr: DSID-031A126C, problem 5003 (WILL_NOT_PERFORM)"));
    }

    /// <summary>
    /// Temporary access: a group that disappears, whose life is extended with a change of its attribute.
    /// </summary>
    [Fact]
    public async Task JustInTimeAccess()
    {
        await using var server = Start();
        using var session = Direct(server).Open(Options());
        var ldap = session.Connection;
        var dn = $"CN=JIT,{Users}";
        Assert.Equal(0u, ldap.AddEntry(
            dn,
            new("objectClass", "group", "top", "dynamicObject"),
            new("sAMAccountName", "JIT"),
            new("entryTTL", "1000"),
            new("member", User(1))).ResultCode);
        Assert.InRange(ldap.GetEntry(dn, "entryTTL")!["entryTTL"].IntValue, 900, 1000);
        Assert.Equal(0u, ldap.ModifyEntry(dn, Change.Replace("entryTTL", "5000")).ResultCode);
        Assert.InRange(ldap.GetEntry(dn, "entryTTL")!["entryTTL"].IntValue, 4900, 5000);
        Assert.Equal(0u, ldap.ModifyEntry(Group, Change.Add("member", dn)).ResultCode);
        Assert.Contains(dn, ldap.GetAllValues(Group, "member").Strings);

        var expiry = DateTimeOffset.UtcNow.AddHours(1);
        Assert.Equal(0u, ldap.AddEntry(
            $"CN=Temporary,{Users}",
            new("objectClass", "user"),
            new("userAccountControl", "514"),
            new("accountExpires", ActiveDirectory.FormatFileTime(expiry))).ResultCode);
        Assert.Equal(expiry, ldap.GetEntry($"CN=Temporary,{Users}")!["accountExpires"].DateValue);
        Assert.Equal(0u, ldap.DeleteEntry(dn).ResultCode);
    }

    /// <summary>Every bind of the applications, and what each needs from the connection.</summary>
    [Fact]
    public async Task BindMethods()
    {
        using var certificates = new Certificates();
        await using var server = Start(
            new LdapServerOptions { Certificate = certificates.IssueServer("dc1.example.com") });
        var ldaps = server.Listen(isLdaps: true);
        var tls = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] };
        LdapConnection Connect(Authentication authentication, bool useTls)
        {
            var connection = new LdapConnection((_, _) => To(useTls ? ldaps : server.Port))
            {
                Endpoint = Options(null, useTls).Endpoint,
                Authentication = authentication,
                TlsOptions = tls,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            };
            Assert.Equal(0u, connection.Connect().ResultCode);
            Assert.Equal(0u, connection.LoadRootDse().ResultCode);
            return connection;
        }

        foreach (var useTls in new[] { false, true })
        {
            foreach (var method in new[] { BindMethod.Ntlm, BindMethod.SaslNtlm })
            {
                using var ldap = Connect(AdminNtlm with { Method = method }, useTls);
                Assert.Equal(0u, ldap.Bind().ResultCode);
                Assert.Equal(0u,
                    ldap.ModifyEntry(User(1), Change.Replace("description", $"{method} {useTls}")).ResultCode);
            }
        }

        // The account's DN is no NTLM name: over TLS, a simple bind follows; in clear, it must not.
        var byName = new Authentication(Admin, Password);
        using (var ldap = Connect(byName, true))
        {
            Assert.Equal(0u, ldap.Bind().ResultCode);
        }

        using (var ldap = Connect(byName, false))
        {
            Assert.NotEqual(0u, ldap.Bind().ResultCode);
        }

        using (var ldap = Connect(byName with { Method = BindMethod.Simple }, false))
        {
            // The library itself refuses to send a password in clear.
            Assert.Equal(LdapConnection.ConnectException, ldap.Bind().ResultCode);
        }
    }

    /// <summary>
    /// Sign-in must tell a wrong password from a server that is not there, and never use the process's account.
    /// </summary>
    [Fact]
    public async Task ReasonsOfAFailure()
    {
        await using var server = Start();
        uint Code(SessionFactory factory, Authentication authentication) =>
            Assert.Throws<SessionException>(() => factory.Open(Options(authentication))).Result.ResultCode;
        Assert.Equal(49u, Code(Direct(server), AdminNtlm with { Password = "wrong" }));
        Assert.Equal(LdapConnection.ConnectException, Code(Direct(server), AdminNtlm with { UserName = "" }));
        var closed = new TcpListener(IPAddress.Loopback, 0);
        closed.Start();
        var port = ((IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        Assert.Equal(LdapConnection.ConnectFailed, Code(new SessionFactory((_, _) => To(port)), AdminNtlm));
        Assert.Equal(
            LdapConnection.ConnectException,
            Code(new SessionFactory((_, _) => new RecordingConnector((_, _) => null)), AdminNtlm));
    }

    /// <summary>
    /// Kerberos: the realm from the short name of the domain, the service from the name that the user gave, or from the
    /// server for an address; the current user only when asked.
    /// </summary>
    [Theory]
    [InlineData("dc1.example.com", "EXAMPLE", "ldap/dc1.example.com", "example.com")]
    [InlineData("127.0.0.1", "example.com", "ldap/dc1.example.com", "example.com")]
    [InlineData("other.example.com", "UNKNOWN", "ldap/other.example.com", "UNKNOWN")]
    public async Task KerberosNames(string host, string domain, string service, string realm)
    {
        await using var server = TestServer.Start(new LdapServerOptions
        {
            Netlogon = Ping,
            SecurityContextFactory = new ScriptedFactory(),
        });
        var asked = new List<ClientSecurityOptions>();
        var factory = new ScriptedFactory(options =>
        {
            asked.Add(options);
            throw new NotSupportedException("seen");
        });
        using var ldap = new LdapConnection((_, _) => To(server.Port))
        {
            Endpoint = new Endpoint(host, 389, false),
            Authentication = new("admin", Password, domain, BindMethod.SaslKerberos),
            SecurityContextFactory = factory,
        };
        Assert.Equal(0u, ldap.Connect().ResultCode);
        Assert.NotEqual(0u, ldap.Bind().ResultCode);
        var options = Assert.Single(asked);
        Assert.Equal(SecurityPackage.Kerberos, options.Package);
        Assert.Equal(service, options.TargetName);
        Assert.Equal(realm, options.Credential!.Domain);
        Assert.False(options.UseCurrentUser);
    }

    /// <summary>
    /// Devolutions Gateway: a token for each connection, renewed when the connection is opened again, with the account
    /// to use on it; and a referral is a connection to another server.
    /// </summary>
    [Fact]
    public async Task ThroughAGateway()
    {
        await using var remote = Start(null, new LdapDirectory()
            .PutNamingContext("DC=child,DC=example,DC=com", new PartialAttribute("objectClass", "domain"))
            .Put("CN=Temporary,DC=child,DC=example,DC=com", Account("temporary-2")));
        var directory = Directory()
            .Put($"CN=Gateway,{Users}", Account("temporary-1"))
            .Put($"CN=Again,{Users}", Account("temporary-3"))
            .Put(
                $"DC=child,{Base}",
                new("objectClass", "referral"),
                new("ref", "ldap://dc.child.example.com/DC=child,DC=example,DC=com"));
        await using var server = Start(null, directory);
        var tokens = 0;
        var refreshes = new List<bool>();
        var streams = new List<Stream>();
        IStreamConnector Gateway(LdapConnection ldap, bool isRefresh)
        {
            refreshes.Add(isRefresh);
            return new RecordingConnector((host, _) =>
                new(IPAddress.Loopback, host == "dc.child.example.com" ? remote.Port : server.Port))
            {
                Complete = (_, stream) =>
                {
                    streams.Add(stream.Stream);
                    return stream with
                    {
                        Credential = new NetworkCredential($"temporary-{++tokens}", Password, "EXAMPLE"),
                    };
                },
            };
        }

        var factory = new SessionFactory(Gateway) { AllowCrossHostReferrals = true };
        using var session = factory.Open(Options(new("the user", "types nothing", "", BindMethod.SaslNtlm)));
        var ldap = session.Connection;
        Assert.Equal(1, tokens);
        var child = ldap.Search($"DC=child,{Base}", SearchScope.WholeSubtree, "(objectClass=user)", null, 0, "cn");
        Assert.Equal((0u, 2), (child.ResultCode, tokens));
        Assert.Equal("CN=Temporary,DC=child,DC=example,DC=com", Assert.Single(child.Entries).DistinguishedName);

        // The connection is lost: the next search finds another one.
        streams[0].Dispose();
        Assert.Equal(0u, ldap.Search(Base, SearchScope.BaseObject, "(objectClass=*)").ResultCode);
        Assert.Equal((3, true), (tokens, refreshes[^1]));

        // Unless the application allows it, a referral is an answer.
        using var strict = new SessionFactory((_, _) => To(server.Port)).Open(Options());
        Assert.Equal(10u, strict.Connection.Search($"DC=child,{Base}", SearchScope.BaseObject, "(cn=*)").ResultCode);

        static PartialAttribute[] Account(string name) =>
            [new("objectClass", "user"), new("sAMAccountName", name), new("userPassword", Password)];
    }

    /// <summary>A change whose answer is lost is not made twice; a search is.</summary>
    [Fact]
    public async Task LostConnectionDuringARequest()
    {
        await using var server = Start();
        var streams = new List<LosingStream>();
        var connector = new RecordingConnector((_, _) => new IPEndPoint(IPAddress.Loopback, server.Port))
        {
            Complete = (_, stream) =>
            {
                streams.Add(new LosingStream(stream.Stream));
                return stream with { Stream = streams[^1] };
            },
        };
        using var session = new SessionFactory((_, _) => connector).Open(Options());
        var ldap = session.Connection;
        streams[^1].LosesAnswers = true;
        var add = ldap.ModifyEntry(User(1), Change.Add("description", "once"));
        Assert.Equal(LdapConnection.ConnectException, add.ResultCode);
        Assert.Single(streams);
        Assert.Equal("once", ldap.GetEntry(User(1))!["description"].StringValue);
        Assert.Equal(2, streams.Count);
        streams[^1].LosesAnswers = true;
        Assert.Equal("once", ldap.GetEntry(User(1))!["description"].StringValue);
        Assert.Equal(3, streams.Count);
    }

    /// <summary>
    /// Trust: a refused certificate is kept, to show it; then the application trusts it by its SHA-256 thumbprint.
    /// Without a callback, only a valid certificate will do.
    /// </summary>
    [Fact]
    public async Task CertificateTrust()
    {
        using var certificates = new Certificates();
        await using var server = Start(
            new LdapServerOptions { Certificate = certificates.IssueServer("dc1.example.com") });
        var port = server.Listen(isLdaps: true);
        var trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        X509Certificate2? refused = null;
        SessionFactory Factory(LdapTlsOptions tls) => new((_, _) => To(port)) { TlsOptions = tls };
        var options = Options(AdminNtlm, useTls: true);
        var asking = Factory(new LdapTlsOptions
        {
            CertificateValidationCallback = (_, certificate, _, errors) =>
            {
                if (errors == System.Net.Security.SslPolicyErrors.None
                    || trusted.Contains(certificate!.GetCertHashString(HashAlgorithmName.SHA256)))
                {
                    return true;
                }

                refused = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                return false;
            },
        });
        Assert.Throws<SessionException>(() => Factory(new LdapTlsOptions()).Open(options));
        Assert.Throws<SessionException>(() => asking.Open(options));
        Assert.Equal("CN=dc1.example.com", refused!.Subject);
        trusted.Add(refused.GetCertHashString(HashAlgorithmName.SHA256));
        refused.Dispose();
        asking.Open(options).Dispose();
    }

    /// <summary>"My domain": any controller that answers.</summary>
    [Fact]
    public async Task AnyControllerOfADomain()
    {
        await using var dns = new DnsServer();
        await using var server = Start(new LdapServerOptions { Netlogon = Ping });
        dns.Add(
            "_ldap._tcp.dc._msdcs.example.com",
            new SrvRecord("dead.example.com", 389, 0, 0),
            new SrvRecord("dc1.example.com", 389, 1, 0));
        var connector = new RecordingConnector(
            (host, _) => host == "dc1.example.com" ? new IPEndPoint(IPAddress.Loopback, server.Port) : null);
        var factory = new SessionFactory((_, _) => connector)
        {
            Locator = new DomainControllerLocator { Resolver = dns.Resolver },
        };
        using var session = factory.Open(new SessionOptions(new Endpoint("example.com", 389, false))
        {
            Authentication = AdminNtlm,
        });
        Assert.Equal(["dead.example.com:389", "dc1.example.com:389"], connector.Calls);
        Assert.NotNull(session.Connection.GetEntry(Base));
    }

    /// <summary>
    /// The calls block their thread. On one that must also run what they wait for, as in a user interface, they
    /// would never end if the library came back to it.
    /// </summary>
    [Fact]
    public async Task BlockingCallsOnASingleThread()
    {
        await using var server = Start();
        using var work = new BlockingCollection<Action>();
        var posted = 0;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new SingleThread(_ => posted++));
            try
            {
                using var session = Direct(server).Open(Options());
                Assert.Equal(7, session.Connection.GetAllValues(Group, "member").Bytes.Count);
                Assert.Equal(0u,
                    session.Connection.ModifyEntry(User(1), Change.Replace("description", "x")).ResultCode);
                done.SetResult();
            }
            catch (Exception e)
            {
                done.SetException(e);
            }
        })
        {
            IsBackground = true,
        };
        thread.Start();
        await done.Task.WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(0, posted);
    }

    [Fact]
    public async Task Cancellation()
    {
        await using var server = Start();
        using var stop = new CancellationTokenSource();
        var streams = new List<LosingStream>();
        var connector = new RecordingConnector((_, _) => new IPEndPoint(IPAddress.Loopback, server.Port))
        {
            Complete = (_, stream) =>
            {
                streams.Add(new LosingStream(stream.Stream));
                return stream with { Stream = streams[^1] };
            },
        };
        using var session = new SessionFactory((_, _) => connector).Open(Options(), stop.Token);
        streams[^1].HoldsAnswers = true;
        stop.CancelAfter(TimeSpan.FromMilliseconds(200));
        Assert.ThrowsAny<OperationCanceledException>(() => session.Connection.GetEntry(Base));
        Assert.Single(streams);
        Assert.ThrowsAny<OperationCanceledException>(() => Direct(server).Open(Options(), stop.Token));
    }

    /// <summary>The password of Windows LAPS that is not encrypted; a live test decrypts one.</summary>
    [Fact]
    public async Task LocalAdministratorPassword()
    {
        await using var server = Start(null, Directory().Put(
            $"CN=PC,{Users}",
            new("objectClass", "computer"),
            new("msLAPS-Password", """{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}""")));
        using var session = Direct(server).Open(Options());
        var unused = new DpapiNgOptions { Server = "dc1.example.com", Credential = new NetworkCredential("a", "b") };
        var password = session.Connection.ReadLapsPassword($"CN=PC,{Users}", unused)!;
        Assert.Equal(("Administrator", "A6a3#7%eb!5"), (password.AccountName, password.Password));
        Assert.Null(session.Connection.ReadLapsPassword(User(1), unused));
    }

    private sealed class SingleThread(Action<object?> onPost) : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) => onPost(state);

        public override void Send(SendOrPostCallback d, object? state) => onPost(state);
    }

    /// <summary>A connection whose answers can get lost, after the server has them.</summary>
    private sealed class LosingStream(Stream inner) : Stream
    {
        public bool LosesAnswers { get; set; }

        public bool HoldsAnswers { get; set; }

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await inner.ReadAsync(buffer, cancellationToken);
            if (HoldsAnswers)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return LosesAnswers ? 0 : read;
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
