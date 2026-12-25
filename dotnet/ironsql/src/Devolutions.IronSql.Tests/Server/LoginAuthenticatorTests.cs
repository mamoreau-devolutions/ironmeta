using System.Net;
using System.Reflection;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Server;

public class LoginAuthenticatorTests
{
    /// <summary>
    /// A user of another realm whose name looks like that of the account with its domain, as only a Kerberos client's can: it is
    /// not that account, and the domain of its identity is its realm.
    /// </summary>
    [Theory]
    [InlineData(@"CORP\alice")]
    [InlineData(@"EXAMPLE.COM\alice")]
    [InlineData("alice@EXAMPLE.COM")]
    public async Task Reads_the_realm_of_misleading_names(string name)
    {
        var asked = new List<ClientIdentity>();
        var accounts = new LoginAccounts
        {
            WindowsUsers = [new NetworkCredential("alice", ""), new NetworkCredential("alice", "", "EXAMPLE.COM")],
            NetBiosDomainName = "CORP",
            Kerberos = new KerberosLogins(new KerberosServiceKey
            {
                ServicePrincipalName = "MSSQLSvc/proxy.example.com:1433",
                Realm = "EXAMPLE.COM",
                Account = new NetworkCredential("svc-proxy", "Pr0xy-Passw0rd"),
            })
            {
                Accepts = who =>
                {
                    asked.Add(who);
                    return false;
                },
            },
            SecurityContextFactory = new Factory($"{name}@OTHER.COM"),
        };
        using var authenticator = new LoginAuthenticator(accounts);
        var decision = await authenticator.AuthenticateAsync(new LoginRequest(new Login7(), new LoginCredentials.Sspi([1])));
        Assert.Equal(18456, Assert.IsType<LoginDecision.Reject>(decision).Message.Number);
        Assert.Equal(new ClientIdentity(LoginMethod.Kerberos, name, "OTHER.COM"), Assert.Single(asked));
        Assert.Null(authenticator.Identity);
    }

    /// <summary>
    /// An NTLM client may leave its domain out, but not give another one. A name without a domain is that of one user only: the
    /// one without a domain, or else the first.
    /// </summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task Tells_users_by_their_domain(SecurityPackage package)
    {
        var accounts = new LoginAccounts
        {
            WindowsUsers =
            [
                new NetworkCredential("alice", "Passw0rd-1", "ONE"),
                new NetworkCredential("alice", "Passw0rd-2", "TWO"),
                new NetworkCredential("bob", "Passw0rd-3", "TWO"),
                new NetworkCredential("carol", "Passw0rd-4", "ONE"),
                new NetworkCredential("carol", "Passw0rd-5"),
            ],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        // Who the client is: the account, however it wrote the name.
        (string Domain, string User, string Password, string? Identity)[] cases =
        [
            ("ONE", "alice", "Passw0rd-1", @"ONE\alice"),
            ("TWO", "alice", "Passw0rd-2", @"TWO\alice"),
            ("two", "ALICE", "Passw0rd-2", @"TWO\alice"),
            ("TWO", "bob", "Passw0rd-3", @"TWO\bob"),
            ("ONE", "carol", "Passw0rd-4", @"ONE\carol"),
            ("", "alice", "Passw0rd-1", @"ONE\alice"),
            ("", "BOB", "Passw0rd-3", @"TWO\bob"),
            ("", "Carol", "Passw0rd-5", "carol"),
            ("", "alice", "Passw0rd-2", null),
            ("", "carol", "Passw0rd-4", null),
            ("ONE", "alice", "Passw0rd-2", null),
            ("TWO", "alice", "Passw0rd-1", null),
            ("ONE", "bob", "Passw0rd-3", null),
            ("OTHER", "alice", "Passw0rd-1", null),
            ("OTHER", "bob", "Passw0rd-3", null),
            ("", "bob", "Passw0rd-1", null),
            ("", "nobody", "Passw0rd-1", null),
        ];
        var wrong = new List<string>();
        foreach (var (domain, user, password, expected) in cases)
        {
            var identity = await LogInAsync(accounts, package, new NetworkCredential(user, password, domain));
            var name = identity is { Domain: { } its } ? $@"{its}\{identity.Name}" : identity?.Name;
            if (name != expected)
            {
                wrong.Add($@"{domain}\{user} {password}: {identity}");
            }
        }

        Assert.Empty(wrong);
    }

    [Fact]
    public async Task Names_a_sql_login_as_the_server_does()
    {
        using var authenticator = new LoginAuthenticator(new LoginAccounts
        {
            SqlLogins = [new NetworkCredential("carol", "Passw0rd-1")],
        });
        var request = new LoginRequest(new Login7(), new LoginCredentials.SqlLogin("CAROL", "Passw0rd-1"));
        Assert.IsType<LoginDecision.Accept>(await authenticator.AuthenticateAsync(request));
        Assert.Equal(new ClientIdentity(LoginMethod.SqlServer, "carol"), authenticator.Identity);
    }

    private static async Task<ClientIdentity?> LogInAsync(
        LoginAccounts accounts, SecurityPackage package, NetworkCredential credential)
    {
        using var authenticator = new LoginAuthenticator(accounts);
        using var client = SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = credential,
            TargetName = "MSSQLSvc/localhost:1433",
        });
        var step = await client.StepAsync(ReadOnlyMemory<byte>.Empty);
        while (true)
        {
            var request = new LoginRequest(new Login7(), new LoginCredentials.Sspi(step.Token.ToArray()));
            if (await authenticator.AuthenticateAsync(request) is not LoginDecision.ContinueSspi { Token: var token })
            {
                return authenticator.Identity;
            }

            step = await client.StepAsync(token);
        }
    }

    private sealed class Factory(string client) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => throw new NotSupportedException();

        public ISecurityContext CreateServer(ServerSecurityOptions options)
        {
            var context = DispatchProxy.Create<ISecurityContext, KerberosClient>();
            ((KerberosClient)(object)context).Name = client;
            return context;
        }
    }

    /// <summary>A security context that is complete at once, with a Kerberos client.</summary>
    internal class KerberosClient : DispatchProxy
    {
        internal string? Name { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(ISecurityContext.StepAsync) => new ValueTask<SecurityStep>(new SecurityStep(default, true)),
            "get_IsComplete" => true,
            "get_PackageName" => "Kerberos",
            "get_ClientName" => Name,
            _ => null,
        };
    }
}
