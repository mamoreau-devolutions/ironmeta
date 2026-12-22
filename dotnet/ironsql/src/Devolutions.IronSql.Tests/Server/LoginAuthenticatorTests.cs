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
