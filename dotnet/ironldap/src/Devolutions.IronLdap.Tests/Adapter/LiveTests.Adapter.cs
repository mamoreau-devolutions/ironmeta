using System.Net;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Tests.Adapter;
using Devolutions.IronLdap.Tests.Discovery;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>The synchronous adapter, from the names that a user types.</content>
public partial class LiveTests
{
    [SkippableTheory]
    [InlineData(BindMethod.Default)]
    [InlineData(BindMethod.Ntlm)]
    [InlineData(BindMethod.SaslNegotiate)]
    [InlineData(BindMethod.SaslKerberos)]
    [InlineData(BindMethod.SaslNtlm)]
    public async Task AdapterSessions(BindMethod method)
    {
        _ = Options;
        var address = (await Dns.GetHostAddressesAsync(Host))[0];

        // The short name of the domain, and an address: what Kerberos needs comes from the domain controller.
        foreach (var host in new[] { Host, address.ToString() })
        {
            var connector = new RecordingConnector((_, port) => new IPEndPoint(address, port))
            {
                Complete = (_, stream) => stream with { KdcUrl = new Uri($"tcp://{Host}:88") },
            };
            var factory = new SessionFactory((_, _) => connector);
            using var session = factory.Open(new SessionOptions(new Endpoint(host, 389, false))
            {
                Authentication = new Authentication(Account, Password, Domain, method),
            });
            var user = Assert.Single(session.Connection.Search(
                session.BaseDns[0],
                SearchScope.WholeSubtree,
                $"(sAMAccountName={Filter.Escape(Account)})").Entries);
            var sid = user["objectSid"].SidValue!;
            Assert.Equal(
                user.DistinguishedName,
                Assert.Single(session.Connection.Search(
                    session.BaseDns[0],
                    SearchScope.WholeSubtree,
                    $"(|(objectSid={sid})(samAccountName={sid})(userPrincipalName={sid}))").Entries).DistinguishedName);
            Assert.NotNull(user["whenCreated"].DateValue);
            var computers = session.Connection.SearchLoadAll(
                session.BaseDns[0], SearchScope.WholeSubtree, "&(objectClass=computer)(!cn=none)", "cn");
            Assert.Equal(0u, computers.ResultCode);
            Assert.NotEmpty(computers.Entries);
            Assert.Equal(4u, session.Connection.Search(
                session.BaseDns[0], SearchScope.WholeSubtree, "(objectClass=*)", null, 5).ResultCode);
        }
    }
}
