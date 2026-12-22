using System.Net;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public sealed class ClientAccountsTests
{
    [Theory]

    // An account without a domain is of the server's own realm, and of no other.
    [InlineData("alice@EXAMPLE.COM", "alice", "", true)]
    [InlineData("ALICE@example.com", "Alice", "", true)]
    [InlineData("alice@TRUSTED.COM", "alice", "", false)]
    [InlineData("alice@SUB.EXAMPLE.COM", "alice", "", false)]
    [InlineData("alicia@EXAMPLE.COM", "alice", "", false)]

    // The realm, as a domain or in the name.
    [InlineData("alice@EXAMPLE.COM", "alice", "example.com", true)]
    [InlineData("alice@EXAMPLE.COM", @"example.com\alice", "", true)]
    [InlineData("alice@EXAMPLE.COM", "alice@example.com", "", true)]
    [InlineData("alice@TRUSTED.COM", "alice", "example.com", false)]
    [InlineData("alice@TRUSTED.COM", "alice@example.com", "", false)]

    // The short name of the server's domain, which says nothing of another realm.
    [InlineData("alice@EXAMPLE.COM", "alice", "CORP", true)]
    [InlineData("alice@EXAMPLE.COM", @"corp\alice", "", true)]
    [InlineData("alice@TRUSTED.COM", "alice", "CORP", false)]
    [InlineData("alice@CORP", "alice", "CORP", true)]
    [InlineData("alice@EXAMPLE.COM", "alice", "EXAMPLE", false)]

    // An account of the other realm.
    [InlineData("alice@TRUSTED.COM", "alice", "trusted.com", true)]
    [InlineData("alice@EXAMPLE.COM", "alice", "trusted.com", false)]

    // Names that try to be another.
    [InlineData("alice@example.com@TRUSTED.COM", "alice", "", false)]
    [InlineData("alice@example.com@TRUSTED.COM", "alice@example.com", "", false)]
    [InlineData(@"EXAMPLE.COM\alice@TRUSTED.COM", "alice", "example.com", false)]
    [InlineData(@"EXAMPLE.COM\alice@TRUSTED.COM", @"example.com\alice", "", false)]
    [InlineData("alice/admin@EXAMPLE.COM", "alice", "", false)]
    [InlineData("alice", "alice", "", false)]
    [InlineData("alice@", "alice", "", false)]
    [InlineData("@EXAMPLE.COM", "", "", false)]
    public void MatchesKerberosClients(string principal, string user, string domain, bool expected) =>
        Assert.Equal(
            expected,
            ClientAccounts.IsKerberosClient(principal, new NetworkCredential(user, "x", domain), "EXAMPLE.COM", "CORP"));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NeedsTheShortNameOfTheDomainToMatchIt(string? netBiosDomainName) =>
        Assert.False(ClientAccounts.IsKerberosClient(
            "alice@EXAMPLE.COM", new NetworkCredential("alice", "x", "CORP"), "EXAMPLE.COM", netBiosDomainName));

    [Theory]
    [InlineData(@"EXAMPLE\alice", "alice", "EXAMPLE", true)]
    [InlineData(@"example\ALICE", "alice", "EXAMPLE", true)]
    [InlineData(@"EXAMPLE\alice", @"EXAMPLE\alice", "", true)]
    [InlineData("alice", "alice", "EXAMPLE", true)]
    [InlineData(@"EXAMPLE\alice", "alice", "", true)]
    [InlineData("alice@example.com", "alice", "example.com", true)]
    [InlineData("alice@example.com", "alice@example.com", "", true)]
    [InlineData("alice@example.com", "alice", "", true)]
    [InlineData(@"OTHER\alice", "alice", "EXAMPLE", false)]
    [InlineData("alice@other.com", "alice", "example.com", false)]
    [InlineData(@"EXAMPLE\bob", "alice", "EXAMPLE", false)]
    [InlineData("", "", "", false)]
    [InlineData(@"EXAMPLE\", "", "EXAMPLE", false)]
    [InlineData("@example.com", "", "example.com", false)]
    public void MatchesNtlmClients(string name, string user, string domain, bool expected) =>
        Assert.Equal(expected, ClientAccounts.IsNtlmClient(name, new NetworkCredential(user, "x", domain)));

    /// <summary>Real contexts, of both mechanisms, for the accounts of a server.</summary>
    [Fact]
    public async Task FindsTheAccountOfAContext()
    {
        await using var kdc = new TestKdc();
        var other = new NetworkCredential("alice", "x", "TRUSTED.COM");
        var own = new NetworkCredential("alice", TestKdc.Client.Password);
        Assert.Same(own, await RunAsync(SecurityPackage.Kerberos, [other, own]));
        Assert.Same(own, await RunAsync(SecurityPackage.Ntlm, [other, own]));
        Assert.Null(await RunAsync(SecurityPackage.Kerberos, [other]));
        Assert.Null(await RunAsync(SecurityPackage.Kerberos, []));

        async Task<NetworkCredential?> RunAsync(SecurityPackage package, IReadOnlyList<NetworkCredential> accounts)
        {
            var options = new ServerSecurityOptions { Package = package, Accounts = accounts, KerberosKey = kdc.Service };
            using var client = SecurityContext.CreateClient(new ClientSecurityOptions
            {
                Package = package,
                Credential = TestKdc.Client,
                TargetName = kdc.Service.ServicePrincipalName,
                KdcUrl = kdc.Url,
            });
            using var server = SecurityContext.CreateServer(options);
            Assert.Throws<InvalidOperationException>(() => ClientAccounts.Find(server, options));
            await SecurityContextTests.AuthenticateAsync(client, server);
            return ClientAccounts.Find(server, options);
        }
    }
}
