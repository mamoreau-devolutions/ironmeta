using System.Net;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronGpo.Proxy;
using Devolutions.IronLdap;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Proxy;

using Xunit;

using static Devolutions.IronGpo.Tests.TestDomain;

namespace Devolutions.IronGpo.Tests;

/// <summary>A client that comes through both proxies, with an account that only they know.</summary>
public class ProxyTests
{
    [Fact]
    public async Task OnePolicyAndNothingElse()
    {
        // The server would let it.
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await GroupPolicyClient.ConnectAsync(
            new Proxies(domain, new ReadOnlyPolicy("example.com", Id(1))).Options);

        var policy = await client.GetPolicyAsync(Id(1));
        Assert.Equal("Default", policy.Container.DisplayName);
        Assert.NotNull(policy.Permissions);
        Assert.IsType<SysvolState.Found>(policy.Sysvol);
        Assert.NotNull((await client.ReadFilesAsync(policy.Container)).Registry(PolicySides.Machine));

        // Other policies, and where they are linked.
        await Assert.ThrowsAnyAsync<Exception>(() => client.GetPolicyAsync(Id(2)));
        await Assert.ThrowsAnyAsync<Exception>(() => client.GetLinksAsync($"OU=Staff,{Base}"));
        await Assert.ThrowsAnyAsync<Exception>(() => client.BackUpAsync(Id(1)));

        // Changes, in each half.
        var file = GpoPath.Create("example.com", Id(1)).Folder + @"\gpt.ini";
        foreach (var plan in (PolicyPlan[])
            [await client.Plan.RenameAsync(Id(1), "Other"), new([new PolicyStep.WriteFile(file, [])], [])])
        {
            var stopped = await Assert.ThrowsAsync<PolicyPlanInterruptedException>(() => client.ApplyAsync(plan));
            Assert.Equal(0, stopped.Done);
        }

        policy = await client.GetPolicyAsync(Id(1));
        Assert.Equal("Default", policy.Container.DisplayName);
        Assert.IsType<SysvolState.Found>(policy.Sysvol);
    }

    [Fact]
    public async Task FilesByThemselves()
    {
        using var domain = new TestDomain { IsWritable = true };
        var options = new Proxies(domain, new ReadOnlyPolicy("example.com", Id(1))).Options;
        await using var smb = await SmbClient.ConnectAsync(Controller, options.ToSmb());
        var session = await smb.AuthenticateAsync(options.ToSmbCredential(null));
        var share = await session.ConnectTreeAsync("SYSVOL");
        var (mine, other) = (Folder(1), Folder(2));
        Assert.NotEmpty(await share.ReadAllBytesAsync(mine + @"\gpt.ini"));
        foreach (var path in (string[])[other + @"\gpt.ini", $@"{mine}\..\{other[^38..]}\gpt.ini"])
        {
            await Assert.ThrowsAnyAsync<Exception>(() => share.ReadAllBytesAsync(path));
        }

        var pipes = await session.ConnectTreeAsync("IPC$");
        await Assert.ThrowsAnyAsync<Exception>(() => pipes.ReadAllBytesAsync("lsarpc"));

        static string Folder(int number) => GpoPath.Create("example.com", Id(number)).Folder;
    }

    [Theory]
    [InlineData("")]
    [InlineData("example..com")]
    [InlineData(@"a\b")]
    [InlineData("a,DC=b")]
    [InlineData("a/b")]
    [InlineData("a b")]
    [InlineData(".")]
    public void DomainsThatCannotBe(string domain) =>
        Assert.Throws<ArgumentException>(() => new ReadOnlyPolicy(domain, Id(1)));

    [Fact]
    public void Names() => Assert.Equal(PolicyName(1), new ReadOnlyPolicy("example.com", Id(1)).DistinguishedName);

    /// <summary>Both proxies, in front of the servers of the domain.</summary>
    private sealed class Proxies(TestDomain domain, ReadOnlyPolicy policy) : IStreamConnector
    {
        private static readonly NetworkCredential s_account = new("bob", "Of the proxy");

        public GroupPolicyClientOptions Options => domain.Options with { Credential = s_account, Connector = this };

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (near, far) = DuplexStream.Create();
            _ = Task.Run(() => port == 445 ? ServeSysvolAsync(far) : ServeDirectoryAsync(far), CancellationToken.None);
            return new(new ConnectedStream(near));
        }

        private async Task ServeDirectoryAsync(Stream stream)
        {
            var proxy = new LdapProxy(new LdapProxyOptions
            {
                Upstream = domain.Options.ToLdap(),
                ClientAccounts = [s_account],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
            await proxy.TerminateAsync(stream, new NoSimpleBinds(), policy.Ldap);
        }

        private async Task ServeSysvolAsync(Stream stream)
        {
            await using var smb = await SmbClient.ConnectAsync(Controller, domain.Options.ToSmb());
            var session = await smb.AuthenticateAsync(domain.Options.ToSmbCredential(null));
            var inbound = new InboundOptions
            {
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                Accounts = [s_account],
            };
            await SmbProxy.TerminateAsync(stream, session, inbound, policy.Smb);
        }
    }

    private sealed class NoSimpleBinds : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name, ReadOnlyMemory<byte> password, CancellationToken cancellationToken) =>
            throw Refuse(ResultCode.InvalidCredentials, "NTLM only");
    }
}
