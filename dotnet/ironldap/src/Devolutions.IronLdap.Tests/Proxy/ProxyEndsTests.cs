using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>What <see cref="ProxyEnds"/> checks, in front of a test server; in front of Active Directory in the live tests.</summary>
public sealed class ProxyEndsTests
{
    public static TheoryData<bool, Way, bool> Cases
    {
        get
        {
            var cases = new TheoryData<bool, Way, bool>();
            foreach (var way in Enum.GetValues<Way>())
            {
                cases.Add(false, way, false);
                cases.Add(false, way, true);
                cases.Add(true, way, false);
                cases.Add(true, way, true);
            }

            return cases;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Cases))]
    public async Task InFrontOfATestServer(bool terminates, Way way, bool isWindows)
    {
        Skip.If(isWindows && !OperatingSystem.IsWindows(), "only Windows has this client");
        using var certificates = new Certificates();
        var directory = TestServer.Directory();
        var text = new string('x', 1000);
        for (var i = 0; i < 2000; i++)
        {
            directory.Put(
                $"CN=Large{i},{TestServer.Base}",
                new("objectClass", "contact"),
                new("description", text));
        }

        await using var server = TestServer.Start(
            new LdapServerOptions { Certificate = certificates.IssueServer() }, directory);
        var ends = new ProxyEnds(
            server.Options(),
            server.Listen(isLdaps: true),
            TestServer.Credentials().Credential!,
            TestServer.Admin,
            TestServer.Base,
            sealsTogether: false);
        await ends.CheckAsync(terminates, way, isWindows);
    }
}
