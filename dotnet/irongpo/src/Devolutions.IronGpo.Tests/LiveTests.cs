using System.Net;
using System.Security.Cryptography.X509Certificates;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap;
using Devolutions.IronMeta.Security;

using Xunit;
using Xunit.Abstractions;

namespace Devolutions.IronGpo.Tests;

/// <summary>Reads the policies of a real domain, and changes nothing: see the README of the Rust side.</summary>
public class LiveTests(ITestOutputHelper output)
{
    [SkippableFact]
    public async Task PoliciesOfARealDomain()
    {
        var (host, username, password) = (Variable("HOST"), Variable("USERNAME"), Variable("PASSWORD"));
        Skip.If(host is null || username is null || password is null, "IRONGPO_TEST_HOST and the account are not set.");
        var names = username!.Split('\\');
        var domain = Variable("DOMAIN");
        var options = new GroupPolicyClientOptions
        {
            Server = domain ?? host!,
            Credential = names is [var netbios, var name]
                ? new NetworkCredential(name, password, netbios)
                : new NetworkCredential(username, password),
            Package = Enum.Parse<SecurityPackage>(Variable("PACKAGE") ?? "Negotiate", ignoreCase: true),
            Backend = Enum.Parse<SecurityBackend>(Variable("SSPI") ?? "Auto", ignoreCase: true),
            KdcUrl = Variable("KDC_URL") is { } url ? new Uri(url) : null,
            KdcCertificateAuthorities = Variable("KDC_PROXY_CA") is { } file
                ? [X509CertificateLoader.LoadCertificateFromFile(file)]
                : null,
            Locator = domain is null ? null : new DomainControllerLocator
            {
                Resolver = new DnsSrvResolver
                {
                    Servers = Variable("DNS") is { } server ? [IPEndPoint.Parse(server)] : null,
                },
            },
        };
        await using var client = await GroupPolicyClient.ConnectAsync(options);
        var (policies, malformed) = await client.ListPoliciesAsync();
        Assert.NotEmpty(policies);
        Assert.Empty(malformed);
        var place = Directory.CreateTempSubdirectory("irongpo");
        var files = 0;
        try
        {
            foreach (var policy in policies)
            {
                Assert.Equal(policy.Versions!.Value.Directory, policy.Versions.Value.Sysvol);
                var permissions = policy.Permissions!;
                Assert.NotNull(permissions.Owner);
                Assert.Equal(0, permissions.UnknownEntries);
                Assert.NotEmpty(permissions.Accounts);
                var id = policy.Container.Id!.Value;
                var backup = await client.BackUpAsync(id);
                files += backup.Files.Files.Count;
                var folder = Path.Combine(place.FullName, id.ToString());
                await BackupFolder.WriteAsync(backup, folder);
                BackupTests.AssertSame(backup, await BackupFolder.ReadAsync(folder));
            }
        }
        finally
        {
            place.Delete(true);
        }

        var user = names[^1].Split('@')[0];
        var account = await client.GetAccountAsync(user);
        Assert.Equal(
            PolicyAccess.Granted,
            PolicyAccessCheck.Check(policies[0].Container.SecurityDescriptor, account.Sids, PolicyRight.Read));
        var computer = Variable("COMPUTER");
        var userOptions = new UserPolicyOptions { Computer = computer, Site = Variable("SITE") };
        var ofUser = Count(await client.GetUserPoliciesAsync(user, userOptions));
        var ofComputer = computer is null ? 0 : Count(await client.GetComputerPoliciesAsync(computer, userOptions.Site));
        var links = await client.ListLinksAsync();
        var problems = await client.FindProblemsAsync();
        output.WriteLine($"{problems.Count} problems: {string.Join(", ", problems)}");
        output.WriteLine(
            $"{policies.Count} policies with {files} files; {links.Count} containers with links; "
            + $"{ofUser} apply to the user, {ofComputer} to the computer");

        static int Count(ResultingPolicies found) =>
            found.Lists.SelectMany(list => list.Applied.Policies).Count(policy => policy.Outcome.Applies);
    }

    private static string? Variable(string name) =>
        Environment.GetEnvironmentVariable($"IRONGPO_TEST_{name}") is { Length: > 0 } value ? value : null;
}
