using Devolutions.IronMsrpc.Interfaces.Identities;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Pdu;
using Xunit.Abstractions;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>What the server runs. It only reads.</summary>
public class IdentitiesLiveTests(ITestOutputHelper output)
{
    [SkippableFact]
    public async Task UsesOfAccounts()
    {
        await using var scm = await LiveServer.ConnectPipeAsync(ServiceControl.Pipe, ServiceControl.Interface);
        await using var scheduler = await LiveServer.ConnectPipeAsync(
            TaskSchedulerService.Pipe, TaskSchedulerService.Interface, AuthLevel.PacketPrivacy);
        await using var lsa = await LiveServer.ConnectPipeAsync(
            LocalSecurityAuthority.Pipe, LocalSecurityAuthority.Interface);
        var policy = new LsaClient(lsa);
        IIdentitySource[] sources =
        [
            new ServiceIdentities(new ServiceControlClient(scm)),
            new TaskIdentities(new TaskSchedulerClient(scheduler)),
        ];
        var user = $@"{LiveServer.Credential.Domain}\{LiveServer.Credential.UserName}".TrimStart('\\');
        foreach (var name in new[] { user, @"NT AUTHORITY\NETWORK SERVICE", "S-1-5-18" })
        {
            var account = await Account.FindAsync(policy, name);
            Assert.NotNull(account);
            var found = await AccountUse.FindAsync(sources, account, policy);
            var report = await AccountUse.SetPasswordAsync(sources, found.Identities, account, "", isDryRun: true);
            output.WriteLine(
                $"{found.Identities.Count} uses, {found.Failures.Count} failures, "
                + $"{report.Results.Count(r => r.Outcome == PasswordOutcome.WouldChange)} passwords");
            if (name != user)
            {
                Assert.All(sources, source => Assert.Contains(found.Identities, i => i.Kind == source.Kind));
            }
        }
    }
}
