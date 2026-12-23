using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

public partial class CredSspTests
{
    /// <summary>The TLS inside CredSSP is the process's, whomever the application impersonates.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task WhileTheCallerImpersonates(WindowsUserKind kind)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        TestAssemblies.Load();
        using var server = new CredSspServer();
        using var session = new CredSspSession();
        var body = await WindowsUser.RunAsync(kind, flows: true, async () =>
        {
            await server.AuthenticateAsync(session);
            return session.Encrypt(new byte[40]).Body;
        });
        Assert.Equal(["TEST", "alice", "s3cret!"], server.Delegated!);
        Assert.Equal(new byte[40], server.Decrypt(body));
    }
}
