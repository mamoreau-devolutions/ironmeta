using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

[Collection(NativeHttpTests.Name)]
public sealed class KerberosContextFactoryTests
{
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TriesAgainUntilTheKdcAnswers(SecurityPackage package)
    {
        var requests = 0;
        await using var kdc = new TestKdc
        {
            Altering = reply => ++requests <= 2 ? throw new IOException("late") : reply,
        };
        using var client = KerberosContextFactory.Instance.CreateClient(Options(kdc, package));

        var step = await client.StepAsync(default);
        Assert.False(step.Token.IsEmpty);
        Assert.False(KerberosContextFactory.IsNtlm(step.Token));
        Assert.True(requests > 2);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TellsThatTheKdcDidNotAnswer(SecurityPackage package)
    {
        await using var kdc = new TestKdc { Altering = _ => throw new IOException("late") };
        using var client = KerberosContextFactory.Instance.CreateClient(Options(kdc, package));

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StepAsync(default));
    }

    private static ClientSecurityOptions Options(TestKdc kdc, SecurityPackage package) => new()
    {
        Package = package,
        Credential = TestKdc.Client,
        TargetName = "HOST/server.example.com",
        KdcUrl = kdc.MemoryUrl,
    };
}
