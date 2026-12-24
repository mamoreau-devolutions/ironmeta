using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronMeta.Security.Native;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>With the descriptors of Windows that need no domain, for a user or a logon session of this machine.</summary>
public sealed class DpapiNgCurrentUserTests
{
    private const string NoUser = "only Windows has a current user";
    private static readonly byte[] s_secret = [1, 2, 3, 4, 5];

    [SkippableFact]
    public async Task DecryptsWhatWindowsProtected()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException(NoUser);
        }

        var blob = WindowsProtection.Protect("LOCAL=user", s_secret);
        Assert.Equal(s_secret, await DpapiNg.UnprotectAsCurrentUserAsync(blob));

        blob[^1] ^= 1;
        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.UnprotectAsCurrentUserAsync(blob));
        Assert.Equal(DpapiNgError.Other, error.Error);
        Assert.NotEqual(0u, error.Status);
    }

    /// <summary>A secret of another logon session: only the caller who impersonates its user reads it.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptsAsTheUserOfTheCaller(bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException(NoUser);
        }

        var blob = Array.Empty<byte>();
        WindowsUser.Run(WindowsUserKind.LoggedOn, () =>
        {
            // A process without the privilege may only identify the user.
            if (OperatingSystem.IsWindows() && WindowsUser.Current.Level == TokenImpersonationLevel.Impersonation)
            {
                blob = WindowsProtection.Protect("LOCAL=logon", s_secret);
            }
        });
        Skip.If(blob.Length == 0, "this process may not impersonate");
        Assert.Equal(
            s_secret,
            await WindowsUser.RunAsync(WindowsUserKind.LoggedOn, flows, () => DpapiNg.UnprotectAsCurrentUserAsync(blob)));
        await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.UnprotectAsCurrentUserAsync(blob));
    }

    [Fact]
    public async Task RefusesWhatIsNotABlob()
    {
        if (!OperatingSystem.IsWindows())
        {
            await Assert.ThrowsAsync<PlatformNotSupportedException>(
                () => DpapiNg.UnprotectAsCurrentUserAsync(new byte[4]));
            return;
        }

        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.UnprotectAsCurrentUserAsync(new byte[4]));
        Assert.Equal(DpapiNgError.InvalidBlob, error.Error);
        var blob = Convert.FromHexString("300D06092A864886F70D010703A000");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DpapiNg.UnprotectAsCurrentUserAsync(blob, new CancellationToken(true)));
    }

    [SkippableTheory]
    [InlineData(0x8009002C, DpapiNgError.AccessDenied)]
    [InlineData(0xC000A002, DpapiNgError.Other)]
    [InlineData(0x80090034, DpapiNgError.Other)]
    public void TellsWhy(uint status, DpapiNgError expected)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException(NoUser);
        }

        var error = WindowsDpapi.Failure(status);
        Assert.Equal((expected, status), (error.Error, error.Status));
        Assert.Contains(status.ToString("X8"), error.Message, StringComparison.Ordinal);
    }
}
