using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

/// <summary>
/// An application that impersonates a Windows user while it uses the PowerShell of a Windows server, with the variables of
/// <see cref="LiveTests"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public class ImpersonationLiveTests
{
    public static TheoryData<WindowsUserKind, bool, WinRmAuthentication, bool, bool> Sessions
    {
        get
        {
            var result = new TheoryData<WindowsUserKind, bool, WinRmAuthentication, bool, bool>();
            foreach (var (kind, flows) in new[]
            {
                (WindowsUserKind.Identified, false),
                (WindowsUserKind.Anonymous, false),
                (WindowsUserKind.LoggedOn, false),
                (WindowsUserKind.Identified, true),
                (WindowsUserKind.LoggedOn, true),
            })
            {
                foreach (var byName in new[] { false, true })
                {
                    result.Add(kind, flows, WinRmAuthentication.Ntlm, true, byName);
                    result.Add(kind, flows, WinRmAuthentication.CredSsp, false, byName);
                    result.Add(kind, flows, WinRmAuthentication.CredSsp, true, byName);
                }
            }

            return result;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Sessions))]
    public async Task Session_works_and_calls_the_application_as_the_caller(
        WindowsUserKind kind, bool flows, WinRmAuthentication authentication, bool useTls, bool byName)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
        var options = LiveTests.Options(authentication: authentication, useTls: useTls);
        if (!byName)
        {
            var addresses = await Dns.GetHostAddressesAsync(options.Connection.ServerName, AddressFamily.InterNetwork);
            options = options with { Connection = options.Connection with { ServerName = addresses[0].ToString(), AllowNtlmDelegation = true } };
        }

        var run = ImpersonationTests.As(kind, flows);
        var callers = new ImpersonationTests.Callers();
        await ImpersonationTests.UseAsync(run, () => new(options), callers);
        var process = WindowsUser.Current;
        var caller = ((string?, System.Security.Principal.TokenImpersonationLevel))(
            await run(() => Task.FromResult<object?>(WindowsUser.Current)))!;
        if (flows)
        {
            Assert.Equal(caller, Assert.Single(callers.All.Distinct()));
        }
        else
        {
            // PowerShell calls some handlers on the caller's own thread.
            Assert.All(callers.All, c => Assert.True(c == caller || c == process, $"{c} was called"));
        }
    }
}
