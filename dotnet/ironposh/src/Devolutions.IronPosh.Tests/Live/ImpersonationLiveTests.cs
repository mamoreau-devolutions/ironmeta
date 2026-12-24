using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// An application that impersonates a Windows user while it uses the PowerShell of a Windows server, with the variables of
/// <see cref="WinRmLiveTests"/>.
/// </summary>
[Collection(NativeHttpTests.Name)]
[SupportedOSPlatform("windows")]
public class ImpersonationLiveTests
{
    public static TheoryData<WindowsUserKind, bool, WinRmAuthentication, bool, bool> Sessions
    {
        get
        {
            var result = new TheoryData<WindowsUserKind, bool, WinRmAuthentication, bool, bool>();
            foreach (var user in ImpersonationTests.Users)
            {
                foreach (var byName in new[] { false, true })
                {
                    result.Add((WindowsUserKind)user[0], (bool)user[1], WinRmAuthentication.Ntlm, true, byName);
                    result.Add((WindowsUserKind)user[0], (bool)user[1], WinRmAuthentication.CredSsp, false, byName);
                    result.Add((WindowsUserKind)user[0], (bool)user[1], WinRmAuthentication.CredSsp, true, byName);
                }

                result.Add((WindowsUserKind)user[0], (bool)user[1], WinRmAuthentication.Kerberos, true, true);
            }

            return result;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Sessions))]
    public async Task Session_works_and_calls_the_host_as_the_caller(
        WindowsUserKind kind, bool flows, WinRmAuthentication authentication, bool useTls, bool byName)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
        var host = new ImpersonationTests.Host();
        var connection = WinRmLiveTests.Connection(server: useTls ? "IRONPOSH_TEST_HTTPS_SERVER" : "IRONPOSH_TEST_SERVER") with
        {
            Authentication = authentication,
            UseTls = useTls,
            AllowNtlmDelegation = !byName,
            TlsOptions = new()
            {
                CertificateValidationCallback = (_, _, _, _) =>
                {
                    host.Note();
                    return true;
                },
            },
        };
        if (authentication == WinRmAuthentication.Kerberos)
        {
            connection = connection with
            {
                KdcUrl = new Uri(WinRmLiveTests.Variable("IRONPOSH_TEST_KDC")),
                SecurityContextFactory = WinRmLiveTests.KdcAuthorities.OfVariable(),
            };
        }

        if (!byName)
        {
            var addresses = await Dns.GetHostAddressesAsync(connection.ServerName, AddressFamily.InterNetwork);
            connection = connection with { ServerName = addresses[0].ToString() };
        }

        var process = WindowsUser.Current;
        (string? User, TokenImpersonationLevel Level) caller = default;
        var run = ImpersonationTests.As(kind, flows);
        await run(() =>
        {
            caller = WindowsUser.Current;
            return Task.FromResult<object?>(null);
        });
        await ImpersonationTests.UseAsync(
            run, () => new WinRmShellTransport(new() { Connection = connection }), new() { Host = host, MaxRunspaces = 2 }, isReal: true);
        Assert.Equal(flows ? caller : process, Assert.Single(host.Callers.Distinct()));
    }
}
