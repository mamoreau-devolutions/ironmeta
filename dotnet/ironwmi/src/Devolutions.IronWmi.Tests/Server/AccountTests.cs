using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>
/// The domain of an account may be left out, but it is not another one, with and without SPNEGO, as in the tests of Rust's
/// servers.
/// </summary>
public class AccountTests
{
    public static TheoryData<string, string, bool, bool> Accounts
    {
        get
        {
            var data = new TheoryData<string, string, bool, bool>();
            foreach (var isSpnego in new[] { true, false })
            {
                data.Add("alice", "", true, isSpnego);
                data.Add("alice", "TEST", true, isSpnego);
                data.Add("alice", "OTHER", false, isSpnego);
                data.Add("nobody", "", false, isSpnego);
                data.Add("nobody", "TEST", false, isSpnego);
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Accounts))]
    public async Task OverWinRm(string user, string domain, bool may, bool isSpnego)
    {
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        await using var client = new WinRmClient(
            server.Client(user, domain: domain) with
            {
                Authentication = isSpnego ? WinRmAuthentication.Negotiate : WinRmAuthentication.Ntlm,
            },
            DcomHost.Namespace);
        await ExpectAsync(may, () => client.ConnectAsync());
    }

    [Theory]
    [MemberData(nameof(Accounts))]
    public async Task OverDcom(string user, string domain, bool may, bool isSpnego)
    {
        await using var host = new DcomHost();
        var options = host.Client with
        {
            Authentication = isSpnego ? SecurityPackage.Negotiate : SecurityPackage.Ntlm,
            Credential = new NetworkCredential(user, DcomHost.Account.Password, domain),
        };
        await ExpectAsync(may, async () => await (await WmiClient.ConnectAsync(options)).DisposeAsync());
    }

    private static async Task ExpectAsync(bool may, Func<Task> connect)
    {
        var error = await Record.ExceptionAsync(connect);
        Assert.True(may == error is null, $"{error}");
    }
}
