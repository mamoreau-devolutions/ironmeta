using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.Interop;

/// <summary>Both clients give the same .NET values for the same objects.</summary>
public class RowTests
{
    [SkippableFact]
    public async Task BothClientsGiveTheSameRows()
    {
        using var server = await RustServer.StartAsync();
        using var winrm = new WinRmClient(new WinRmOptions
        {
            ServerName = "127.0.0.1",
            Port = server.WinRmPort,
            Authentication = WinRmAuthentication.Ntlm,
            Credential = RustServer.Account,
        });
        using var dcom = await WmiClient.ConnectAsync(new WmiClientOptions
        {
            ServerName = "127.0.0.1",
            ResolverPort = server.DcomPort,
            Authentication = SecurityPackage.Ntlm,
            Credential = RustServer.Account,
        });
        foreach (var query in new[] { "SELECT * FROM Win32_OperatingSystem", "SELECT * FROM Win32_Process" })
        {
            var expected = await winrm.QueryRowsAsync(query).ToListAsync();
            var actual = await dcom.QueryRowsAsync(query).ToListAsync();
            Assert.NotEmpty(expected);
            Assert.Equal(expected.Count, actual.Count);
            foreach (var (one, other) in expected.Zip(actual))
            {
                Assert.Equal(one.ClassName, other.ClassName);
                foreach (var (name, value) in one)
                {
                    Assert.Equal(value, other[name]);
                }
            }
        }

        var os = await dcom.QueryRowsAsync("SELECT * FROM Win32_OperatingSystem").FirstAsync();
        Assert.Equal(["en-US"], os.GetArray<string>("MUILanguages"));
        Assert.Equal(3u, os["NumberOfUsers"]);
        Assert.IsType<DateTimeOffset>(os["LastBootUpTime"]);
    }
}
