using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Xunit.Abstractions;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// What a client sees of a server that refuses it, directly or through a gateway: an error that comes soon, and with injection
/// nothing about the account that the gateway used.
/// </summary>
public class FailureLiveTests(ITestOutputHelper output)
{
    /// <summary>More than any of these answers takes, less than the time after which a connection is given up.</summary>
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    /// <summary>With injection, the client authenticates to the gateway with success, and the gateway to the server without.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task AWrongPassword(SecurityPackage package)
    {
        var wrong = new NetworkCredential(LiveServer.Credential.UserName, "not-the-password");
        var options = LiveServer.OptionsFor(package) with
        {
            Credential = wrong,
            Connector = TestGateway.ConnectorFor(() => wrong),
        };
        await RefusedAsync("SMB session", async () =>
        {
            await using var rpc = await PipeConnection.ConnectAsync(LiveServer.Host, "epmapper", Epm.Interface, options);
        });
        await RefusedAsync("endpoint mapper", async () =>
        {
            // Windows checks an NTLM bind with the first call.
            await using var rpc = await RpcConnection.ConnectAsync(LiveServer.Host, Epm.Port, Epm.Interface, options);
            await RpcConnection.MapTcpAsync(rpc, Epm.Interface);
        });
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task RefusedPipesAndInterfaces(SecurityPackage package)
    {
        await RefusedAsync("a pipe that does not exist", async () =>
        {
            await using var rpc = await LiveServer.ConnectPipeAsync(
                "no-such-pipe", LocalSessionManager.EnumerationInterface, AuthLevel.PacketPrivacy, package);
        });

        // The security authority does not have this interface. A proxy in between binds at the first call only.
        await RefusedAsync("an interface that the pipe does not have", async () =>
        {
            await using var rpc = await LiveServer.ConnectPipeAsync(
                LocalSecurityAuthority.Pipe, LocalSessionManager.EnumerationInterface, AuthLevel.PacketPrivacy, package);
            await new TerminalServicesClient(rpc).GetSessionsAsync();
        });
    }

    /// <summary>Clients that go away in the middle of a large answer leave the next ones alone.</summary>
    [SkippableFact]
    public async Task ClientsThatLeave()
    {
        for (var i = 0; i < 5; i++)
        {
            var rpc = await ConnectAsync();
            var processes = new WinStationClient(rpc).GetProcessesAsync();

            // The answer takes longer than a round trip.
            await Task.Delay(5 * i);
            await rpc.DisposeAsync().AsTask().WaitAsync(Limit);
            await Record.ExceptionAsync(() => processes.WaitAsync(Limit));
            Assert.True(processes.IsCompleted);
        }

        await using var next = await ConnectAsync();
        Assert.NotEmpty(await new WinStationClient(next).GetProcessesAsync());

        static Task<RpcClient> ConnectAsync() =>
            LiveServer.ConnectPipeAsync(WinStation.Pipe, WinStation.Interface, AuthLevel.PacketPrivacy);
    }

    private async Task RefusedAsync(string what, Func<Task> attempt)
    {
        var error = await Assert.ThrowsAnyAsync<Exception>(() => attempt().WaitAsync(Limit));
        Assert.IsNotType<TimeoutException>(error);
        var text = error.ToString();
        output.WriteLine($"{what}: {error.GetType().Name}: {error.Message}");
        Assert.DoesNotContain("not-the-password", text, StringComparison.Ordinal);
        if (TestGateway.Injects)
        {
            var user = LiveServer.Credential.UserName.Split('\\')[^1];
            Assert.DoesNotContain(user, text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
