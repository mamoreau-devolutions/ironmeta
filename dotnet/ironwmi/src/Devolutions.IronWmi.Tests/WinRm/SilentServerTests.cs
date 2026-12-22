using System.Diagnostics;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

public partial class TransportTests
{
    /// <summary>To stop reading does not wait as long as a request for a server that does not answer.</summary>
    [Fact]
    public async Task AnEnumerationEndsWithoutTheServer()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        await using var client = new WinRmClient(transport, "root\\cimv2");
        var first = Task.Run(async () =>
        {
            await foreach (var instance in client.QueryAsync("SELECT * FROM A"))
            {
                return instance.ClassName;
            }

            return null;
        });
        await (await server.NextAsync()).AnswerAsync(Envelope(
            "<n:EnumerateResponse><n:EnumerationContext>c</n:EnumerationContext><w:Items><p:A/></w:Items></n:EnumerateResponse>"));
        Assert.Contains("Release", (await server.NextAsync()).Envelope, StringComparison.Ordinal);
        Assert.Equal("A", await first.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public async Task ASubscriptionEndsWithoutTheServer()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        await using var client = new WinRmClient(transport, "root\\cimv2");
        var subscribe = client.SubscribeAsync("SELECT * FROM B");
        await (await server.NextAsync()).AnswerAsync(Envelope(
            "<e:SubscribeResponse><e:SubscriptionManager><a:Address>x</a:Address></e:SubscriptionManager>"
            + "<n:EnumerationContext>c</n:EnumerationContext></e:SubscribeResponse>"));
        var subscription = await subscribe.WaitAsync(Limit);
        var dispose = subscription.DisposeAsync().AsTask();
        Assert.Contains("Unsubscribe", (await server.NextAsync()).Envelope, StringComparison.Ordinal);
        await dispose.WaitAsync(TimeSpan.FromSeconds(30));
    }

    private static string Envelope(string body) => $"<s:Envelope xmlns:s=\"{Ns.Soap}\"><s:Body>{body}</s:Body></s:Envelope>";
}
