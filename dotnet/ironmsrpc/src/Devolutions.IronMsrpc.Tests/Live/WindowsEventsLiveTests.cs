using System.Net.Sockets;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP, on a server whose firewall lets the event log service in; skipped on another. They only read, but for
/// <see cref="ClearsALog"/>.
/// </summary>
public class WindowsEventsLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsTheNewestEventsOfEveryChannel(SecurityPackage package)
    {
        await using var rpc = await ConnectAsync(package);
        var client = new WindowsEventClient(rpc);
        var (events, messages) = (0, 0);
        foreach (var channel in await client.GetChannelsAsync())
        {
            var configuration = await client.GetChannelConfigurationAsync(channel);
            var newest = new WindowsEventQuery { MaximumCount = 3 };
            if (configuration is { IsEnabled: false, ChannelType: EventChannelType.Analytic or EventChannelType.Debug })
            {
                var error = await Assert.ThrowsAsync<RpcException>(() => ReadAsync(client, channel, newest));
                Assert.Equal(WindowsEventError.NotSupported, error.Status);
                continue;
            }

            foreach (var windowsEvent in await ReadAsync(client, channel, newest))
            {
                events++;
                Assert.NotEmpty(windowsEvent.ProviderName);
                Assert.NotNull(windowsEvent.TimeCreated);
                Assert.NotNull(windowsEvent.RecordId);
                try
                {
                    await using var publisher = await client.OpenPublisherAsync(windowsEvent.ProviderName);
                    messages += (await publisher.RenderAsync(windowsEvent)).Length != 0 ? 1 : 0;
                }
                catch (RpcException e) when (e.Error == RpcError.Status)
                {
                    // A publisher or a message that is not there.
                }
            }
        }

        Assert.True(events > 50 && messages * 2 > events, $"{messages} messages for {events} events");
    }

    /// <summary>
    /// Clears the channel that <c>IRONMSRPC_TEST_EVENT_LOG</c> names, and no other. Without a file, which nothing could
    /// delete from the server afterwards.
    /// </summary>
    [SkippableFact]
    public async Task ClearsALog()
    {
        var name = LiveServer.Require("IRONMSRPC_TEST_EVENT_LOG");
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        var client = new WindowsEventClient(rpc);
        await client.ClearLogAsync(name);
        Assert.Empty(await ReadAsync(client, name, new WindowsEventQuery { MaximumCount = 1 }));
        var error = await Assert.ThrowsAsync<RpcException>(() => client.ClearLogAsync("ironmsrpc-no-such-channel"));
        Assert.Equal(WindowsEventError.ChannelNotFound, error.Status);
    }

    [SkippableFact]
    public async Task ReadsTheSystemLog()
    {
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        var client = new WindowsEventClient(rpc);
        var information = await client.GetLogInformationAsync("System");
        Assert.True(information is { RecordCount: > 0, FileSize: > 0, LastWriteTime: not null });
        Assert.NotNull(await client.GetClassicLogDisplayNameAsync("System"));
        var configuration = await client.GetChannelConfigurationAsync("System");
        Assert.Equal((true, true), (configuration.IsEnabled, configuration.IsClassic));

        // The query filters on the server.
        var filter = new WindowsEventQuery { Filter = "*[System[Level<=3 and Level>0]]", MaximumCount = 250 };
        var events = await ReadAsync(client, "System", filter);
        Assert.NotEmpty(events);
        Assert.All(events, e => Assert.InRange((int)e.Level, 1, 3));
        Assert.Equal(events.Count, events.Select(e => e.RecordId).Distinct().Count());
        var failure = await Assert.ThrowsAsync<RpcException>(
            () => ReadAsync(client, "System", new WindowsEventQuery { Filter = "*[" }));
        Assert.Equal(WindowsEventError.InvalidQuery, failure.Status);

        await using var query = await client.QueryAsync("System", "*", EventQueryFlags.OldestFirst);
        await query.SeekAsync(1, EventSeekOrigin.First);
        var second = Assert.Single(await query.NextAsync(1, TimeSpan.FromSeconds(30)));
        await using var subscription = await client.SubscribeAsync("System", "*", EventSubscriptionFlags.OldestRecord);
        var first = await subscription.NextAsync(2, TimeSpan.FromSeconds(30));
        Assert.Equal(second.RecordNumbers, first[1].RecordNumbers);

        // One of events that do not come.
        await using var idle = await client.SubscribeAsync("System", "*[System[EventID=64999]]");
        Assert.Empty(await idle.NextAsync(1, TimeSpan.FromMilliseconds(200)));

        await using var publisher = await client.OpenPublisherAsync("Microsoft-Windows-Kernel-General");
        Assert.NotNull(publisher.Id);
        foreach (var kind in Enum.GetValues<EventDefinitionKind>())
        {
            await publisher.GetDefinitionsAsync(kind);
        }

        var error = new EventDescriptor(0, 0, 0, (byte)WindowsEventLevel.Error, 0, 0, 0);
        Assert.NotEmpty(await client.RenderDefaultAsync(error, EventMessageKind.Level));
    }

    private static async Task<RpcClient> ConnectAsync(SecurityPackage package)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            return await RpcConnection.ConnectAsync(
                LiveServer.Host, WindowsEventService.Interface, LiveServer.OptionsFor(package), timeout.Token);
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException { SocketErrorCode: SocketError.TimedOut })
        {
            Skip.If(true, "the firewall of the server blocks the event log service");
            throw;
        }
    }

    private static async Task<List<WindowsEvent>> ReadAsync(
        WindowsEventClient client, string channel, WindowsEventQuery query)
    {
        var events = new List<WindowsEvent>();
        await foreach (var windowsEvent in client.ReadAsync(channel, query))
        {
            events.Add(windowsEvent);
        }

        return events;
    }
}
