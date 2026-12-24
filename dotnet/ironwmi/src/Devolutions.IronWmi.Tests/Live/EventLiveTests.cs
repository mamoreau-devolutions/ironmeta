using System.Net;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;
using Devolutions.IronWmi.Events;
using Devolutions.IronWmi.Tests.Events;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Live;

/// <summary>
/// Subscriptions on Windows: <c>IRONWMI_TEST_SERVER</c>, <c>IRONWMI_TEST_USER</c> and <c>IRONWMI_TEST_PASSWORD</c>, with
/// <c>IRONWMI_TEST_EVENTS=1</c>, for a server that may start processes and whose firewall has the rules "Remote Event Log
/// Management". They write some events of a source of their own to the Application log and remove the source.
/// </summary>
public class EventLiveTests
{
    private const string Source = "ironwmi-test-events";

    [SkippableFact]
    public async Task EventLog()
    {
        var subscription = Subscribe(EventLogStart.Now);
        await using (var events = new EventReader<EventLogItem>(subscription.ReadAllAsync))
        {
            await events.SilenceAsync(5000);

            // It is not connected now, and nothing was read yet.
            await WriteAsync("one", "two", "three");
            await ExpectAsync(events, "one", "two");
        }

        var stored = subscription.Bookmark!.ToString();
        await WriteAsync("four");
        await using (var events = new EventReader<EventLogItem>(
            Subscribe(EventLogStart.After(EventBookmark.Parse(stored))).ReadAllAsync))
        {
            await ExpectAsync(events, "three", "four");
            var next = ExpectAsync(events, "five");
            await Task.Delay(2000);
            await WriteAsync("five");
            await next;
        }

        // A login that is refused, for an account that does not exist.
        await using var nobody = new EventReader<EventLogItem>(
            Subscribe(EventLogStart.Now, new NetworkCredential("ironwmi-nobody", "none")).ReadAllAsync);
        Assert.False(EventRetry.IsTransient(await Assert.ThrowsAnyAsync<Exception>(nobody.NextAsync)));
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Wmi(bool isOverWinRm)
    {
        var (server, account) = Lab();
        var subscription = new WmiEventSubscription(
            async token => isOverWinRm
                ? new WinRmClient(new WinRmOptions { ServerName = server, Credential = account })
                : await WmiClient.ConnectAsync(new WmiClientOptions { ServerName = server, Credential = account }, token),
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'PING.EXE'");
        await using var events = new EventReader<WmiEventItem>(subscription.ReadAllAsync);
        var next = events.NextAsync();
        await Task.Delay(4000);
        await RunAsync("ping.exe -n 6 127.0.0.1");
        var process = Assert.IsType<WmiRow>(Assert.IsType<WmiEventItem.Event>(await next).Value["TargetInstance"]);
        Assert.Equal("PING.EXE", process["Name"]);

        // The caller gives up, which is a break.
        await events.SilenceAsync(3000);
        Assert.IsType<WmiEventItem.Lost>(await events.NextAsync());
    }

    /// <summary>What a server says about a subscription that it does not know, as after its restart.</summary>
    [SkippableFact]
    public async Task ASubscriptionThatIsGone()
    {
        var (server, account) = Lab();
        await using var client = new WinRmClient(new WinRmOptions { ServerName = server, Credential = account });
        var events = await client.SubscribeAsync("SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'");
        await events.UnsubscribeAsync();
        var error = await Assert.ThrowsAnyAsync<Exception>(() => events.NextAsync(TimeSpan.FromSeconds(1)));
        Assert.True(EventRetry.IsTransient(error), $"{(error as WsManFaultException)?.Fault}");
    }

    private static (string Server, NetworkCredential Account) Lab()
    {
        Skip.If(Variable("IRONWMI_TEST_EVENTS") != "1", "IRONWMI_TEST_EVENTS is not 1");
        var parts = Variable("IRONWMI_TEST_USER").Split('\\');
        return (Variable("IRONWMI_TEST_SERVER"), new NetworkCredential(
            parts[^1], Variable("IRONWMI_TEST_PASSWORD"), parts.Length > 1 ? parts[0] : ""));
    }

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static EventLogSubscription Subscribe(EventLogStart start, NetworkCredential? other = null)
    {
        var (server, account) = Lab();
        var options = new RpcConnectionOptions { Credential = other ?? account };
        return new EventLogSubscription(
            token => RpcConnection.ConnectAsync(server, WindowsEventService.Interface, options, token),
            new EventLogSource("Application", $"*[System[Provider[@Name='{Source}']]]"),
            start);
    }

    private static async Task ExpectAsync(EventReader<EventLogItem> events, params string[] texts)
    {
        foreach (var text in texts)
        {
            Assert.Equal([text], Assert.IsType<EventLogItem.Event>(await events.NextAsync()).Value.Values);
        }
    }

    /// <summary>Writes events and removes their source.</summary>
    private static Task WriteAsync(params string[] texts)
    {
        var events = string.Concat(
            texts.Select(t => $"eventcreate /T INFORMATION /ID 1 /L APPLICATION /SO {Source} /D {t} & "));
        return RunAsync(
            $"cmd.exe /c {events}reg delete HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\{Source} /f");
    }

    private static async Task RunAsync(string command)
    {
        var (server, account) = Lab();
        await using var client = new WinRmClient(new WinRmOptions { ServerName = server, Credential = account });
        var output = await client.InvokeRowAsync("Win32_Process", "Create", [("CommandLine", command)]);
        Assert.Equal(0u, Convert.ToUInt32(output["ReturnValue"], null));
    }
}
