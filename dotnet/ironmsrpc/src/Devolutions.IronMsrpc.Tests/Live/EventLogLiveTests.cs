using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Interfaces.EventLog;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>The event log, which Windows serves on a named pipe only, and with RPC authentication.</summary>
public class EventLogLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsTheSystemLog(SecurityPackage package)
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            EventLogService.Pipe, EventLogService.Interface, AuthLevel.PacketPrivacy, package);
        var client = new EventLogClient(rpc);
        await using var log = await client.OpenLogAsync("System");
        var oldest = await log.GetOldestRecordNumberAsync();
        Assert.True(await log.GetRecordCountAsync() > 0);
        Assert.False(await log.IsFullAsync());
        var first = await log.ReadAsync(EventLogReadFlags.Seek | EventLogReadFlags.Forwards, oldest);
        Assert.Equal(oldest, first[0].RecordNumber);

        var records = new List<EventLogRecord>();
        await foreach (var record in client.ReadAsync("System", new EventLogQuery { MaximumCount = 1000 }))
        {
            records.Add(record);
        }

        Assert.NotEmpty(records);
        Assert.All(records, r => Assert.NotEmpty(r.SourceName));
        Assert.All(records, r => Assert.NotEmpty(r.ComputerName));
        Assert.True(records[0].TimeWritten >= first[0].TimeWritten);
    }

    /// <summary>Logs one event from a source of its own, which goes to Application, and reads it back.</summary>
    [SkippableFact]
    public async Task LogsAnEvent()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            EventLogService.Pipe, EventLogService.Interface, AuthLevel.PacketPrivacy);
        var client = new EventLogClient(rpc);
        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        var logged = new NewEvent
        {
            EventType = EventType.Information,
            EventId = 42,
            ComputerName = "ironmsrpc-test",
            Strings = ["first", "second"],
            Data = [1, 2, 3],
        };
        await using (var source = await client.OpenSourceAsync(name))
        {
            await source.ReportAsync(logged);
        }

        var query = new EventLogQuery { MaximumCount = 1, From = DateTime.UtcNow.AddMinutes(-10), SourceName = name };
        var records = new List<EventLogRecord>();
        await foreach (var record in client.ReadAsync("Application", query))
        {
            records.Add(record);
        }

        var read = Assert.Single(records);
        Assert.Equal(logged.EventType, read.EventType);
        Assert.Equal(logged.EventId, read.EventId);
        Assert.Equal(logged.Strings, read.Strings);
        Assert.Equal(logged.Data, read.Data);
    }

    /// <summary>Clears the classic log that <c>IRONMSRPC_TEST_EVENT_LOG</c> names, and no other.</summary>
    [SkippableFact]
    public async Task ClearsALog()
    {
        var name = LiveServer.Require("IRONMSRPC_TEST_EVENT_LOG");
        await using var rpc = await LiveServer.ConnectPipeAsync(
            EventLogService.Pipe, EventLogService.Interface, AuthLevel.PacketPrivacy);
        await using var log = await new EventLogClient(rpc).OpenLogAsync(name);
        await log.ClearAsync();
        Assert.Equal(0u, await log.GetRecordCountAsync());
    }
}
