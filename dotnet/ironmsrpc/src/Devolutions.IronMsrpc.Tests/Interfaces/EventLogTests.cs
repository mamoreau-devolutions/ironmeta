using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.EventLog;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-even</c>: its unit tests, and its client against event logs in memory.
/// </summary>
public class EventLogTests
{
    private const EventLogReadFlags Forwards = EventLogReadFlags.Sequential | EventLogReadFlags.Forwards;
    private const EventLogReadFlags Backwards = EventLogReadFlags.Sequential | EventLogReadFlags.Backwards;
    private const EventLogReadFlags SeekForwards = EventLogReadFlags.Seek | EventLogReadFlags.Forwards;
    private const EventLogReadFlags SeekBackwards = EventLogReadFlags.Seek | EventLogReadFlags.Backwards;

    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]));
    private static readonly RpcSid UserSid = new(5, 21, 1_111_111_111, 2_222_222_222, 3_333_333_333, 1104);

    /// <summary>When record 0 of a log was written; the next ones follow, a minute apart.</summary>
    private static readonly DateTime Start = new(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("Open", EventLogService.OpenLog.Request, (null, "System", null, 1u, 1u));
        Check("RegisterSource", EventLogService.RegisterEventSource.Request, (null, "IronTest", null, 1u, 1u));
        Check("Handle", EventLogService.CloseLog.Request, Handle);
        Check("Handle", EventLogService.DeregisterEventSource.Request, Handle);
        Check("Handle", EventLogService.GetRecordCount.Request, Handle);
        Check("Handle", EventLogService.GetOldestRecord.Request, Handle);
        Check("Clear", EventLogService.ClearLog.Request, (Handle, null));
        Check("ClearWithBackup", EventLogService.ClearLog.Request, (Handle, @"\??\C:\a.evt"));
        Check("Read", EventLogService.Read.Request, (Handle, (uint)SeekForwards, 1234u, 0x10000u));
        Check("Report", EventLogService.ReportEvent.Request, Report(["a", "", "two"], [9, 8, 7]));
        Check("ReportEmpty", EventLogService.ReportEvent.Request, Report(null, null));
        Check("ReportEmpty", EventLogService.ReportEvent.Request, Report(null, null), CheckReport);
        Check("LogInformation", EventLogService.GetLogInformation.Request, (Handle, 0u, 4u));

        // As the Rust client answers a server.
        var expected = EventLogVectors.Get("ReadResponse", syntax);
        var response = EventLogService.Read.Response.Decode(syntax, expected);
        Assert.Equal((response.Buffer.Length - 12, 0u, 0u), ((int)response.Read, response.Needed, response.Status));
        Assert.Equal(expected, EventLogService.Read.Response.Encode(syntax, response));
        var records = EventLogRecord.DecodeAll(response.Buffer.AsSpan(0, (int)response.Read));
        Assert.Equal([7u, 8u], records.Select(r => r.RecordNumber));
        CheckHostile(EventLogService.Read.Response, syntax, expected);

        static ReportEventRequest Report(string?[]? strings, byte[]? data) => new()
        {
            Source = Handle,
            Time = 1_800_000_000,
            EventType = EventType.Error,
            Category = 2,
            EventId = 0xC000_0BB8,
            ComputerName = "client",
            Strings = strings,
            Data = data,
        };

        static void CheckReport(ReportEventRequest request)
        {
            Assert.Null(request.Strings);
            Assert.Null(request.Data);
            Assert.Equal((0xC000_0BB8u, "client"), (request.EventId, request.ComputerName));
        }

        void Check<T>(string name, NdrParameters<T> parameters, T request, Action<T>? check = null)
        {
            var stub = EventLogVectors.Get(name, syntax);
            Assert.Equal(stub, parameters.Encode(syntax, request));
            var decoded = parameters.Decode(syntax, stub);
            Assert.Equal(stub, parameters.Encode(syntax, decoded));
            check?.Invoke(decoded);
            CheckHostile(parameters, syntax, stub);
        }
    }

    /// <summary>Windows refuses a log name whose maximum length has no room for a NUL.</summary>
    [Fact]
    public void ALogNameHasRoomForItsTerminator()
    {
        var stub = EventLogService.OpenLog.Request.Encode(NdrSyntax.Ndr20, (null, "System", null, 1, 1));
        Assert.Equal([0, 0, 0, 0, 12, 0, 14, 0, 0, 0, 2, 0], stub[..12]);
        Assert.Equal([7, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0], stub[12..24]);
        Assert.Equal("S\0y\0s\0t\0e\0m\0"u8.ToArray(), stub[24..36]);
        Assert.Equal([0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0], stub[36..]);
    }

    /// <summary>A string that its 16-bit length cannot hold is refused, not cut or sent with a wrong length.</summary>
    [Fact]
    public void WhatDoesNotFitIsRefused()
    {
        var longest = new string('a', 32766);
        var stub = Encode(longest);
        Assert.Equal(longest, EventLogService.OpenLog.Request.Decode(NdrSyntax.Ndr20, stub).LogName);
        foreach (var extra in new[] { 1, 2, 40_000 })
        {
            Assert.Throws<ArgumentException>(() => Encode(longest + new string('a', extra)));
        }

        EncodeEvent(256, EventLogService.MaxDataSize);
        foreach (var (strings, data) in new[] { (257, 0), (65536 + 1, 0), (0, EventLogService.MaxDataSize + 1) })
        {
            Assert.ThrowsAny<ArgumentException>(() => EncodeEvent(strings, data));
        }

        static byte[] Encode(string name) =>
            EventLogService.OpenLog.Request.Encode(NdrSyntax.Ndr20, (null, name, null, 1, 1));

        static void EncodeEvent(int strings, int data) => EventLogService.ReportEvent.Request.Encode(
            NdrSyntax.Ndr20,
            new ReportEventRequest { Strings = [.. Enumerable.Repeat("x", strings)], Data = new byte[data] });
    }

    [Fact]
    public void Records()
    {
        var full = RecordOf(1, true);
        var bare = RecordOf(2, false);
        Assert.Equal(EventLogVectors.Record, full.Encode());
        Assert.Equal(EventLogVectors.BareRecord, bare.Encode());

        var records = EventLogRecord.DecodeAll([.. full.Encode(), .. bare.Encode()]);
        Assert.Equal(2, records.Count);
        AssertSame(full, records[0]);
        AssertSame(bare, records[1]);
        Assert.Equal(7000, records[0].EventCode);
        Assert.Equal("S-1-5-18", records[0].UserSid!.ToString());
        Assert.Equal(DateTimeKind.Utc, records[0].TimeWritten.Kind);
        Assert.Empty(EventLogRecord.DecodeAll([]));

        static EventLogRecord RecordOf(uint number, bool isFull) => new()
        {
            RecordNumber = number,
            TimeGenerated = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000).UtcDateTime,
            TimeWritten = DateTimeOffset.FromUnixTimeSeconds(1_800_000_001).UtcDateTime,
            EventId = 0x4000_1B58,
            EventType = EventType.Information,
            Category = 3,
            SourceName = "Service Control Manager",
            ComputerName = "server.example.com",
            UserSid = isFull ? new RpcSid(5, 18) : null,
            Strings = isFull ? ["Windows Update", "running"] : [],
            Data = isFull ? [1, 2, 3] : [],
        };
    }

    [Fact]
    public void MalformedRecords()
    {
        var record = EventLogVectors.Record;
        Rejects(4, 0);
        Rejects(0, 55);
        Rejects(0, (uint)record.Length + 1);
        Rejects(0, uint.MaxValue);
        Rejects(0, 0);

        // The offsets of the strings, of the SID and of the data, then the lengths of the last two.
        foreach (var field in new[] { 36, 44, 52, 40, 48 })
        {
            Rejects(field, (uint)record.Length + 1);
            Rejects(field, uint.MaxValue);
        }

        // Where something would be that is not there does not matter (MS-EVEN 2.2.3).
        byte[] bare = [.. EventLogVectors.BareRecord];
        foreach (var field in new[] { 36, 44, 52 })
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bare.AsSpan(field), uint.MaxValue);
        }

        var decoded = Assert.Single(EventLogRecord.DecodeAll(bare));
        Assert.Empty(decoded.Strings);
        Assert.Empty(decoded.Data);
        Assert.Null(decoded.UserSid);

        // More strings than there are, and a SID that is cut.
        byte[] changed = [.. record];
        BinaryPrimitives.WriteUInt16LittleEndian(changed.AsSpan(26), ushort.MaxValue);
        BinaryPrimitives.WriteUInt32LittleEndian(changed.AsSpan(40), 11);
        decoded = Assert.Single(EventLogRecord.DecodeAll(changed));
        Assert.Equal(["Windows Update", "running"], decoded.Strings.Take(2));
        Assert.Null(decoded.UserSid);

        // Whatever changes, nothing else is thrown.
        for (var i = 0; i < record.Length; i++)
        {
            foreach (var value in new byte[] { 0, 1, 0x7F, 0xFF })
            {
                changed = [.. record, .. record];
                changed[i] = value;
                Try(changed);
            }

            Try(record[..i]);
        }

        void Rejects(int field, uint value)
        {
            byte[] bytes = [.. record];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(field), value);
            Assert.Throws<WireFormatException>(() => EventLogRecord.DecodeAll(bytes));
        }

        static void Try(byte[] bytes)
        {
            try
            {
                EventLogRecord.DecodeAll(bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ReadsALog(NdrSyntax syntax)
    {
        var service = new EventLogs();
        await using var rpc = await ConnectAsync(service, syntax);
        var client = new EventLogClient(rpc);
        await using (var log = await client.OpenLogAsync("Application"))
        {
            Assert.Equal(8u, await log.GetRecordCountAsync());
            Assert.Equal(101u, await log.GetOldestRecordNumberAsync());
            Assert.False(await log.IsFullAsync());

            // Three records at most per response; record 105 needs a larger buffer.
            Assert.Equal([101, 102, 103], await NumbersAsync(log, Forwards));
            Assert.Equal([104], await NumbersAsync(log, Forwards));
            Assert.Equal([105], await NumbersAsync(log, Forwards));
            Assert.Equal([106, 107, 108], await NumbersAsync(log, Forwards));
            Assert.Empty(await NumbersAsync(log, Forwards));
            Assert.Empty(await NumbersAsync(log, Forwards));

            var records = await log.ReadAsync(SeekForwards, 106);
            Assert.Equal([106, 107, 108], records.Select(r => r.RecordNumber));
            AssertSame(EventLogs.Record(106), records[0]);
            Assert.Equal(UserSid, records[0].UserSid);
            Assert.Null(records[1].UserSid);
            Assert.Equal([104, 103, 102], await NumbersAsync(log, SeekBackwards, 104));
            Assert.Equal(70_000, Assert.Single(await log.ReadAsync(SeekBackwards, 105)).Data.Length);
            Assert.Empty(await NumbersAsync(log, SeekForwards, 99));
        }

        await using (var system = await client.OpenLogAsync("System"))
        {
            Assert.True(await system.IsFullAsync());
            Assert.Equal(["Spooler", "running"], Assert.Single(await system.ReadAsync(Backwards)).Strings);
        }

        await FailsAsync(EventLogStatus.AccessDenied, () => client.OpenLogAsync("Nope"));
        Assert.Empty(service.Handles);
    }

    [Fact]
    public async Task ReadsWithAQuery()
    {
        var service = new EventLogs();
        await using var rpc = await ConnectAsync(service, NdrSyntax.Ndr64);
        var client = new EventLogClient(rpc);
        Assert.Equal([108, 107, 106, 105, 104, 103, 102, 101], await QueryAsync(null));
        Assert.Equal([101, 102, 103, 104, 105, 106, 107, 108], await QueryAsync(new() { OldestFirst = true }));

        // Warnings are the multiples of 3, and record 106 is a success, which means information.
        Assert.Equal([108, 105, 102], await QueryAsync(new() { Types = EventType.Warning }));
        Assert.Equal([107, 106], await QueryAsync(new() { Types = EventType.Information, MaximumCount = 2 }));
        Assert.Empty(await QueryAsync(new() { Types = EventType.Error | EventType.AuditFailure }));
        Assert.Equal(8, (await QueryAsync(new() { SourceName = "CONTOSO" })).Count);
        Assert.Empty(await QueryAsync(new() { SourceName = "Other" }));

        // From a time included, to a time excluded, in any time zone.
        var from = Start.AddMinutes(103);
        var to = Start.AddMinutes(106).ToLocalTime();
        Assert.Equal([105, 104, 103], await QueryAsync(new() { From = from, To = to }));
        Assert.Equal([103, 104, 105], await QueryAsync(new() { From = from, To = to, OldestFirst = true }));

        // Neither more records than asked for, nor older ones, are read.
        service.Reads = 0;
        Assert.Equal([108, 107, 106], await QueryAsync(new() { MaximumCount = 3 }));
        Assert.Equal(1, service.Reads);
        Assert.Equal([108, 107], await QueryAsync(new() { From = Start.AddMinutes(107) }));
        Assert.Equal(2, service.Reads);
        Assert.Empty(await QueryAsync(new() { MaximumCount = 0 }));
        Assert.Equal(2, service.Reads);

        // A caller that stops closes the handle too.
        await foreach (var record in client.ReadAsync("Application"))
        {
            Assert.Equal(108u, record.RecordNumber);
            Assert.Single(service.Handles);
            break;
        }

        Assert.Empty(service.Handles);

        using var canceled = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var record in client.ReadAsync("Application", null, canceled.Token))
            {
                if (record.RecordNumber == 106)
                {
                    await canceled.CancelAsync();
                }
            }
        });
        Assert.Empty(service.Handles);

        async Task<List<uint>> QueryAsync(EventLogQuery? query)
        {
            var numbers = new List<uint>();
            await foreach (var record in client.ReadAsync("Application", query))
            {
                numbers.Add(record.RecordNumber);
            }

            return numbers;
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ReportsEvents(NdrSyntax syntax)
    {
        var service = new EventLogs();
        await using var rpc = await ConnectAsync(service, syntax);
        var client = new EventLogClient(rpc);
        var newEvent = new NewEvent
        {
            Time = Start,
            EventType = EventType.Error,
            Category = 7,
            EventId = 0xC000_0BB8,
            ComputerName = "CLIENT01",
            UserSid = UserSid,
            Strings = ["ironmsrpc", "", "last"],
            Data = [1, 2, 3, 4, 5],
        };
        await using (var source = await client.OpenSourceAsync("IronTest"))
        {
            await source.ReportAsync(newEvent);
            await source.ReportAsync(new NewEvent { ComputerName = "CLIENT01" });
            Assert.Equal(source.Handle.Uuid, Assert.Single(service.Handles).Key);
        }

        Assert.Empty(service.Handles);
        var records = new List<EventLogRecord>();
        await foreach (var record in client.ReadAsync("Application", new() { SourceName = "IronTest" }))
        {
            records.Add(record);
        }

        Assert.Equal([110, 109], records.Select(r => r.RecordNumber));
        Assert.Empty(records[0].Strings);
        Assert.Empty(records[0].Data);
        Assert.Equal(EventType.Information, records[0].EventType);
        Assert.Equal(0x0BB8, records[1].EventCode);
        Assert.Equal(
            (EventType.Error, (ushort)7, "CLIENT01", Start),
            (records[1].EventType, records[1].Category, records[1].ComputerName, records[1].TimeGenerated));
        Assert.Equal(newEvent.Strings, records[1].Strings);
        Assert.Equal(newEvent.Data, records[1].Data);
        Assert.Equal(UserSid, records[1].UserSid);

        // A log opened to read is no source.
        await using var log = await client.OpenLogAsync("Application");
        var request = new ReportEventRequest { Source = log.Handle, ComputerName = "CLIENT01" };
        Assert.Equal(
            EventLogStatus.AccessDenied, (await rpc.CallAsync(EventLogService.ReportEvent, request)).Status);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ClearsALog(NdrSyntax syntax)
    {
        var service = new EventLogs();
        await using var rpc = await ConnectAsync(service, syntax);
        var client = new EventLogClient(rpc);
        await using (var log = await client.OpenLogAsync("Application"))
        {
            await log.ClearAsync(@"C:\logs\a.evt");
            Assert.Equal(0u, await log.GetRecordCountAsync());

            // The file is there now: nothing is cleared. The numbers start again.
            await using (var source = await client.OpenSourceAsync("IronTest"))
            {
                await source.ReportAsync(new NewEvent { ComputerName = "CLIENT01" });
            }

            await FailsAsync(EventLogStatus.ObjectNameCollision, () => log.ClearAsync(@"C:\logs\a.evt"));
            Assert.Equal(1u, await log.GetRecordCountAsync());
            Assert.Equal(1u, await log.GetOldestRecordNumberAsync());
            await log.ClearAsync();
            Assert.Equal(0u, await log.GetRecordCountAsync());

            // The paths of objects are for Windows: the caller has those of files.
            await log.ClearAsync(@"\\server\share\b.evt");
            await log.ClearAsync(@"\??\C:\logs\c.evt");
            Assert.Equal(
                [@"\??\C:\logs\a.evt", @"\??\UNC\server\share\b.evt", @"\??\C:\logs\c.evt"], service.Files);
            await Assert.ThrowsAsync<ArgumentException>(() => log.ClearAsync(""));
            service.Handles.Clear();
            await FailsAsync(EventLogStatus.InvalidHandle, () => log.ClearAsync());
        }
    }

    [Fact]
    public async Task ClosedHandles()
    {
        var service = new EventLogs();
        await using var rpc = await ConnectAsync(service, NdrSyntax.Ndr64);
        var client = new EventLogClient(rpc);
        var log = await client.OpenLogAsync("Application");
        var handle = log.Handle;

        // The server forgets it: the client says so, and closing it does not fail.
        service.Handles.Clear();
        await FailsAsync(EventLogStatus.InvalidHandle, () => log.GetRecordCountAsync());
        await FailsAsync(EventLogStatus.InvalidHandle, () => log.GetOldestRecordNumberAsync());
        await FailsAsync(EventLogStatus.InvalidHandle, () => log.IsFullAsync());
        await FailsAsync(EventLogStatus.InvalidHandle, () => log.ReadAsync(Backwards));
        await log.DisposeAsync();
        await log.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => log.GetRecordCountAsync());
        Assert.Equal(EventLogStatus.InvalidHandle, (await rpc.CallAsync(EventLogService.CloseLog, handle)).Status);

        var source = await client.OpenSourceAsync("IronTest");
        await source.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => source.ReportAsync(new NewEvent { ComputerName = "CLIENT01" }));
    }

    /// <summary>A server that goes back, or repeats itself, would be read for ever.</summary>
    [Theory]
    [InlineData(false, new uint[] { 5, 4, 4 })]
    [InlineData(false, new uint[] { 5, 4, 5 })]
    [InlineData(true, new uint[] { 5, 6, 6 })]
    [InlineData(true, new uint[] { 5, 6, 5 })]
    public async Task RecordsOutOfOrder(bool isAscending, uint[] numbers)
    {
        var next = 0;
        await using var rpc = await TestServer.ConnectAsync(Reading(_ => Page(numbers[Math.Min(next++, 2)])));
        var seen = new List<uint>();
        await Assert.ThrowsAsync<WireFormatException>(async () =>
        {
            var query = new EventLogQuery { OldestFirst = isAscending };
            await foreach (var record in new EventLogClient(rpc).ReadAsync("System", query))
            {
                seen.Add(record.RecordNumber);
            }
        });
        Assert.Equal(numbers[..2], seen);
    }

    /// <summary>The numbers have 32 bits: they wrap, but only once.</summary>
    [Fact]
    public void RecordNumbersWrap()
    {
        var descending = new EventLogClient.RecordOrder(false);
        foreach (var number in new[] { 1u, 0u, uint.MaxValue, uint.MaxValue - 5 })
        {
            descending.Check(number);
        }

        var ascending = new EventLogClient.RecordOrder(true);
        foreach (var number in new[] { 0u, 0x7000_0000u, 0xE000_0000u })
        {
            ascending.Check(number);
        }

        Assert.Throws<WireFormatException>(() => ascending.Check(0x4000_0000));
    }

    [Fact]
    public async Task HostileReads()
    {
        // More bytes read than there are, and a record cut by the count of bytes.
        var page = Page(1);
        await RejectsAsync(_ => page with { Read = (uint)page.Buffer.Length + 1 });
        await RejectsAsync(_ => page with { Read = uint.MaxValue });
        await RejectsAsync(_ => page with { Read = page.Read - 1 });

        // A little more room each time, no more room than before, and more than the protocol allows.
        var calls = 0;
        Assert.Equal(8, await RefusesAsync(size => size + 1));
        Assert.Equal(1, await RefusesAsync(size => size));
        Assert.Equal(1, await RefusesAsync(_ => 0));
        Assert.Equal(1, await RefusesAsync(_ => EventLogService.MaxReadBuffer + 1));
        Assert.Equal(1, await RefusesAsync(_ => uint.MaxValue));

        // Information without its 4 bytes.
        var service = Reading(_ => page).Serve(EventLogService.GetLogInformation, (_, _) => (new byte[3], 4u, 0u));
        await using var rpc = await TestServer.ConnectAsync(service);
        await using var log = await new EventLogClient(rpc).OpenLogAsync("System");
        await Assert.ThrowsAsync<WireFormatException>(() => log.IsFullAsync());

        async Task RejectsAsync(Func<uint, (byte[], uint, uint, uint)> read)
        {
            await using var client = await TestServer.ConnectAsync(Reading(read));
            await using var opened = await new EventLogClient(client).OpenLogAsync("System");
            await Assert.ThrowsAsync<WireFormatException>(() => opened.ReadAsync(Backwards));
        }

        async Task<int> RefusesAsync(Func<uint, uint> needed)
        {
            calls = 0;
            await using var client = await TestServer.ConnectAsync(Reading(size =>
            {
                calls++;
                return ([], 0, needed(size), EventLogStatus.BufferTooSmall);
            }));
            await using var opened = await new EventLogClient(client).OpenLogAsync("System");
            await FailsAsync(EventLogStatus.BufferTooSmall, () => opened.ReadAsync(Backwards));
            return calls;
        }
    }

    private static (byte[] Buffer, uint Read, uint Needed, uint Status) Page(uint number)
    {
        var record = EventLogs.Record(number).Encode();
        return (record, (uint)record.Length, 0, 0);
    }

    /// <summary>A server whose logs all open, and answer reads with a function of the size of the buffer.</summary>
    private static RpcService Reading(
        Func<uint, (byte[] Buffer, uint Read, uint Needed, uint Status)> read) =>
        new RpcService(EventLogService.Interface)
            .Serve(EventLogService.OpenLog, (_, _) => (Handle, 0u))
            .Serve(EventLogService.CloseLog, (_, _) => (default(ContextHandle), 0u))
            .Serve(EventLogService.Read, (_, request) => read(request.BufferSize));

    /// <summary>With NTLM and packet privacy.</summary>
    private static async Task<RpcClient> ConnectAsync(IRpcService service, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    private static async Task<List<uint>> NumbersAsync(RemoteEventLog log, EventLogReadFlags flags, uint number = 0) =>
        [.. (await log.ReadAsync(flags, number)).Select(r => r.RecordNumber)];

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    private static void AssertSame(EventLogRecord expected, EventLogRecord actual)
    {
        Assert.Equal(expected.Strings, actual.Strings);
        Assert.Equal(expected.Data, actual.Data);
        Assert.Equal(expected, actual with { Strings = expected.Strings, Data = expected.Data });
    }

    /// <summary>Truncated or changed, a stub throws nothing but a <see cref="WireFormatException"/>.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Try(stub[..i]);
            foreach (var value in new byte[] { 0, 1, 0x7F, 0xFF })
            {
                byte[] changed = [.. stub];
                changed[i] = value;
                Try(changed);
            }
        }

        void Try(byte[] bytes)
        {
            try
            {
                parameters.Decode(syntax, bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    /// <summary>
    /// Two logs in memory. Application starts at record 101, as a log that wrapped, and its fifth record is larger than
    /// the first buffer of the client.
    /// </summary>
    private sealed class EventLogs : IRpcService
    {
        /// <summary>The most records of a response, so that reading takes several.</summary>
        private const int MaxRecords = 3;

        private readonly RpcService _service;
        private readonly Dictionary<string, List<EventLogRecord>> _logs = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Application"] = [.. Enumerable.Range(101, 8).Select(n => Record((uint)n))],
            ["System"] = [Record(1) with { Strings = ["Spooler", "running"] }],
        };

        private int _nextHandle = 1;

        public EventLogs() => _service = new RpcService(EventLogService.Interface)
            .Serve(EventLogService.ClearLog, (_, r) => Clear(r.Log, r.BackupPath))
            .Serve(EventLogService.OpenLog, (_, r) => OpenLog(r.LogName, r.ServerName, r.ModuleName))
            .Serve(EventLogService.CloseLog, (_, handle) => Close(handle, isSource: false))
            .Serve(EventLogService.RegisterEventSource, (_, r) => (Open("Application", r.SourceName), 0u))
            .Serve(EventLogService.DeregisterEventSource, (_, handle) => Close(handle, isSource: true))
            .Serve(EventLogService.GetRecordCount, (_, handle) => Number(handle, log => (uint)log.Count))
            .Serve(EventLogService.GetOldestRecord, (_, handle) =>
                Number(handle, log => log.Count == 0 ? 0 : log[0].RecordNumber))
            .Serve(EventLogService.Read, (_, r) => Read(r.Log, r.Flags, r.RecordNumber, r.BufferSize))
            .Serve(EventLogService.ReportEvent, (_, request) => Report(request))
            .Serve(EventLogService.GetLogInformation, (_, r) => GetInformation(r.Log, r.Level, r.BufferSize));

        public SyntaxId Interface => _service.Interface;

        public Dictionary<Guid, OpenHandle> Handles { get; } = [];

        /// <summary>The backups of logs.</summary>
        public List<string> Files { get; } = [];

        /// <summary>The number of reads that returned records.</summary>
        public int Reads { get; set; }

        public static EventLogRecord Record(uint number) => new()
        {
            RecordNumber = number,
            TimeGenerated = Start.AddMinutes(number),
            TimeWritten = Start.AddMinutes(number).AddSeconds(1),
            EventId = 1000 + number,
            EventType = number % 3 == 0 ? EventType.Warning : number == 106 ? EventType.Success : EventType.Information,
            Category = (ushort)(number % 4),
            SourceName = "Contoso",
            ComputerName = "SERVER01",
            UserSid = number % 2 == 0 ? UserSid : null,
            Strings = ["first", "second"],
            Data = number == 105 ? new byte[70_000] : [1, 2, 3, (byte)number],
        };

        public ValueTask<byte[]> CallAsync(
            RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) =>
            _service.CallAsync(call, stub, cancellationToken);

        private uint Clear(ContextHandle handle, string? backupPath)
        {
            if (!Handles.TryGetValue(handle.Uuid, out var open))
            {
                return EventLogStatus.InvalidHandle;
            }

            if (backupPath is not null)
            {
                if (Files.Contains(backupPath))
                {
                    return EventLogStatus.ObjectNameCollision;
                }

                Files.Add(backupPath);
            }

            _logs[open.Log].Clear();
            return 0;
        }

        private (ContextHandle Log, uint Status) OpenLog(string name, ushort? serverName, string? moduleName) =>
            _logs.ContainsKey(name) && serverName is null && moduleName is null
                ? (Open(name, null), 0)
                : (default, EventLogStatus.AccessDenied);

        private ContextHandle Open(string log, string? source)
        {
            var handle = new ContextHandle(0, new Guid(_nextHandle++, 0x4556, 0x454E, [0x80, 0, 0, 0, 0, 0, 0, 4]));
            Handles.Add(handle.Uuid, new OpenHandle(log, source));
            return handle;
        }

        private (ContextHandle Handle, uint Status) Close(ContextHandle handle, bool isSource) =>
            Handles.Remove(handle.Uuid, out var open) && open.Source is not null == isSource
                ? (default, 0)
                : (handle, EventLogStatus.InvalidHandle);

        private (uint Number, uint Status) Number(ContextHandle handle, Func<List<EventLogRecord>, uint> number) =>
            Handles.TryGetValue(handle.Uuid, out var open)
                ? (number(_logs[open.Log]), 0)
                : (0, EventLogStatus.InvalidHandle);

        private (byte[] Buffer, uint Read, uint Needed, uint Status) Read(
            ContextHandle handle, uint readFlags, uint number, uint size)
        {
            var flags = (EventLogReadFlags)readFlags;
            if (!Handles.TryGetValue(handle.Uuid, out var open))
            {
                return (new byte[size], 0, 0, EventLogStatus.InvalidHandle);
            }

            var log = _logs[open.Log];
            var isForwards = flags.HasFlag(EventLogReadFlags.Forwards);
            var index = flags.HasFlag(EventLogReadFlags.Seek)
                ? log.FindIndex(r => r.RecordNumber == number)
                : open.Next ?? (isForwards ? 0 : log.Count - 1);
            if (index < 0 || index >= log.Count)
            {
                return (new byte[size], 0, 0, EventLogStatus.EndOfFile);
            }

            // The whole buffer comes back, however few bytes were read.
            var buffer = new byte[size];
            var read = 0;
            for (var i = 0; i < MaxRecords && index >= 0 && index < log.Count; i++)
            {
                var record = log[index].Encode();
                if (read + record.Length > size)
                {
                    if (i == 0)
                    {
                        return (buffer, 0, (uint)record.Length, EventLogStatus.BufferTooSmall);
                    }

                    break;
                }

                record.CopyTo(buffer, read);
                read += record.Length;
                index += isForwards ? 1 : -1;
            }

            Reads++;
            open.Next = index;
            return (buffer, (uint)read, 0, 0);
        }

        private (uint? RecordNumber, uint? TimeWritten, uint Status) Report(ReportEventRequest request)
        {
            if (!Handles.TryGetValue(request.Source.Uuid, out var open))
            {
                return (null, null, EventLogStatus.InvalidHandle);
            }

            if (open.Source is null)
            {
                return (null, null, EventLogStatus.AccessDenied);
            }

            var log = _logs[open.Log];
            log.Add(new EventLogRecord
            {
                RecordNumber = (log.LastOrDefault()?.RecordNumber ?? 0) + 1,
                TimeGenerated = DateTimeOffset.FromUnixTimeSeconds(request.Time).UtcDateTime,
                TimeWritten = DateTime.UtcNow,
                EventId = request.EventId,
                EventType = request.EventType,
                Category = request.Category,
                SourceName = open.Source,
                ComputerName = request.ComputerName,
                UserSid = request.UserSid,
                Strings = [.. (request.Strings ?? []).Select(s => s ?? "")],
                Data = request.Data ?? [],
            });

            // As Windows, which leaves the values of the client.
            return (request.RecordNumber, request.TimeWritten, 0);
        }

        private (byte[] Buffer, uint Needed, uint Status) GetInformation(ContextHandle handle, uint level, uint size)
        {
            if (!Handles.TryGetValue(handle.Uuid, out var open))
            {
                return (new byte[size], 0, EventLogStatus.InvalidHandle);
            }

            // The System log is full.
            return (level, size) == (0, 4)
                ? ([open.Log == "System" ? (byte)1 : (byte)0, 0, 0, 0], 4u, 0u)
                : (new byte[size], 4u, EventLogStatus.InvalidParameter);
        }

        /// <summary>An open log, or an event source of one.</summary>
        public sealed class OpenHandle(string log, string? source)
        {
            public string Log => log;

            public string? Source => source;

            /// <summary>The next record of a sequential read.</summary>
            public int? Next { get; set; }
        }
    }
}
