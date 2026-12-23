using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Client;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-even6</c>: its unit tests, and its client against a log in memory.
/// </summary>
public class WindowsEventsTests
{
    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]));

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        var id = WindowsEventService.Interface.Uuid;
        EventVariant[] variants =
        [
            new EventVariant.Null(),
            new EventVariant.Boolean(true),
            new EventVariant.UInt32(7),
            new EventVariant.UInt64(1UL << 40),
            new EventVariant.String("text"),
            new EventVariant.Id(id),
            new EventVariant.BooleanArray([true, false]),
            new EventVariant.UInt32Array([1, 2]),
            new EventVariant.UInt64Array([3]),
            new EventVariant.StringArray(["a", ""]),
            new EventVariant.IdArray([id]),
        ];
        Check("Variants", NdrType.Parameters(EventVariant.List), variants);
        Check("Query", WindowsEventService.Query.Request, ("System", "*", 0x201u));
        Check("StructuredQuery", WindowsEventService.Query.Request, (null, "<QueryList/>", 0x1201u));
        Check("Subscribe", WindowsEventService.Subscribe.Request, ("System", "*", "<b/>", 0x1000_0003u));
        Check("Next", WindowsEventService.QueryNext.Request, (Handle, 100u, 5000u, 0u));
        Check("Next", WindowsEventService.SubscriptionNext.Request, (Handle, 100u, 5000u, 0u));
        Check("Seek", WindowsEventService.QuerySeek.Request, (Handle, -5L, null, 0u, 2u));
        Check("Clear", WindowsEventService.ClearLog.Request, (Handle, "Test", null, 0u));
        Check("ClearWithBackup", WindowsEventService.ClearLog.Request, (Handle, "Test", @"C:\a.evtx", 0u));
        Check("Export", WindowsEventService.ExportLog.Request, (Handle, "Test", "*", @"C:\a.evtx", 0x1001u));
        var info = new EventErrorInfo { Error = 80, SubError = 1, SubErrorParameter = 2 };
        Check("ErrorInfo", WindowsEventService.ClearLog.Response, (info, 0u));
        Check("ErrorInfo", WindowsEventService.ExportLog.Response, (info, 0u));
        Check("OpenLog", WindowsEventService.OpenLog.Request, ("System", 1u));
        Check("LogInfo", WindowsEventService.GetLogProperty.Request, (Handle, 5u, 16u));
        Check("DisplayName", WindowsEventService.GetClassicLogDisplayName.Request, ("System", 1033u, 0u));
        Check("Publisher", WindowsEventService.OpenPublisher.Request, ("Test", null, 1033u, 0u));
        Check("Resource", WindowsEventService.GetPublisherDefinitions.Request, (Handle, 0x10u, 0u));
        var descriptor = new EventDescriptor(7036, 1, 8, 4, 5, 6, 0x8080_0000_0000_0000);
        var request = new RenderMessageRequest
        {
            Publisher = Handle,
            EventId = descriptor.Encode(),
            Values = [new EventVariant.String("one")],
            Kind = 1,
            MaximumSize = 8192,
        };
        Check("Render", WindowsEventService.RenderMessage.Request, request);
        request.Values = [];
        Check("RenderDefault", WindowsEventService.RenderDefaultMessage.Request, request);

        void Check<T>(string name, NdrParameters<T> parameters, T value)
        {
            var stub = WindowsEventsVectors.Get(name, syntax);
            Assert.Equal(stub, parameters.Encode(syntax, value));
            Assert.Equal(stub, parameters.Encode(syntax, parameters.Decode(syntax, stub)));
            for (var i = 0; i < stub.Length; i++)
            {
                Try(() => parameters.Decode(syntax, stub[..i]));
                foreach (var changed in new byte[] { 0, 1, 0x7F, 0xFF })
                {
                    byte[] bytes = [.. stub];
                    bytes[i] = changed;
                    Try(() => parameters.Decode(syntax, bytes));
                }
            }
        }
    }

    /// <summary>
    /// The event of MS-EVEN6 4.8: a template in a template, with values left out. The time and the record number are those
    /// of its bytes, not of the text next to them.
    /// </summary>
    [Fact]
    public void TheEventOfTheSpecification()
    {
        var decoded = WindowsEvent.Decode(WindowsEventsVectors.Event);
        Assert.Equal(
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>"
            + "<Provider Name=\"Microsoft-Windows-Wevttest\" Guid=\"{03f41308-fa7b-4fb3-98b8-c2ed0a40d1ef}\"/>"
            + "<EventID>100</EventID><Version>0</Version><Level>1</Level><Task>100</Task><Opcode>1</Opcode>"
            + "<Keywords>0x4000000000e00000</Keywords><TimeCreated SystemTime=\"2006-06-14T21:40:54.6258076Z\"/>"
            + "<EventRecordID>6</EventRecordID><Correlation/><Execution ProcessID=\"2088\" ThreadID=\"2464\"/>"
            + "<Channel>Microsoft-Windows-Wevttest/Operational/Wevttest</Channel>"
            + "<Computer>michaelm4-lh.ntdev.corp.microsoft.com</Computer>"
            + "<Security UserID=\"S-1-5-21-397955417-626881126-188441444-2967838\"/></System>"
            + "<UserData><MyEvent xmlns:auto-ns2=\"http://schemas.microsoft.com/win/2004/08/events\" xmlns=\"myNs\">"
            + "<Property>1</Property><Property2>2</Property2></MyEvent></UserData></Event>",
            decoded.ToString());
        Assert.Equal(
            ("Microsoft-Windows-Wevttest", new Guid("03f41308-fa7b-4fb3-98b8-c2ed0a40d1ef"), null),
            (decoded.ProviderName, decoded.ProviderId, decoded.EventSourceName));
        Assert.Equal(((ushort)100, null, (byte)0), (decoded.EventId, decoded.Qualifiers, decoded.Version));
        Assert.Equal(
            (WindowsEventLevel.Critical, (ushort)100, (byte)1, 0x4000_0000_00E0_0000UL),
            (decoded.Level, decoded.Task, decoded.Opcode, decoded.Keywords));
        Assert.Equal(new DateTime(2006, 6, 14, 21, 40, 54, DateTimeKind.Utc).AddTicks(6_258_076), decoded.TimeCreated);
        Assert.Equal(DateTimeKind.Utc, decoded.TimeCreated!.Value.Kind);
        Assert.Equal((6UL, 2088u, 2464u), (decoded.RecordId, decoded.ProcessId, decoded.ThreadId));
        Assert.Null(decoded.ActivityId);
        Assert.Equal("S-1-5-21-397955417-626881126-188441444-2967838", decoded.UserId);
        Assert.Equal([100, 0, 0, 0, 1, 1, 100, 0, 0, 0, 0xE0, 0, 0, 0, 0, 0x40], decoded.Descriptor.Encode());
        Assert.Equal(["1", "2"], decoded.Values);
    }

    /// <summary>Cut anywhere, or with any byte changed, an event is an error or another event.</summary>
    [Fact]
    public void ADamagedEvent()
    {
        var bytes = WindowsEventsVectors.Event;
        for (var length = 0; length < bytes.Length - 2; length++)
        {
            Assert.Throws<WireFormatException>(() => BinXml.Decode(bytes.AsSpan(0, length)));
        }

        for (var i = 0; i < bytes.Length; i++)
        {
            foreach (var flip in new byte[] { 1, 0x40, 0xFF })
            {
                byte[] damaged = [.. bytes];
                damaged[i] ^= flip;
                Try(() =>
                {
                    var decoded = WindowsEvent.Decode(damaged);
                    return (decoded.ToString(), decoded.Descriptor, decoded.TimeCreated, decoded.Values);
                });
            }
        }
    }

    [Theory]
    [InlineData(0x00, "", "")]
    [InlineData(0x01, "6100E9000000", "a\u00E9")]
    [InlineData(0x01, "00D8", "\uFFFD")]
    [InlineData(0x02, "616200", "ab")]
    [InlineData(0x03, "FE", "-2")]
    [InlineData(0x04, "FE", "254")]
    [InlineData(0x05, "FEFF", "-2")]
    [InlineData(0x07, "FEFFFFFF", "-2")]
    [InlineData(0x09, "FEFFFFFFFFFFFFFF", "-2")]
    [InlineData(0x0B, "0000C03F", "1.5")]
    [InlineData(0x0C, "000000000000F8BF", "-1.5")]
    [InlineData(0x0D, "01000000", "true")]
    [InlineData(0x0D, "00", "false")]
    [InlineData(0x0E, "0AFF", "0AFF")]
    [InlineData(0x10, "1200000000000000", "0x12")]
    [InlineData(0x10, "12000000", "0x12")]
    [InlineData(0x11, "0000000000000000", "1601-01-01T00:00:00.0000000Z")]
    [InlineData(0x12, "E807020004001D000100020003000400", "2024-02-29T01:02:03.004Z")]
    [InlineData(0x13, "010100000000000512000000", "S-1-5-18")]
    [InlineData(0x14, "12000000", "0x12")]
    [InlineData(0x08, "010203", null)]
    [InlineData(0x08, "0102030405", null)]
    [InlineData(0x23, "01", null)]
    public void ValuesAsText(int type, string value, string? expected)
    {
        var bytes = Template(Element("E", [0x0D, 0, 0, (byte)type]), ((byte)type, Convert.FromHexString(value)));
        if (expected is null)
        {
            Assert.Throws<WireFormatException>(() => BinXml.Decode(bytes));
        }
        else
        {
            Assert.Equal(expected, BinXml.Decode(bytes).Text);
        }
    }

    [Fact]
    public void Dates()
    {
        foreach (var time in new DateTime[]
        {
            new(1601, 1, 1), new(1700, 2, 28), new(1700, 3, 1), new(2000, 2, 29), new(2000, 3, 1), new(2023, 12, 31),
            new(2100, 3, 1), new(9999, 12, 31),
        })
        {
            var ticks = DateTime.SpecifyKind(time, DateTimeKind.Utc).ToFileTimeUtc();
            Assert.Equal($"{time:yyyy-MM-dd}T00:00:00.0000000Z", BinXml.FileTime((ulong)ticks));
        }

        // Later than the last date of .NET: the text remains, without a time.
        Assert.StartsWith("60056-", BinXml.FileTime(ulong.MaxValue), StringComparison.Ordinal);
    }

    /// <summary>The element that holds an array is repeated for each of its items.</summary>
    [Fact]
    public void Arrays()
    {
        var root = Element("Event", Element("Data", [0x0D, 0, 0, 0x81]));
        Assert.Equal(["one", "", "two"], Read(0x81, Utf16("one\0\0two\0")));
        Assert.Equal(["one", "two"], Read(0x82, "one\0two\0"u8.ToArray()));
        Assert.Equal(["1", "2"], Read(0x86, [1, 0, 2, 0]));
        Assert.Equal(["S-1-5", "S-1-1"], Read(0x93, [1, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 1]));
        Assert.Equal([""], Read(0x81, []));

        IEnumerable<string> Read(byte type, byte[] value) =>
            BinXml.Decode(Template(root, (type, value))).Elements.Select(e => e.Text);
    }

    /// <summary>Text that is not that of XML is escaped, or replaced.</summary>
    [Fact]
    public void Escapes()
    {
        var bytes = Template(Element("E", [0x0D, 0, 0, 1]), (1, Utf16("<a & \"b\">\r\n\u0001")));
        Assert.Equal("<E>&lt;a &amp; \"b\"&gt;&#13;\n\uFFFD</E>", BinXml.Decode(bytes).ToString());

        // A name goes into the XML as it is: one with markup is refused.
        Assert.Throws<WireFormatException>(() => BinXml.Decode(Template(Element("E/><F", []))));
    }

    /// <summary>
    /// An event of 2 KB that would take exabytes: each template uses its value twice, and the value is such a template.
    /// </summary>
    [Fact]
    public void TemplatesThatMultiply()
    {
        var twice = Element("E", [0x0D, 0, 0, 0x21, 0x0D, 0, 0, 0x21]);
        Refuses(Nest(twice, 40), "too large");
        Refuses(Nest(Element("E", [0x0D, 0, 0, 0x21]), 100), "too deep");

        byte[] deep = [];
        while (deep.Length < 60_000)
        {
            deep = Element("E", deep);
        }

        Refuses(Template(deep), "too deep");

        static byte[] Nest(byte[] element, int count)
        {
            var bytes = Template(element, (0x04, [1]));
            for (var i = 0; i < count; i++)
            {
                bytes = Template(element, (0x21, bytes));
            }

            return bytes;
        }

        static void Refuses(byte[] bytes, string message) =>
            Assert.Contains(message, Assert.Throws<WireFormatException>(() => BinXml.Decode(bytes)).Message);
    }

    /// <summary>
    /// An element with much content that gives nothing, repeated for each item of an array: an event of 70 KB took
    /// seconds, and a larger one minutes.
    /// </summary>
    [Fact]
    public void ContentThatGivesNothing()
    {
        // Empty texts, then the array.
        byte[] content = [.. Enumerable.Repeat<byte[]>([0x05, 1, 0, 0], 2000).SelectMany(b => b), 0x0D, 0, 0, 0x84];
        var bytes = Template(Element("E", content), (0x84, new byte[60_000]));
        var error = Assert.Throws<WireFormatException>(() => BinXml.Decode(bytes));
        Assert.Contains("too large", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AResultSet()
    {
        var bytes = Record("xml"u8, 1, [5], [10, 11]);
        var length = (uint)bytes.Length;
        var records = EventRecord.DecodeAll(2, [0, length], [length, length], [.. bytes, .. bytes]);
        Assert.Equal(2, records.Count);
        Assert.All(records, r => Assert.Equal("xml"u8.ToArray(), r.BinXml));
        Assert.All(records, r => Assert.Equal([5], r.SubqueryIds));
        Assert.All(records, r => Assert.Equal([10, 11], r.RecordNumbers));
        Assert.Equal(1u, records[1].Channel);

        // Outside of the buffer, not as many of each, or the same bytes again and again.
        Refuses(1, [1], [length]);
        Refuses(1, [uint.MaxValue], [uint.MaxValue]);
        Refuses(1, [0], []);
        Refuses(2, [0], [length]);
        Refuses(2, [0, 0], [length, length]);
        for (var cut = 0; cut < bytes.Length; cut++)
        {
            Assert.Throws<WireFormatException>(() => EventRecord.Decode(bytes.AsSpan(0, cut)));
        }

        // Counts and offsets that would overflow.
        foreach (var field in new[] { 8, 12, 16, 23, 39, 51 })
        {
            byte[] hostile = [.. bytes];
            hostile.AsSpan(field, 4).Fill(0xFF);
            Assert.Throws<WireFormatException>(() => EventRecord.Decode(hostile));
        }

        void Refuses(uint count, uint[] offsets, uint[] sizes) =>
            Assert.Throws<WireFormatException>(() => EventRecord.DecodeAll(count, offsets, sizes, bytes));
    }

    [Fact]
    public void APropertyOfALog()
    {
        Assert.Equal(1u, Read(0x08));
        Assert.Equal(1u, Read(0x0D));
        Assert.Equal(0x0909_0909_0000_0001u, Read(0x0A));
        Assert.Throws<WireFormatException>(() => Read(0x01));
        Assert.Throws<WireFormatException>(() => WindowsEventClient.DecodeLogProperty(new byte[15]));

        static ulong Read(byte type) =>
            WindowsEventClient.DecodeLogProperty([1, 0, 0, 0, 9, 9, 9, 9, 7, 7, 7, 7, type, 0, 0, 0]);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ReadsEvents(NdrSyntax syntax)
    {
        var log = new Log();
        var config = new BindConfig(WindowsEventService.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([log.Service], new RpcServerOptions()), new Binder(config));
        Assert.Equal(syntax, rpc.Context(WindowsEventService.Interface).Syntax);
        var client = new WindowsEventClient(rpc);
        Assert.Equal(["Application", "System"], await client.GetChannelsAsync());

        Assert.Equal([249UL, 248], (await ReadAsync(client, new() { MaximumCount = 2 })).Take(2));
        Assert.Equal(1, log.Reads);
        Assert.Equal(250, (await ReadAsync(client, new() { OldestFirst = true })).Count);
        Assert.Equal(1 + 4, log.Reads);
        Assert.Empty(await ReadAsync(client, new() { MaximumCount = 0 }));
        Assert.Empty(log.Handles);
        var error = await Assert.ThrowsAsync<RpcException>(() => ReadAsync(client, new() { Filter = "[" }));
        Assert.Equal(WindowsEventError.InvalidQuery, error.Status);

        await using (var query = await client.QueryAsync("System", "*"))
        {
            Assert.Equal(("System", 0u), (query.Channels[0].Name, query.Channels[0].Status));
            await query.SeekAsync(-1, EventSeekOrigin.Last);
            Assert.Equal(2, (await query.NextAsync(10, TimeSpan.FromSeconds(1))).Count);
            await query.CancelAsync();
        }

        // None yet is not an error for a subscription.
        await using (var subscription = await client.SubscribeAsync("System", flags: EventSubscriptionFlags.OldestRecord))
        {
            Assert.Equal(250, (await subscription.NextAsync(1000, TimeSpan.FromSeconds(1))).Count);
            Assert.Empty(await subscription.NextAsync(10, TimeSpan.FromSeconds(1)));
        }

        var information = await client.GetLogInformationAsync("System");
        Assert.Equal((4UL, 6UL, 7UL, true), (
            information.FileSize, information.RecordCount, information.OldestRecordNumber, information.IsFull));
        Assert.Empty(log.Handles);
    }

    [Fact]
    public async Task RendersMessages()
    {
        var log = new Log();
        await using var rpc = await TestServer.ConnectAsync(log.Service);
        var client = new WindowsEventClient(rpc);
        var publisher = await client.OpenPublisherAsync("Test");
        Assert.Equal((null, "test.dll"), (publisher.Id, publisher.ResourceFilePath));

        // Longer than what the client allows at first.
        var descriptor = new EventDescriptor(7, 0, 0, 4, 0, 0, 0);
        Assert.Equal(5000, (await publisher.RenderAsync(descriptor, ["a"])).Length);
        Assert.Equal(2, log.Renders.Count);
        Assert.All(log.Renders, r => Assert.Equal(uint.MaxValue, r.MessageId));
        Assert.Equal("message 12", await publisher.RenderAsync(12));

        var levels = await publisher.GetDefinitionsAsync(EventDefinitionKind.Levels);
        Assert.Equal([new("win:Error", 2, 50), new("Custom", 16, null)], levels);
        await Assert.ThrowsAsync<WireFormatException>(() => publisher.GetDefinitionsAsync(EventDefinitionKind.Tasks));

        await publisher.DisposeAsync();
        await publisher.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => publisher.RenderAsync(12));
        Assert.Empty(log.Handles);

        // A server that always wants more is asked twice.
        log.Renders.Clear();
        log.WantsMore = true;
        var error = await Assert.ThrowsAsync<RpcException>(() => client.RenderDefaultAsync(descriptor, EventMessageKind.Level));
        Assert.Equal((WindowsEventError.InsufficientBuffer, 2), (error.Status, log.Renders.Count));
    }

    private static byte[] Utf16(string text) => Encoding.Unicode.GetBytes(text);

    private static byte[] Name(string name) => [0, 0, (byte)name.Length, 0, .. Utf16(name), 0, 0];

    /// <summary>An element of a template, with its content as it is encoded.</summary>
    private static byte[] Element(string name, byte[] content) =>
        [1, 0xFF, 0xFF, 0, 0, 0, 0, .. Name(name), 2, .. content, 4];

    /// <summary>An instance of a template of one element, with values.</summary>
    private static byte[] Template(byte[] element, params (byte Type, byte[] Value)[] values)
    {
        var bytes = new List<byte> { 0x0C, 0 };
        bytes.AddRange(new byte[16]);
        bytes.AddRange(UInt32(element.Length + 1));
        bytes.AddRange(element);
        bytes.Add(0);
        bytes.AddRange(UInt32(values.Length));
        foreach (var (type, value) in values)
        {
            bytes.AddRange([(byte)value.Length, (byte)(value.Length >> 8), type, 0]);
        }

        bytes.AddRange(values.SelectMany(v => v.Value));
        bytes.Add(0);
        return [.. bytes];
    }

    private static byte[] UInt32(long value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, (uint)value);
        return bytes;
    }

    /// <summary>A record of a result.</summary>
    private static byte[] Record(ReadOnlySpan<byte> xml, uint channel, uint[] subqueries, ulong[] numbers)
    {
        var bookmark = 16 + 4 + xml.Length + 4 + (subqueries.Length * 4);
        var bookmarkSize = 24 + (numbers.Length * 8);
        return
        [
            .. UInt32(bookmark + bookmarkSize), .. UInt32(16), .. UInt32(16), .. UInt32(bookmark),
            .. UInt32(xml.Length), .. xml, .. UInt32(subqueries.Length), .. subqueries.SelectMany(s => UInt32(s)),
            .. UInt32(bookmarkSize), .. UInt32(24), .. UInt32(numbers.Length), .. UInt32(channel), .. UInt32(0), .. UInt32(24),
            .. numbers.SelectMany(BitConverter.GetBytes),
        ];
    }

    private static void Try<T>(Func<T> decode)
    {
        try
        {
            decode();
        }
        catch (WireFormatException)
        {
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ClearsAndExports(NdrSyntax syntax)
    {
        var log = new Log();
        var config = new BindConfig(WindowsEventService.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        await using var rpc = await TestServer.ConnectAsync(new RpcServer([log.Service]), new Binder(config));
        var client = new WindowsEventClient(rpc);
        await client.ClearLogAsync("Test");
        await client.ClearLogAsync("Test", @"C:\a.evtx");
        await client.ExportLogAsync("Test", @"C:\b.evtx");
        await client.ExportLogAsync(null, @"C:\c.evtx", "<QueryList/>", EventQueryFlags.TolerateQueryErrors);
        await client.ExportLogAsync(@"C:\b.evtx", @"C:\d.evtx", "*[System]", EventQueryFlags.FilePath);
        Assert.Equal(
            [
                "clear Test ", @"clear Test C:\a.evtx", @"export Test * C:\b.evtx 1",
                @"export  <QueryList/> C:\c.evtx 1001", @"export C:\b.evtx *[System] C:\d.evtx 2",
            ],
            log.Changes);

        // An error of the call, and one that is only in its information.
        await FailsAsync(WindowsEventError.ChannelNotFound, () => client.ClearLogAsync("Missing"));
        await FailsAsync(WindowsEventError.FileExists, () => client.ClearLogAsync("Test", @"C:\a.evtx"));
        await FailsAsync(WindowsEventError.FileExists, () => client.ExportLogAsync("Test", @"C:\a.evtx"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ClearLogAsync("Test", ""));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ExportLogAsync("Test", ""));
        Assert.Equal(5, log.Changes.Count);
        Assert.Empty(log.Handles);

        static async Task FailsAsync(uint status, Func<Task> call)
        {
            var error = await Assert.ThrowsAsync<RpcException>(call);
            Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
        }
    }

    /// <summary>The server goes on with a call that its client gave up, unless it is told.</summary>
    [Fact]
    public async Task CancelsAnExportOnTheServer()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(WindowsEventService.Interface));
        await using var a = rpc;
        await using var b = server;
        using var canceled = new CancellationTokenSource();
        var exporting = new WindowsEventClient(rpc).ExportLogAsync(
            "Test", @"C:\a.evtx", cancellationToken: canceled.Token);
        await AnswerAsync(WindowsEventService.OpenControl, (Handle, 0u));
        Assert.Equal(7, Assert.IsType<Request>((await server.ReceiveAsync()).Body).Opnum);
        await canceled.CancelAsync();
        while (true)
        {
            // The connection may tell it too, in its own way.
            var pdu = await server.ReceiveAsync();
            if (pdu.Body is Request request)
            {
                Assert.Equal(WindowsEventService.Cancel.Opnum, request.Opnum);
                Assert.Equal(Handle, WindowsEventService.Cancel.Request.Decode(NdrSyntax.Ndr64, pdu.StubData));
                await server.RespondAsync(
                    pdu.CallId, WindowsEventService.Cancel.Response.Encode(NdrSyntax.Ndr64, 0u));
                break;
            }
        }

        await AnswerAsync(WindowsEventService.Close, (default, 0u));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => exporting);

        async Task AnswerAsync<TRequest, TResponse>(
            RpcOperation<TRequest, TResponse> operation, TResponse response)
        {
            var pdu = await server.ReceiveAsync();
            Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
            await server.RespondAsync(pdu.CallId, operation.Response.Encode(NdrSyntax.Ndr64, response));
        }
    }

    private static async Task<List<ulong>> ReadAsync(WindowsEventClient client, WindowsEventQuery query)
    {
        var numbers = new List<ulong>();
        await foreach (var windowsEvent in client.ReadAsync("System", query))
        {
            numbers.Add(windowsEvent.RecordId!.Value);
        }

        return numbers;
    }

    /// <summary>A log of 250 events, numbered from 0, and a publisher.</summary>
    private sealed class Log
    {
        private const int Count = 250;

        private int _nextHandle = 1;

        public Log() => Service = new RpcService(WindowsEventService.Interface)
            .Serve(WindowsEventService.OpenControl, (_, _) => (NewHandle(), 0u))
            .Serve(WindowsEventService.ClearLog, (_, r) =>
                Change(r.Control, r.Channel, r.BackupPath, $"clear {r.Channel} {r.BackupPath}"))
            .Serve(WindowsEventService.ExportLog, (_, r) =>
                Change(r.Control, r.Path, r.BackupPath, $"export {r.Path} {r.Query} {r.BackupPath} {r.Flags:X}"))
            .Serve(WindowsEventService.GetChannels, (_, _) => (2, ["Application", "System"], 0))
            .Serve(WindowsEventService.Query, (_, r) => Open(r.Path, r.Query, (r.Flags & 0x200) != 0, r.Flags))
            .Serve(WindowsEventService.Subscribe, (_, r) => Open(r.Channel, r.Query, false, r.Flags - 0x1000_0000))
            .Serve(WindowsEventService.QueryNext, (_, r) => Next(r.Handle, r.Count, WindowsEventError.NoMoreItems))
            .Serve(WindowsEventService.SubscriptionNext, (_, r) => Next(r.Handle, r.Count, WindowsEventError.Timeout))
            .Serve(WindowsEventService.QuerySeek, (_, r) =>
            {
                Handles[r.Handle.Uuid].Clear();
                for (var i = Count - 1 + r.Position; i < Count; i++)
                {
                    Handles[r.Handle.Uuid].Enqueue((ulong)i);
                }

                return (new EventErrorInfo(), 0u);
            })
            .Serve(WindowsEventService.Cancel, (_, handle) => Handles.ContainsKey(handle.Uuid) ? 0u : 6u)
            .Serve(WindowsEventService.Close, (_, h) => (default, Handles.Remove(h.Uuid) ? 0u : 6u))
            .Serve(WindowsEventService.OpenLog, (_, _) => (NewHandle(), new EventErrorInfo(), 0u))
            .Serve(WindowsEventService.GetLogProperty, (_, r) =>
            {
                byte[] types = [0x11, 0x11, 0x11, 0x0A, 0x08, 0x0A, 0x0A, 0x0D];
                var value = new byte[r.BufferSize];
                value[0] = (byte)(r.Property + 1);
                value[12] = types[r.Property];
                return (value, 16u, 0u);
            })
            .Serve(WindowsEventService.OpenPublisher, (_, _) =>
                ([new EventVariant.Null(), new EventVariant.String("test.dll")], NewHandle(), 0u))
            .Serve(WindowsEventService.GetPublisherDefinitions, (_, r) =>
            {
                var properties = new EventVariant[29];
                Array.Fill(properties, new EventVariant.Null());
                var first = r.Property == (uint)EventDefinitionKind.Levels ? 13 : 17;
                properties[first] = new EventVariant.StringArray(["win:Error", "Custom"]);
                properties[14] = new EventVariant.UInt32Array([2, 16]);
                properties[15] = new EventVariant.UInt32Array([50, uint.MaxValue]);
                return (properties, 0u);
            })
            .Serve(WindowsEventService.RenderMessage, (_, r) => Render(r))
            .Serve(WindowsEventService.RenderDefaultMessage, (_, r) => Render(r));

        public RpcService Service { get; }

        /// <summary>The events left in each query.</summary>
        public Dictionary<Guid, Queue<ulong>> Handles { get; } = [];

        public int Reads { get; private set; }

        /// <summary>The logs cleared and exported.</summary>
        public List<string> Changes { get; } = [];

        public List<RenderMessageRequest> Renders { get; } = [];

        public bool WantsMore { get; set; }

        private static byte[] Event(ulong number)
        {
            byte[] type = [0x05, 1, 3, 0, .. Utf16($"{number:000}")];
            byte[] id = [1, 0, 0, 0, 0, .. Name("EventRecordID"), 2, .. type, 4];
            byte[] system = [1, 0, 0, 0, 0, .. Name("System"), 2, .. id, 4];
            return Record([0x0F, 1, 1, 0, 1, 0, 0, 0, 0, .. Name("Event"), 2, .. system, 4, 0], 0, [], [number]);
        }

        private (EventErrorInfo Info, uint Error) Change(
            ContextHandle control, string? path, string? backupPath, string change)
        {
            if (!Handles.ContainsKey(control.Uuid))
            {
                return (new EventErrorInfo(), 6);
            }

            if (path == "Missing")
            {
                return (new EventErrorInfo { Error = 1 }, WindowsEventError.ChannelNotFound);
            }

            if (backupPath is not null && Changes.Exists(c => c.Contains(backupPath, StringComparison.Ordinal)))
            {
                return (new EventErrorInfo { Error = WindowsEventError.FileExists }, 0);
            }

            Changes.Add(change);
            return (new EventErrorInfo(), 0);
        }

        private ContextHandle NewHandle()
        {
            var handle = new ContextHandle(0, new Guid(_nextHandle++, 0, 0, new byte[8]));
            Handles.Add(handle.Uuid, []);
            return handle;
        }

        private (ContextHandle, ContextHandle, uint, QueriedChannel[]?, EventErrorInfo, uint) Open(
            string? path, string query, bool isReversed, uint flags)
        {
            if (query == "[" || flags is 0 or > 0x201)
            {
                return (default, default, 0, null, new EventErrorInfo { Error = 1 }, WindowsEventError.InvalidQuery);
            }

            var handle = NewHandle();
            foreach (var i in Enumerable.Range(0, Count))
            {
                Handles[handle.Uuid].Enqueue((ulong)(isReversed ? Count - 1 - i : i));
            }

            return (handle, NewHandle(), 1, [new QueriedChannel { Name = path }], new EventErrorInfo(), 0);
        }

        private (uint, uint[]?, uint[]?, uint, byte[]?, uint) Next(ContextHandle handle, uint count, uint error)
        {
            Reads++;
            var records = new List<byte[]>();
            while (records.Count < count && Handles[handle.Uuid].TryDequeue(out var number))
            {
                records.Add(Event(number));
            }

            var offsets = records.Select((_, i) => (uint)records.Take(i).Sum(r => r.Length));
            byte[] buffer = [.. records.SelectMany(r => r)];
            return records.Count == 0
                ? (0, null, null, 0, null, error)
                : ((uint)records.Count, [.. offsets], [.. records.Select(r => (uint)r.Length)], (uint)buffer.Length, buffer, 0);
        }

        private (uint, uint, byte[]?, EventErrorInfo, uint) Render(RenderMessageRequest request)
        {
            // The client reuses its request.
            Renders.Add(request);
            var text = request.Kind == (uint)EventMessageKind.Id
                ? $"message {request.MessageId}"
                : string.Concat(Enumerable.Repeat("long ", 1000));
            var message = Utf16(text + "\0");
            var needed = WantsMore ? request.MaximumSize + 1 : (uint)message.Length;
            return needed > request.MaximumSize
                ? (0, needed, null, new EventErrorInfo(), WindowsEventError.InsufficientBuffer)
                : ((uint)message.Length, needed, message, new EventErrorInfo(), 0);
        }
    }
}
