using System.Diagnostics;
using System.Text;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

public class WmiResponderTests
{
    private const string Ns = "root\\cimv2";

    private static readonly string ProcessUri = WmiRequest.WmiResourceUri(Ns, "Win32_Process");

    private readonly Repository _repository = new();
    private readonly WmiResponder _responder;

    public WmiResponderTests()
    {
        foreach (var (name, handle) in new[] { ("System", "4"), ("cmd.exe", "100"), ("notepad.exe", "200") })
        {
            _repository.Add(Ns, Instance.New("Win32_Process", "").With("Name", Value.Text(name)).With("Handle", Value.Text(handle)));
        }

        _responder = new WmiResponder(_repository);
    }

    private Task<string> SendAsync(Request request, uint? maxEnvelopeSize = null)
    {
        var settings = new Settings("http://localhost:5985/wsman");
        settings.MaxEnvelopeSize = maxEnvelopeSize ?? settings.MaxEnvelopeSize;
        return _responder.RespondAsync(request.Envelope(settings, "uuid:1"));
    }

    private async Task<EnumerationPage> QueryAsync(string wql, uint max = 10) =>
        EnumerationPage.Decode(await SendAsync(WmiRequest.EnumerateWql(Ns, wql, max)));

    private async Task<Fault> FaultAsync(Request request)
    {
        var response = await SendAsync(request);
        Assert.Contains("<a:RelatesTo>uuid:1</a:RelatesTo>", response, StringComparison.Ordinal);
        return Assert.Throws<WsManFaultException>(() => Response.Body(response)).Fault;
    }

    [Fact]
    public void ADmtfUriIsTheWmiClass()
    {
        var request = new Request($"{WmiInspect.CimResourcePrefix}Win32_Process", Actions.Get)
        {
            Selectors = [("__cimnamespace", "root/StandardCimv2"), ("Handle", "4")],
        };
        var settings = new Settings("http://localhost:5985/wsman");
        var message = WmiMessage.Parse(request.Envelope(settings, "uuid:1"));
        Assert.Equal(WmiRequest.WmiResourceUri("root/StandardCimv2", "Win32_Process"), message.ResourceUri);
        Assert.Equal([("Handle", "4")], message.Selectors);
        request.Selectors.RemoveAt(0);
        Assert.Equal(ProcessUri, WmiMessage.Parse(request.Envelope(settings, "uuid:1")).ResourceUri);
        var get = Request.Get(ProcessUri, [("__cimnamespace", "root/cimv2"), ("Handle", "4")]);
        Assert.Equal([("Handle", "4")], WmiMessage.Parse(get.Envelope(settings, "uuid:1")).Selectors);
        var query = new Request("http://schemas.dmtf.org/wbem/wscim/1/*", Actions.Enumerate)
        {
            Selectors = [("__cimnamespace", "root/default")],
        };
        Assert.Equal(
            WmiRequest.WmiResourceUri("root/default", "*"),
            WmiMessage.Parse(query.Envelope(settings, "uuid:1")).ResourceUri);
    }

    /// <summary>As Windows Server 2025 answers.</summary>
    [Theory]
    [InlineData("root/cimv2", "Win32_Nope", 5)]
    [InlineData("root/nope", "Win32_Nope", 3)]
    [InlineData("root/nope", "Win32_Process", 3)]
    public async Task ClassesAndNamespacesThatDoNotExist(string ns, string className, uint status)
    {
        var uri = WmiRequest.WmiResourceUri(ns, className);
        (uint, string, string?) unreachable = (status, "HRESULT 0x80338000", "a:DestinationUnreachable");
        foreach (var request in new[]
        {
            Request.Get(uri, [("Handle", "4")]),
            Request.Delete(uri, [("Handle", "4")]),
            Request.Enumerate(uri, 10),
            WmiRequest.Invoke(uri, [], "Create", []),
        })
        {
            Assert.Equal(unreachable, await ErrorAsync(request));
        }

        foreach (var wql in new[] { $"SELECT * FROM {className}", $"ASSOCIATORS OF {{{className}.Handle='4'}}" })
        {
            Assert.Equal(
                status == 5 ? (5, "HRESULT 0x8033801a", "n:CannotProcessFilter") : unreachable,
                await ErrorAsync(WmiRequest.EnumerateWql(ns, wql, 10)));
        }

        Assert.Equal(
            status == 5 ? (5, "HRESULT 0x80041010", "w:InternalError") : unreachable,
            await ErrorAsync(WmiRequest.GetClass(ns, className)));

        async Task<(uint, string, string?)> ErrorAsync(Request request)
        {
            var fault = await FaultAsync(request);
            return (fault.CimError!.Status, fault.CimError.MessageId, fault.Subcode);
        }
    }

    [Fact]
    public async Task NamespacesAreInstances()
    {
        _repository.Add("root/cimv2/security", Instance.New("Win32_Tpm", ""));
        _repository.Add("ROOT", Instance.New("__NAMESPACE", "").With("Name", Value.Text("CIMV2")));
        _repository.Add("root", Instance.New("__NAMESPACE", "").With("Name", Value.Text("empty")));
        _repository.OnMethod("root/default", "StdRegProv", "EnumKey", _ => []);
        Assert.Equal(["CIMV2", "empty", "default"], await NamesAsync("root", "SELECT * FROM __NAMESPACE"));
        Assert.Equal(["default"], await NamesAsync("root", "SELECT Name FROM __Namespace WHERE Name LIKE 'd%'"));
        Assert.Equal(["security"], await NamesAsync(Ns, "SELECT Name FROM __NAMESPACE"));
        Assert.Empty(await NamesAsync("root/empty", "SELECT Name FROM __NAMESPACE"));
        var uri = WmiRequest.WmiResourceUri(Ns, "__NAMESPACE");
        Assert.Contains("security", await SendAsync(Request.Get(uri, [("Name", "security")])), StringComparison.Ordinal);

        async Task<IEnumerable<string?>> NamesAsync(string ns, string wql) =>
            EnumerationPage.Decode(await SendAsync(WmiRequest.EnumerateWql(ns, wql, 10))).Items.Select(i => i.Text("Name"));
    }

    [Fact]
    public async Task OpenEnumerationsAndSubscriptionsAreBounded()
    {
        var enumerate = WmiRequest.EnumerateWql(Ns, "SELECT * FROM Win32_Process", 1);
        var subscribe = WmiRequest.SubscribeWql(Ns, "SELECT * FROM Event");
        for (var i = 0; i < WmiResponder.MaxOpenOperations; i++)
        {
            Response.Body(await SendAsync(enumerate));
            Response.Body(await SendAsync(subscribe));
        }

        Assert.Equal("w:QuotaLimit", (await FaultAsync(enumerate)).Subcode);
        Assert.Equal("w:QuotaLimit", (await FaultAsync(subscribe)).Subcode);
        Assert.Equal(WmiResponder.MaxOpenOperations, _responder.OpenEnumerations);
        Assert.Equal(WmiResponder.MaxOpenOperations, _responder.OpenSubscriptions);
    }

    [Fact]
    public async Task ADeleteWithoutSelectorsIsRefused()
    {
        Assert.Equal("w:InvalidSelectors", (await FaultAsync(Request.Delete(ProcessUri))).Subcode);
        Assert.Equal(3, (await QueryAsync("SELECT * FROM Win32_Process")).Items.Count);
    }

    [Fact]
    public async Task APullWaitsForEventsUpToItsMaxTime()
    {
        var subscription = Subscription.Decode(await SendAsync(WmiRequest.SubscribeWql(Ns, "SELECT * FROM Event")));
        var uri = WmiRequest.WmiResourceUri(Ns, "Event");
        var elapsed = Stopwatch.StartNew();
        var fault = await FaultAsync(Request.PullEvents(uri, subscription.Context, 10, 300));
        Assert.Equal("w:TimedOut", fault.Subcode);
        Assert.True(elapsed.ElapsedMilliseconds >= 250, $"{elapsed.Elapsed}");

        // An event raised meanwhile; the first one is for others.
        var pull = SendAsync(Request.PullEvents(uri, subscription.Context, 10, 100_000));
        await Task.Delay(50);
        Assert.False(pull.IsCompleted);
        _repository.RaiseEvent(Ns, Instance.New("Other", ""));
        _repository.RaiseEvent(Ns, Instance.New("Event", "").With("N", Value.Text("1")));
        Assert.Equal("1", Assert.Single(EnumerationPage.Decode(await pull.WaitAsync(TimeSpan.FromSeconds(60))).Items).Text("N"));

        // A client that goes away.
        using var cancellation = new CancellationTokenSource(50);
        var envelope = Request.PullEvents(uri, subscription.Context, 10, 100_000)
            .Envelope(new Settings("http://localhost:5985/wsman"), "uuid:1");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _responder.RespondAsync(envelope, cancellation.Token));
    }

    [Fact]
    public async Task PagesFitInTheMaxEnvelopeSize()
    {
        for (var i = 0; i < 20; i++)
        {
            // Two octets a character.
            _repository.Add(Ns, Instance.New("Big", "").With("N", Value.Text($"{i}")).With("Data", Value.Text(new string('\u00e9', 1000))));
        }

        var uri = WmiRequest.WmiResourceUri(Ns, "Big");
        var response = await SendAsync(WmiRequest.EnumerateWql(Ns, "SELECT * FROM Big", 100), 8192);
        var seen = new List<string?>();
        while (true)
        {
            Assert.True(Encoding.UTF8.GetByteCount(response) <= 8192);
            var page = EnumerationPage.Decode(response);
            Assert.InRange(page.Items.Count, 1, 19);
            seen.AddRange(page.Items.Select(i => i.Text("N")));
            if (page.Context is not { } context)
            {
                break;
            }

            response = await SendAsync(Request.Pull(uri, context, 100), 8192);
        }

        Assert.Equal(Enumerable.Range(0, 20).Select(i => $"{i}"), seen);

        _repository.Add(Ns, Instance.New("Huge", "").With("Data", Value.Text(new string('x', 10_000))));
        response = await SendAsync(WmiRequest.EnumerateWql(Ns, "SELECT * FROM Huge", 100), 8192);
        Assert.Contains("w:EncodingLimit", response, StringComparison.Ordinal);
        Assert.Equal(0, _responder.OpenEnumerations);
    }

    [Fact]
    public async Task EventsFitInTheMaxEnvelopeSize()
    {
        var subscription = Subscription.Decode(await SendAsync(WmiRequest.SubscribeWql(Ns, "SELECT * FROM Event")));
        foreach (var length in new[] { 3000, 3000, 10_000, 10 })
        {
            _repository.RaiseEvent(Ns, Instance.New("Event", "").With("Data", Value.Text(new string('x', length))));
        }

        var uri = WmiRequest.WmiResourceUri(Ns, "Event");
        var lengths = new List<int[]>();
        for (var i = 0; i < 3; i++)
        {
            var response = await SendAsync(Request.PullEvents(uri, subscription.Context, 10, 0), 8192);
            lengths.Add([.. EnumerationPage.Decode(response).Items.Select(e => e.Text("Data")!.Length)]);
        }

        // One that never fits is given all the same.
        Assert.Equal([[3000, 3000], [10_000], [10]], lengths);
    }

    [Fact]
    public async Task PushDeliveryIsRefused()
    {
        var pull = WmiRequest.SubscribeWql(Ns, "SELECT * FROM __InstanceCreationEvent WITHIN 1");
        var push = WmiRequest.SubscribeWql(Ns, "SELECT * FROM __InstanceCreationEvent WITHIN 1");
        push.Body = push.Body.Replace(
            Request.PullDelivery,
            "http://schemas.xmlsoap.org/ws/2004/08/eventing/DeliveryModes/Push",
            StringComparison.Ordinal);
        Assert.NotEqual(pull.Body, push.Body);
        Assert.Equal("e:DeliveryModeRequestedUnavailable", (await FaultAsync(push)).Subcode);
        Assert.Equal(0, _responder.OpenSubscriptions);
        Response.Body(await SendAsync(pull));
    }

    [Fact]
    public async Task SelectorsNameOneInstance()
    {
        var renamed = CimXml.InstanceXml("Win32_Process", ProcessUri, [("Name", Value.Text("renamed"))]);
        Assert.Equal("w:InvalidSelectors", (await FaultAsync(Request.Put(ProcessUri, [], renamed))).Subcode);
        _repository.Add(Ns, Instance.New("Win32_Process", "").With("Name", Value.Text("cmd.exe")).With("Handle", Value.Text("300")));
        Assert.Equal("w:InvalidSelectors", (await FaultAsync(Request.Delete(ProcessUri, [("Name", "cmd.exe")]))).Subcode);
        var page = await QueryAsync("SELECT * FROM Win32_Process");
        Assert.Equal(["System", "cmd.exe", "notepad.exe", "cmd.exe"], page.Items.Select(i => i.Text("Name")));

        // An instance with these keys exists.
        _repository.SetKeys(Ns, "Win32_Process", "Handle");
        var process = CimXml.InstanceXml("Win32_Process", ProcessUri, [("Name", Value.Text("again")), ("Handle", Value.Text("4"))]);
        Assert.Equal("w:AlreadyExists", (await FaultAsync(Request.Create(ProcessUri, process))).Subcode);
        Response.Body(await SendAsync(Request.Delete(ProcessUri, [("Handle", "300")])));
    }

    [Fact]
    public async Task EnumeratePullGetInvokeDelete()
    {
        _repository.OnMethod(Ns, "Win32_Process", "Terminate", call =>
        {
            Assert.NotNull(call.Target);
            return [("ReturnValue", Value.Text("0"))];
        });
        var page = await QueryAsync("SELECT * FROM Win32_Process", 2);
        Assert.Equal(2, page.Items.Count);
        page = EnumerationPage.Decode(await SendAsync(Request.Pull(WmiRequest.WmiResourceUri(Ns, "*"), page.Context!, 2)));
        Assert.Single(page.Items);
        Assert.Null(page.Context);

        var fragment = Assert.Single((await QueryAsync("SELECT Handle FROM Win32_Process WHERE Name = 'CMD.EXE'")).Items);
        Assert.Null(fragment.ClassName);
        Assert.Equal("100", fragment.Text("Handle"));

        var got = WmiResponse.Instance(await SendAsync(Request.Get(ProcessUri, [("Handle", "200")])));
        Assert.Equal("notepad.exe", got.Text("Name"));
        var output = WmiResponse.MethodOutput(
            await SendAsync(WmiRequest.Invoke(ProcessUri, [("Handle", "200")], "Terminate", [])));
        Assert.Equal("0", output.Text("ReturnValue"));
        Response.Body(await SendAsync(Request.Delete(ProcessUri, [("Handle", "200")])));
        Assert.Equal(0x8004_1002u, (await FaultAsync(Request.Get(ProcessUri, [("Handle", "200")]))).WsManCode);
        Assert.Equal(0x8004_1055u, (await FaultAsync(WmiRequest.Invoke(ProcessUri, null, "Create", []))).WsManCode);
    }

    /// <summary>A method gets its context, and may refuse with a fault of its own.</summary>
    [Fact]
    public async Task MethodsGetTheContext()
    {
        IReadOnlyList<(string Name, string Value)> context = [];
        _repository.OnMethod(Ns, "Registry", "Read", call =>
        {
            context = call.Context;
            throw new WsManFaultException(Inspect.AccessDenied("not for you"));
        });
        var request = WmiRequest.Invoke(WmiRequest.WmiResourceUri(Ns, "Registry"), null, "read", []);
        request.Options.Add(WmiOption.Int("__ProviderArchitecture", 32));
        Assert.Equal("not for you", (await FaultAsync(request)).Reason);
        Assert.Equal([("__ProviderArchitecture", "32")], context);
    }

    /// <summary>Names that a client chooses cannot add elements to what the others get.</summary>
    [Fact]
    public async Task NamesCannotInjectXml()
    {
        var uri = WmiRequest.WmiResourceUri(Ns, "Thing a=\"\"><x");
        Assert.Equal("w:SchemaValidationError", (await FaultAsync(Request.Create(uri, "<p:Thing xmlns:p=\"x\"/>"))).Subcode);
        uri = WmiRequest.WmiResourceUri(Ns, "Thing");
        _repository.SetKeys(Ns, "Thing", "Id");
        var instance = "<p:Thing xmlns:p=\"x\"><p:Id>1</p:Id><p:Inner xsi:type=\"p:A&quot;>&lt;b/>&lt;c d=&quot;_Type\"><p:N>1</p:N></p:Inner></p:Thing>";
        Response.Body(await SendAsync(Request.Create(uri, instance)));
        var thing = WmiResponse.Instance(await SendAsync(Request.Get(uri, [("Id", "1")])));
        Assert.Equal("1", Assert.IsType<Value.InstanceValue>(thing.Get("Inner")).Instance.Text("N"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not XML")]
    [InlineData("<a/>")]
    [InlineData("<e><Header/><Body/></e>")]
    [InlineData("<e><Header><Action>x</Action></Header><Body/></e>")]
    [InlineData("<e><Header><Action>/x</Action></Header><Body/></e>")]
    [InlineData("<e><Header><Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull</Action></Header><Body/></e>")]
    [InlineData("<e><Header><Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</Action><ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/a/b</ResourceURI></Header><Body/></e>")]
    [InlineData("<e><Header><Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</Action><ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/</ResourceURI></Header><Body/></e>")]
    public async Task MalformedRequestsAreFaults(string envelope) =>
        Assert.Throws<WsManFaultException>(() => Response.Body(_responder.RespondAsync(envelope).Result));
}
