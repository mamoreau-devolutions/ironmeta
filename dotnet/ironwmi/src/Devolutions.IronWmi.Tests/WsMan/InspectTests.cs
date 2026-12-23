using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class InspectTests
{
    private static string Envelope(Request request) =>
        request.Envelope(new Settings("http://proxy:5985/wsman"), "uuid:42");

    // A policy reading the first of two same-named blocks would judge another request than the server runs.
    [Fact]
    public void DuplicateBlocksAreRefused()
    {
        var service = WmiRequest.WmiResourceUri("root\\cimv2", "Win32_Service");
        var get = Envelope(Request.Get(service, [("Name", "WinRM")]));
        var foreign = "<x:Action xmlns:x=\"urn:x\">http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</x:Action>";
        var smuggled = ReplaceFirst(get, "<a:Action", foreign + "<a:Action");
        Assert.Throws<WsManException>(() => RequestInfo.Parse(smuggled));
        var twoHeaders = ReplaceFirst(get, "<s:Body", "<s:Header/><s:Body");
        Assert.Throws<WsManException>(() => RequestInfo.Parse(twoHeaders));
        RequestInfo.Parse(get);
    }

    private static string ReplaceFirst(string text, string old, string replacement)
    {
        var at = text.IndexOf(old, StringComparison.Ordinal);
        return string.Concat(text.AsSpan(0, at), replacement, text.AsSpan(at + old.Length));
    }

    // WinRM runs a DMTF CIM URI as the WMI class of the same name: a class policy must see it.
    [Fact]
    public void ADmtfCimUriNamesItsClass()
    {
        var uri = $"{WmiInspect.CimResourcePrefix}Win32_Process";
        var create = RequestInfo.Parse(Envelope(WmiRequest.Invoke(uri, [], "Create", [])));
        Assert.Equal(["Win32_Process"], create.Classes());
        Assert.Equal("root/cimv2", create.Namespace);
        var other = RequestInfo.Parse(Envelope(Request.Get(uri, [("__cimnamespace", "root/StandardCimv2")])));
        Assert.Equal("root/StandardCimv2", other.Namespace);

        // Part of the namespace in the URI: the server serves Win32_Process of root/cimv2, which a class policy used not
        // to see (no class).
        var split = RequestInfo.Parse(Envelope(Request.Get(
            $"{WmiInspect.CimResourcePrefix}cimv2/Win32_Process",
            [("__cimnamespace", "root"), ("Handle", "4")])));
        Assert.Equal(["Win32_Process"], split.Classes());
        Assert.Equal("root/cimv2", split.Namespace);

        // The definition of a class names it in a selector, which a class policy used not to see.
        var schema = RequestInfo.Parse(Envelope(WmiRequest.GetClass("root\\cimv2", "Win32_Process")));
        Assert.Equal(["Win32_Process"], schema.Classes());
        Assert.Equal("root/cimv2", schema.Namespace);

        // The bare prefix names no class.
        var bare = RequestInfo.Parse(Envelope(Request.Get(WmiInspect.CimResourcePrefix)));
        Assert.Null(bare.Class);
        Assert.Empty(bare.Classes());
    }

    [Fact]
    public void Operations()
    {
        var service = WmiRequest.WmiResourceUri("root\\cimv2", "Win32_Service");
        var get = RequestInfo.Parse(Envelope(Request.Get(service, [("Name", "WinRM")])));
        Assert.Equal(new Operation(OperationKind.Get), get.Operation);
        Assert.Equal("Win32_Service", get.Class);
        Assert.Equal("root/cimv2", get.Namespace);
        Assert.Equal("WinRM", get.Selector("name"));
        Assert.Equal("uuid:42", get.MessageId);
        Assert.Equal("http://proxy:5985/wsman", get.To);
        Assert.True(get.Operation.IsReadOnly);

        var process = WmiRequest.WmiResourceUri("root\\cimv2", "Win32_Process");
        var invoke = RequestInfo.Parse(Envelope(WmiRequest.Invoke(
            process,
            [],
            "Create",
            [("CommandLine", Value.Text("notepad.exe"))])));
        Assert.Equal(Operation.Invoke("Create"), invoke.Operation);
        Assert.Equal([("CommandLine", "notepad.exe")], invoke.Arguments);
        Assert.Equal(["Win32_Process"], invoke.Classes());
        Assert.False(invoke.Operation.IsReadOnly);

        var environment = WmiRequest.WmiResourceUri("root\\cimv2", "Win32_Environment");
        var delete = RequestInfo.Parse(Envelope(Request.Delete(
            environment,
            [("Name", "X"), ("UserName", "<SYSTEM>")])));
        Assert.Equal(OperationKind.Delete, delete.Operation.Kind);
        Assert.Equal("<SYSTEM>", delete.Selector("UserName"));

        var subscribe = RequestInfo.Parse(Envelope(WmiRequest.SubscribeWql(
            "root\\cimv2",
            "SELECT * FROM __InstanceCreationEvent WITHIN 1")));
        Assert.Equal(OperationKind.Subscribe, subscribe.Operation.Kind);
        Assert.Equal(["__InstanceCreationEvent"], subscribe.Classes());
        Assert.Equal("SELECT * FROM __InstanceCreationEvent WITHIN 1", subscribe.Query());

        var identify = RequestInfo.Parse(Request.IdentifyEnvelope());
        Assert.Equal(OperationKind.Identify, identify.Operation.Kind);

        // A method of another resource, or with a `/`, is not a call of this class's method.
        var foreign = Request.Get(process);
        foreign.Action = $"{process}/Create/More";
        Assert.Equal(OperationKind.Other, RequestInfo.Parse(Envelope(foreign)).Operation.Kind);
        foreign.Action = "http://other/Create";
        Assert.Equal(OperationKind.Other, RequestInfo.Parse(Envelope(foreign)).Operation.Kind);
        foreign.Action = $"{process}/";
        Assert.Equal(OperationKind.Other, RequestInfo.Parse(Envelope(foreign)).Operation.Kind);
        foreign.Action = Actions.Renew;
        Assert.Equal(OperationKind.Other, RequestInfo.Parse(Envelope(foreign)).Operation.Kind);
    }

    /// <summary>The options of a request, and the WMI context Windows makes of them.</summary>
    [Fact]
    public void OptionsAndContext()
    {
        var settings = new Settings("http://proxy:5985/wsman")
        {
            Options =
            [
                WmiOption.Int("__ProviderArchitecture", 32),
                WsOption.Typed("wmiarray:Tags", "a", "xs:string"),
                WsOption.Typed("wmiarray:Tags", "b", "xs:string"),
            ],
        };
        var process = WmiRequest.WmiResourceUri("root\\cimv2", "Win32_Process");
        var invoke = WmiRequest.Invoke(process, [], "Create", []);
        var info = RequestInfo.Parse(invoke.Envelope(settings, "uuid:1"));
        Assert.Equal(("msftwinrm:UsePreciseArrays", "true"), info.Options[0]);
        Assert.Equal(4, info.Options.Count);
        Assert.Equal([("__ProviderArchitecture", "32"), ("Tags", "a,b")], info.WmiContext());
        var get = RequestInfo.Parse(Envelope(Request.Get(process)));
        Assert.True(get.Options.Count == 0 && get.WmiContext().Count == 0);

        // A later wmi: option replaces an earlier one, and moves to the end.
        Assert.Equal(
            [("B", "2"), ("A", "3")],
            WmiInspect.WmiContext([("wmi:A", "1"), ("wmi:B", "2"), ("other", "x"), ("wmi:A", "3")]));
    }

    [Fact]
    public void AssociationFilters()
    {
        var obj = Reference.New("root\\cimv2", "Win32_Service", [("Name", "Winmgmt")]);
        var filter = new AssociationFilter { AssociationClass = "Win32_DependentService", Role = "Dependent" };
        var request = WmiRequest.EnumerateAssociated("root\\cimv2", obj, AssociationKind.Associators, filter, 10);
        var info = RequestInfo.Parse(Envelope(request));
        Assert.Equal(["Win32_Service", "Win32_DependentService"], info.Classes());
        var association = Assert.IsType<RequestFilter.Association>(info.Filter);
        Assert.Equal(AssociationKind.Associators, association.Kind);
        Assert.Equal(obj.ToPath(), association.Object.ToPath());
        Assert.Equal(filter, association.Filter);

        var references = WmiRequest.EnumerateAssociated(
            "root\\cimv2",
            obj,
            AssociationKind.References,
            new AssociationFilter { ResultClass = "Win32_DependentService" },
            10);
        var read = Assert.IsType<RequestFilter.Association>(RequestInfo.Parse(Envelope(references)).Filter);
        Assert.Equal(AssociationKind.References, read.Kind);
        Assert.Equal("Win32_DependentService", read.Filter.ResultClass);

        var padded = Envelope(WmiRequest.EnumerateWql("root/cimv2", "SELECT * FROM A", 1))
            .Replace(WmiRequest.WqlDialect, WmiRequest.WqlDialect + " ", StringComparison.Ordinal);
        Assert.Equal("SELECT * FROM A", RequestInfo.Parse(padded).Query());
        var otherDialect = Request.Enumerate(WmiRequest.WmiResourceUri("root/cimv2", "*"), 1);
        otherDialect.Body = "<n:Enumerate><w:Filter Dialect=\"urn:x\">a<b>c</b></w:Filter></n:Enumerate>";
        Assert.Equal(new RequestFilter.Other("urn:x", "ac"), RequestInfo.Parse(Envelope(otherDialect)).Filter);
    }

    [Fact]
    public void RefusalsAndRewrites()
    {
        var fault = Assert.Throws<WsManFaultException>(
            () => Response.Body(Inspect.FaultEnvelope("uuid:42", Inspect.AccessDenied("not allowed <here>")))).Fault;
        Assert.Equal("w:AccessDenied", fault.Subcode);
        Assert.Equal("not allowed <here>", fault.Reason);
        Assert.Equal(5U, fault.WsManCode);

        var original = Envelope(WmiRequest.EnumerateWql("root\\cimv2", "SELECT * FROM Win32_Process", 5));
        string[] filter = ["Body", "Enumerate", "Filter"];
        var rewritten = Inspect.ReplaceText(original, filter, "SELECT Name FROM Win32_Process WHERE Handle = '4'")!;
        var info = RequestInfo.Parse(rewritten);
        Assert.Equal("SELECT Name FROM Win32_Process WHERE Handle = '4'", info.Query());
        var moved = Inspect.ReplaceText(rewritten, ["Header", "To"], "http://server:5985/wsman")!;
        Assert.Equal("http://server:5985/wsman", RequestInfo.Parse(moved).To);
        Assert.Null(Inspect.ReplaceText(original, ["Header"], "x"));
        Assert.Null(Inspect.ReplaceText(original, ["Header", "NoSuchElement"], "x"));
        var empty = Inspect.ReplaceText("<a><b:OptimizeEnumeration/></a>", ["OptimizeEnumeration"], "1");
        Assert.Equal("<a><b:OptimizeEnumeration>1</b:OptimizeEnumeration></a>", empty);

        // A decoy in a comment, in CDATA or in a second Header is not what gets rewritten.
        var decoy = "<s:E><!-- <s:Header><a:To>decoy</a:To></s:Header> --><s:Header><x/><a:To><![CDATA[<a:To>]]>real</a:To></s:Header><s:Header><a:To>second</a:To></s:Header><s:Body/></s:E>";
        rewritten = Inspect.ReplaceText(decoy, ["Header", "To"], "new")!;
        Assert.Equal(
            "<s:E><!-- <s:Header><a:To>decoy</a:To></s:Header> --><s:Header><x/><a:To>new</a:To></s:Header><s:Header><a:To>second</a:To></s:Header><s:Body/></s:E>",
            rewritten);

        // Two Headers: refused, as a server could read the other one.
        Assert.Throws<WsManException>(() => RequestInfo.Parse(rewritten));

        // Only in a later Header: parse reads the first one, which has none.
        Assert.Null(Inspect.ReplaceText("<E><Header/><Header><To>x</To></Header></E>", ["Header", "To"], "y"));
        Assert.Null(Inspect.ReplaceText("<E><Header><Y/></Header><Header><To>x</To></Header></E>", ["Header", "To"], "y"));
    }

    [Fact]
    public void FaultEnvelopeBytesMatchRust()
    {
        var envelope = Inspect.FaultEnvelope("uuid:42", Inspect.AccessDenied("no"));
        Assert.Equal(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\">"
            + "<s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action><a:MessageID>uuid:"
            + MessageNumber("uuid:42")
            + "</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>uuid:42</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value>"
            + "<s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang=\"en-US\">no</s:Text></s:Reason>"
            + "<s:Detail><f:WSManFault xmlns:f=\"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault\" Code=\"5\"><f:Message>no</f:Message></f:WSManFault></s:Detail>"
            + "</s:Fault></s:Body></s:Envelope>",
            envelope);
        Assert.DoesNotContain("Detail", Inspect.FaultEnvelope("uuid:1", new Fault { Code = "s:Receiver", Reason = "r" }), StringComparison.Ordinal);
    }

    /// <summary>FNV-1a 64 of the UTF-8 bytes, laid out as a GUID, as Rust does.</summary>
    private static string MessageNumber(string relatesTo)
    {
        var hash = 0xcbf29ce484222325UL;
        foreach (var b in System.Text.Encoding.UTF8.GetBytes(relatesTo))
        {
            hash = unchecked((hash ^ b) * 0x100000001b3UL);
        }

        var full = hash.ToString("X16", System.Globalization.CultureInfo.InvariantCulture);
        var low48 = (hash & 0xffffffffffffUL).ToString("X12", System.Globalization.CultureInfo.InvariantCulture);
        return $"{full[..8]}-{full[8..12]}-{full[12..16]}-{full[..4]}-{low48}";
    }

    [Fact]
    public void ReplaceTextRefusesMalformedDocuments()
    {
        Assert.Null(Inspect.ReplaceText("<a><b>x</c></a>", ["b"], "y"));
        Assert.Null(Inspect.ReplaceText("<a><b>x &amp</b></a>", ["b"], "y"));
        Assert.Null(Inspect.ReplaceText("<a><b>x", ["b"], "y"));
        Assert.Null(Inspect.ReplaceText("<!DOCTYPE a><a><b>x</b></a>", ["b"], "y"));
        Assert.Null(Inspect.ReplaceText("<a/>", ["a"], "y"));
        Assert.Null(Inspect.ReplaceText("<a><b>x</b></a>", [], "y"));
        Assert.Null(Inspect.ReplaceText("<a><b/></a>", ["b", "c"], "y"));
        Assert.Equal("<a><b c=\">\">y&lt;</b></a>", Inspect.ReplaceText("<a><b c=\">\">x</b></a>", ["b"], "y<"));
        Assert.Equal("<a><b>&amp;</b></a>", Inspect.ReplaceText("<a><b>x</b ></a>", ["b"], "&")?.Replace("</b >", "</b>", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("<s:Envelope><s:Body/></s:Envelope>")]
    [InlineData("<s:Envelope><s:Header/></s:Envelope>")]
    [InlineData("<s:Envelope><s:Header><a:To>1</a:To><a:To>2</a:To></s:Header><s:Body/></s:Envelope>")]
    [InlineData("<s:Envelope><s:Header/><s:Body/><s:Body/></s:Envelope>")]
    public void MalformedRequestsAreRefused(string envelope)
    {
        Assert.Throws<WsManException>(() => RequestInfo.Parse(envelope));
    }
}
