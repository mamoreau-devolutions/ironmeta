using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class RequestTests
{
    [Fact]
    public void EnvelopeIsWellFormed()
    {
        var settings = new Settings("http://server:5985/wsman");
        var request = WmiRequest.EnumerateWql("root\\cimv2", "SELECT * FROM Win32_Service WHERE Name = 'a<b'", 50);
        Assert.Equal("http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*", request.ResourceUri);
        var envelope = Xml.Parse(request.Envelope(settings, "uuid:00000000-0000-0000-0000-000000000001"));
        Assert.Equal(Actions.Enumerate, envelope.Path("Header", "Action")!.Text);
        Assert.Equal(
            "SELECT * FROM Win32_Service WHERE Name = 'a<b'",
            envelope.Path("Body", "Enumerate", "Filter")!.Text);
        Assert.Equal(WmiRequest.WqlDialect, envelope.Path("Body", "Enumerate", "Filter")!.Attribute("Dialect"));

        var get = Request.Get(WmiRequest.WmiResourceUri("root/cimv2", "Win32_Service"), [("Name", "Winmgmt")]);
        envelope = Xml.Parse(get.Envelope(settings, "uuid:1"));
        var selector = envelope.Path("Header", "SelectorSet", "Selector")!;
        Assert.Equal(("Name", "Winmgmt"), (selector.Attribute("Name"), selector.Text));
    }

    /// <summary>The bytes of the Rust encoder.</summary>
    [Fact]
    public void EnvelopeBytesMatchRust()
    {
        var get = Request.Get(WmiRequest.WmiResourceUri("root/cimv2", "Win32_Service"), [("Name", "Winmgmt")]);
        Assert.Equal(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
            + "xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\" xmlns:p=\"http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd\" "
            + "xmlns:n=\"http://schemas.xmlsoap.org/ws/2004/09/enumeration\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
            + "<s:Header><a:To>http://server:5985/wsman</a:To>"
            + "<w:ResourceURI s:mustUnderstand=\"true\">http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>"
            + "<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"
            + "<a:Action s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action>"
            + "<w:MaxEnvelopeSize s:mustUnderstand=\"true\">512000</w:MaxEnvelopeSize><a:MessageID>uuid:1</a:MessageID>"
            + "<w:Locale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/><p:DataLocale xml:lang=\"en-US\" s:mustUnderstand=\"false\"/>"
            + "<w:OperationTimeout>PT60.000S</w:OperationTimeout>"
            + "<w:SelectorSet><w:Selector Name=\"Name\">Winmgmt</w:Selector></w:SelectorSet>"
            + "</s:Header><s:Body></s:Body></s:Envelope>",
            get.Envelope(new Settings("http://server:5985/wsman"), "uuid:1"));

        var settings = new Settings("http://h/wsman") { Options = [WmiOption.Bool("Flag", true)] };
        var invoke = WmiRequest.Invoke(
            "http://r/Win32_Process",
            [("Handle", "4")],
            "Terminate",
            [("Reason", Value.Text("a&b"))]);
        var envelope = invoke.Envelope(settings, "uuid:2");
        Assert.Contains(
            "<w:OptionSet s:mustUnderstand=\"true\"><w:Option Name=\"msftwinrm:UsePreciseArrays\">true</w:Option>"
            + "<w:Option Name=\"wmi:Flag\" Type=\"xs:boolean\">true</w:Option></w:OptionSet></s:Header>"
            + "<s:Body><p:Terminate_INPUT xmlns:p=\"http://r/Win32_Process\"><p:Reason>a&amp;b</p:Reason></p:Terminate_INPUT>"
            + "</s:Body></s:Envelope>",
            envelope);
        Assert.Contains("<a:Action s:mustUnderstand=\"true\">http://r/Win32_Process/Terminate</a:Action>", envelope);
    }

    [Fact]
    public void RequestBodies()
    {
        Assert.Equal(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsmid=\"http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd\"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>",
            Request.IdentifyEnvelope());
        Assert.Equal(
            "<n:Pull><n:EnumerationContext>uuid:C&amp;1</n:EnumerationContext><n:MaxTime>PT2.050S</n:MaxTime><n:MaxElements>7</n:MaxElements></n:Pull>",
            Request.PullEvents("http://r/*", "uuid:C&1", 7, 2050).Body);
        Assert.Equal(
            "<n:Pull><n:EnumerationContext>c</n:EnumerationContext><n:MaxElements>9</n:MaxElements></n:Pull>",
            Request.Pull("http://r/X", "c", 9).Body);
        Assert.Equal(
            "<n:Release><n:EnumerationContext>c</n:EnumerationContext></n:Release>",
            Request.Release("http://r/X", "c").Body);
        Assert.Equal(
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>3</w:MaxElements></n:Enumerate>",
            Request.Enumerate("http://r/X", 3).Body);
        Assert.Equal(
            "<e:Subscribe xmlns:e=\"http://schemas.xmlsoap.org/ws/2004/08/eventing\"><e:Delivery Mode=\"http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull\"></e:Delivery><e:Expires>PT60.000S</e:Expires><w:Filter Dialect=\"http://schemas.microsoft.com/wbem/wsman/1/WQL\">SELECT * FROM __InstanceCreationEvent WITHIN 1</w:Filter></e:Subscribe>",
            WmiRequest.SubscribeWqlExpiring("root\\cimv2", "SELECT * FROM __InstanceCreationEvent WITHIN 1", 60_000).Body);
        Assert.Equal(
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process",
            WmiRequest.WmiResourceUri("\\root\\cimv2\\", "Win32_Process"));

        var schema = WmiRequest.GetClass("root\\cimv2", "Win32_Process");
        Assert.Equal(WmiRequest.CimXmlSchemaUri, schema.ResourceUri);
        Assert.Equal([("__cimnamespace", "root/cimv2"), ("ClassName", "Win32_Process")], schema.Selectors);
        Assert.Equal(2, schema.Options.Count);

        var manager = new SubscriptionManager
        {
            ResourceUri = "http://r/*",
            Selectors = [("A", "1")],
            Identifier = "uuid:S<1>",
        };
        var renew = Request.Renew(manager, 1500);
        Assert.Equal(Actions.Renew, renew.Action);
        Assert.Equal(
            "<e:Renew xmlns:e=\"http://schemas.xmlsoap.org/ws/2004/08/eventing\"><e:Expires>PT1.500S</e:Expires></e:Renew>",
            renew.Body);
        Assert.Equal(
            ["<e:Identifier xmlns:e=\"http://schemas.xmlsoap.org/ws/2004/08/eventing\">uuid:S&lt;1&gt;</e:Identifier>"],
            renew.Headers);
        Assert.Equal([("A", "1")], renew.Selectors);

        Assert.Equal("<p:C xmlns:p=\"u\"><p:A>1</p:A></p:C>", Request.Create("u", CimXml.InstanceXml("C", "u", [("A", Value.Text("1"))])).Body);
        Assert.Equal(Actions.Put, Request.Put("u", [("A", "1")], "<x/>").Action);
        Assert.Equal(Actions.Delete, Request.Delete("u", [("A", "1")]).Action);
    }

    /// <summary>The options of the settings follow the request's, which win over those of the same name.</summary>
    [Fact]
    public void SharedOptions()
    {
        var settings = new Settings("http://server:5985/wsman")
        {
            Options =
            [
                WmiOption.Int("__ProviderArchitecture", 32),
                new WsOption("msftwinrm:UsePreciseArrays", "false"),
            ],
        };
        var request = WmiRequest.Invoke(WmiRequest.WmiResourceUri("root/cimv2", "Win32_Process"), [], "Create", []);
        var envelope = Xml.Parse(request.Envelope(settings, "uuid:1"));
        var options = envelope.Path("Header", "OptionSet")!.ChildrenNamed("Option")
            .Select(o => (o.Attribute("Name"), o.Attribute("Type"), o.Text))
            .ToList();
        Assert.Equal(
            [
                ("msftwinrm:UsePreciseArrays", null, "true"),
                ("wmi:__ProviderArchitecture", "xs:int", "32"),
            ],
            options);
        var plain = Request.Get(WmiRequest.WmiResourceUri("root/cimv2", "Win32_Service"));
        Assert.DoesNotContain("OptionSet", plain.Envelope(new Settings("http://s/wsman"), "uuid:2"), StringComparison.Ordinal);
    }

    [Fact]
    public void DurationsAndEnumerateOptions()
    {
        Assert.Equal("PT1.500S", Request.Duration(1500));
        Assert.Equal(600_000UL, Request.ParseDuration("PT600S"));
        Assert.Equal(1500UL, Request.ParseDuration("PT1.5S"));
        Assert.Equal(86_400_000UL + 7_200_000 + 180_000, Request.ParseDuration("P1DT2H3M"));
        Assert.Equal(86_400_000UL, Request.ParseDuration("P1D"));
        foreach (var bad in new[] { "600", "P1Y", "PT", "PT5", "-PT1S" })
        {
            Assert.Null(Request.ParseDuration(bad));
        }

        var options = new EnumerateOptions
        {
            Optimize = false,
            Mode = EnumerationMode.References,
            Wql = "SELECT * FROM A WHERE B < 1",
            ExpiresMs = 30_000,
        };
        var body = WmiRequest.EnumerateWith(WmiRequest.WmiResourceUri("root/cimv2", "*"), options).Body;
        Assert.Equal(
            "<n:Enumerate><n:Expires>PT30.000S</n:Expires><w:EnumerationMode>EnumerateEPR</w:EnumerationMode>"
            + $"<w:Filter Dialect=\"{WmiRequest.WqlDialect}\">SELECT * FROM A WHERE B &lt; 1</w:Filter></n:Enumerate>",
            body);
        Assert.Equal(
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>32</w:MaxElements><w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode></n:Enumerate>",
            WmiRequest.EnumerateWith("u", new EnumerateOptions { Mode = EnumerationMode.ObjectsAndReferences }).Body);
    }

    [Fact]
    public void DurationEdges()
    {
        Assert.Equal(0UL, Request.ParseDuration("P"));
        Assert.Equal(500UL, Request.ParseDuration(" PT0.5S "));
        Assert.Equal(1UL, Request.ParseDuration("PT0.0005S"));
        Assert.Equal(86_400_000UL, Request.ParseDuration("P+1D"));
        Assert.Null(Request.ParseDuration("P-1D"));
        Assert.Null(Request.ParseDuration("PT.S"));
        Assert.Null(Request.ParseDuration("PT1.2.3S"));
        Assert.Null(Request.ParseDuration("P99999999999999999999D"));
        Assert.Null(Request.ParseDuration("P213503982334601DT1S"));
        Assert.Null(Request.ParseDuration("PT99999999999999999999999H1S"));
        Assert.Equal("PT0.007S", Request.Duration(7));
        Assert.Equal("PT4294967.295S", Request.Duration(uint.MaxValue));
    }
}
