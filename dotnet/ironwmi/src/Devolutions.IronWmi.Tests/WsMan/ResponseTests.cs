using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class ResponseTests
{
    private const string Envelope =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"a\" xmlns:w=\"w\" xmlns:n=\"n\"><s:Header/><s:Body>";

    [Fact]
    public void ItemsWithReferences()
    {
        var page = EnumerationPage.Decode(
            Envelope
            + "<n:EnumerateResponse><w:Items><w:Item><p:Win32_DependentService xmlns:p=\"p\"><p:TypeOfDependency xsi:nil=\"true\"/></p:Win32_DependentService><a:EndpointReference><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_DependentService</w:ResourceURI><w:SelectorSet><w:Selector Name=\"Antecedent\"><a:EndpointReference><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI><w:SelectorSet><w:Selector Name=\"Name\">RpcSs</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference></w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference></w:Item><w:Item><a:EndpointReference><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/Win32_OperatingSystem</w:ResourceURI></a:ReferenceParameters></a:EndpointReference></w:Item></w:Items><w:EndOfSequence/></n:EnumerateResponse></s:Body></s:Envelope>");

        // The item with only a reference is an instance without properties.
        Assert.Equal(2, page.Items.Count);
        Assert.Equal("Win32_OperatingSystem", page.Items[1].ClassName);
        Assert.True(page.Items[1].Properties.Count == 0 && page.Items[1].Reference is not null);
        var item = page.Items[0];
        Assert.Equal("Win32_DependentService", item.ClassName);
        Assert.Equal(
            "Win32_DependentService.Antecedent=\"Win32_Service.Name=\\\"RpcSs\\\"\"",
            item.Reference!.ToPath());
        var singleton = Reference.New("root\\cimv2", "Win32_OperatingSystem");
        Assert.Equal("Win32_OperatingSystem=@", singleton.ToPath());
    }

    [Fact]
    public void BareReferencesAreItems()
    {
        var page = EnumerationPage.Decode(
            Envelope
            + "<n:PullResponse><n:EnumerationContext>uuid:C2</n:EnumerationContext><n:Items><a:EndpointReference><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/Win32_Service</w:ResourceURI><w:SelectorSet><w:Selector Name=\"Name\">a</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference><a:EndpointReference><a:Address>no parameters</a:Address></a:EndpointReference><w:Item/></n:Items></n:PullResponse></s:Body></s:Envelope>");
        Assert.Single(page.Items);
        Assert.Equal("Win32_Service", page.Items[0].ClassName);
        Assert.Equal("Win32_Service.Name=\"a\"", page.Items[0].Reference!.ToPath());
        Assert.Equal("uuid:C2", page.Context);
    }

    [Fact]
    public void Identify()
    {
        var identity = Identity.Decode(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsmid=\"http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd\"><s:Header/><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 0.0.0 SP: 0.0 Stack: 3.0</wsmid:ProductVersion><wsmid:SecurityProfiles><wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/http/spnego-kerberos</wsmid:SecurityProfileName></wsmid:SecurityProfiles></wsmid:IdentifyResponse></s:Body></s:Envelope>");
        Assert.Equal("Microsoft Corporation", identity.ProductVendor);
        Assert.Equal("OS: 0.0.0 SP: 0.0 Stack: 3.0", identity.ProductVersion);
        Assert.Equal(["http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"], identity.ProtocolVersions);
        Assert.Single(identity.SecurityProfiles);
        Assert.Throws<WsManException>(() => Identity.Decode(Request.IdentifyEnvelope()));
    }

    // A server answering every Pull with a context and no items used to keep the clients pulling forever.
    [Fact]
    public void EmptyPagesInARowEndTheEnumeration()
    {
        var empty = new EnumerationPage { Context = "uuid:1" };
        uint streak = 0;
        for (var i = 0; i < EnumerationPage.MaxEmptyPages; i++)
        {
            empty.CheckProgress(ref streak);
        }

        Assert.Throws<WsManException>(() => empty.CheckProgress(ref streak));

        // Items, or the end, start the count again.
        streak = EnumerationPage.MaxEmptyPages;
        var full = new EnumerationPage { Items = [Instance.New("C", "")], Context = "uuid:1" };
        full.CheckProgress(ref streak);
        Assert.Equal(0U, streak);
        streak = EnumerationPage.MaxEmptyPages;
        new EnumerationPage().CheckProgress(ref streak);
        Assert.Equal(0U, streak);
    }

    [Fact]
    public void EnumerationPages()
    {
        var page = EnumerationPage.Decode(
            Envelope
            + "<n:EnumerateResponse><n:EnumerationContext>uuid:C1</n:EnumerationContext><w:Items><p:Win32_OperatingSystem xmlns:p=\"u\"><p:Caption>Windows</p:Caption></p:Win32_OperatingSystem></w:Items></n:EnumerateResponse></s:Body></s:Envelope>");
        Assert.Equal("uuid:C1", page.Context);
        Assert.Equal("Windows", page.Items[0].Text("Caption"));

        page = EnumerationPage.Decode(
            Envelope
            + "<n:PullResponse><n:Items><w:XmlFragment><Name>a</Name></w:XmlFragment></n:Items><n:EndOfSequence/></n:PullResponse></s:Body></s:Envelope>");
        Assert.Null(page.Context);
        Assert.Null(page.Items[0].ClassName);
        Assert.Equal("a", page.Items[0].Text("Name"));

        Assert.Throws<WsManException>(() => EnumerationPage.Decode(Envelope + "<n:Other/></s:Body></s:Envelope>"));
    }

    [Fact]
    public void Subscriptions()
    {
        var subscription = Subscription.Decode(
            Envelope
            + "<e:SubscribeResponse xmlns:e=\"e\"><e:SubscriptionManager><a:Address>http://h:5985/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*</w:ResourceURI><e:Identifier>uuid:S1</e:Identifier></a:ReferenceParameters></e:SubscriptionManager><e:Expires>PT600S</e:Expires><n:EnumerationContext>uuid:C9</n:EnumerationContext></e:SubscribeResponse></s:Body></s:Envelope>");
        Assert.Equal("uuid:C9", subscription.Context);
        Assert.Equal("uuid:S1", subscription.Manager.Identifier);
        Assert.Equal(600_000UL, subscription.ExpiresMs);
        Assert.Equal("http://h:5985/wsman", subscription.Manager.Address);
        var request = Request.Unsubscribe(subscription.Manager);
        var envelope = Xml.Parse(request.Envelope(new Settings("http://h:5985/wsman"), "uuid:1"));
        Assert.Equal("uuid:S1", envelope.Path("Header", "Identifier")!.Text);

        var timedOut = Envelope
            + "<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text>timed out</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>";
        var page = WmiResponse.Events(timedOut, "uuid:C9");
        Assert.Empty(page.Items);
        Assert.Equal("uuid:C9", page.Context);

        var renewed = Envelope + "<e:RenewResponse xmlns:e=\"e\"><e:Expires>PT30S</e:Expires></e:RenewResponse></s:Body></s:Envelope>";
        Assert.Equal(30_000UL, Response.Renewed(renewed));
        Assert.Throws<WsManException>(() => Response.Renewed(Envelope + "</s:Body></s:Envelope>"));
    }

    [Fact]
    public void Faults()
    {
        var doc = Envelope
            + "<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:InvalidSelectors</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang=\"en-US\">The selectors are invalid.</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f=\"f\" Code=\"2150858843\" Machine=\"m\"><f:Message><f:ProviderFault>Not found </f:ProviderFault></f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>";
        var e = Assert.Throws<WsManFaultException>(() => Response.Body(doc));
        Assert.IsAssignableFrom<WireFormatException>(e);
        Assert.Equal(WsManErrorKind.Fault, e.Kind);
        var fault = e.Fault;
        Assert.Equal("s:Sender", fault.Code);
        Assert.Equal("w:InvalidSelectors", fault.Subcode);
        Assert.Equal(2_150_858_843U, fault.WsManCode);
        Assert.Equal("Not found", fault.Message);
        Assert.Equal(
            "s:Sender (w:InvalidSelectors): The selectors are invalid. [0x8033805B]: Not found",
            fault.ToString());

        // Hexadecimal codes, and the message of a WMI error.
        var wmi = Envelope
            + "<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>x</s:Text></s:Reason><s:Detail><f:WSManFault Code=\"0x80041002\"/><p:MSFT_WmiError><p:Message> Not found </p:Message></p:MSFT_WmiError></s:Detail></s:Fault></s:Body></s:Envelope>";
        fault = Assert.Throws<WsManFaultException>(() => WmiResponse.Instance(wmi)).Fault;
        Assert.Equal(0x80041002U, fault.WsManCode);
        Assert.Equal("Not found", fault.Message);
        Assert.Null(fault.Subcode);

        var bad = Envelope
            + "<s:Fault><s:Detail><f:WSManFault Code=\"-1\"/></s:Detail></s:Fault></s:Body></s:Envelope>";
        fault = Assert.Throws<WsManFaultException>(() => Response.Body(bad)).Fault;
        Assert.Null(fault.WsManCode);
        Assert.Equal("", fault.Code);
    }

    [Fact]
    public void InstancesAndOutputs()
    {
        var get = Envelope + "<p:Win32_Service xmlns:p=\"u\"><p:Name>WinRM</p:Name></p:Win32_Service></s:Body></s:Envelope>";
        Assert.Equal("WinRM", WmiResponse.Instance(get).Text("name"));
        var output = Envelope + "<p:Create_OUTPUT xmlns:p=\"u\"><p:ReturnValue>0</p:ReturnValue></p:Create_OUTPUT></s:Body></s:Envelope>";
        Assert.Equal("0", WmiResponse.MethodOutput(output).Text("ReturnValue"));
        Assert.Throws<WsManException>(() => WmiResponse.Instance(Envelope + "</s:Body></s:Envelope>"));
        var created = Envelope
            + "<t:ResourceCreated><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/C</w:ResourceURI><w:SelectorSet><w:Selector Name=\"K\">1</w:Selector></w:SelectorSet></a:ReferenceParameters></t:ResourceCreated></s:Body></s:Envelope>";
        Assert.Equal("C.K=\"1\"", WmiResponse.Created(created).ToPath());
        Assert.Throws<WsManException>(() => WmiResponse.Created(Envelope + "</s:Body></s:Envelope>"));
    }

    [Theory]
    [InlineData("<a/>")]
    [InlineData("<s:Envelope><s:Header/></s:Envelope>")]
    [InlineData("<s:Envelope><s:Body>")]
    [InlineData("<!DOCTYPE s:Envelope><s:Envelope><s:Body/></s:Envelope>")]
    public void MalformedResponsesAreRefused(string document)
    {
        Assert.ThrowsAny<WireFormatException>(() => Response.Body(document));
        Assert.ThrowsAny<WireFormatException>(() => EnumerationPage.Decode(document));
        Assert.ThrowsAny<WireFormatException>(() => Subscription.Decode(document));
    }
}
