using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The requests of the examples of MS-WSDS 4 and MS-WSTIM 4, and the answers, on both sides.</summary>
public class ProtocolTests
{
    private const string Id = "urn:uuid:e36457ff-d0f1-4c85-abe6-6cdf4bd511e9";
    private const string Guid = "51419d0c-cadd-4b70-9c8d-8a73fdd2d32a";
    private const string To = "net.tcp://server01.fabrikam.com:9389/ActiveDirectoryWebServices/Windows/Enumeration";

    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;
    private static readonly XNamespace Enumeration = AdwsProtocol.Enumeration;
    private static readonly string[] Synthetic = ["objectReferenceProperty", "distinguishedName"];
    private static readonly Control[] Controls =
        [new("1.2.840.113556.1.4.417", true), new("1.2.840.113556.1.4.473", false, [1, 2])];

    [Fact]
    public void AddressesOfTheServices()
    {
        Assert.Equal(To, AdwsService.Enumeration.GetAddress("server01.fabrikam.com", 9389));
        Assert.Equal(AdwsService.Enumeration, AdwsServices.OfAddress(To));
        Assert.Equal(
            "net.tcp://[fd00::1]:9389/ActiveDirectoryWebServices/Windows/Resource",
            AdwsService.Resource.GetAddress("fd00::1", 9389));
        foreach (var other in new[] { "", "net.tcp://", "net.tcp://a", To + "x", To.Replace("net.tcp", "http"), To[..^11] + "2" })
        {
            Assert.Null(AdwsServices.OfAddress(other));
        }
    }

    [Fact]
    public void AsksForASearch()
    {
        var search = new SearchRequest(
            "cc36a2a7-79a2-4d96-b1c2-31c30493b801",
            SearchScope.WholeSubtree,
            Filter.Parse("(objectclass=user)"),
            "givenName",
            "member;range=0-*");
        var message = Transfer(AdwsProtocol.Enumerate(To, Id, 389, search, new SortKey("givenName")));
        Assert.Equal((AdwsProtocol.EnumerateAction, To, Id), (message.Action, message.To, message.MessageId));
        Assert.Equal("ldap:389", message.Header("instance")?.Value);
        var request = message.Result(Enumeration + "Enumerate");
        Assert.Equal(
            ["(objectclass=user)", "cc36a2a7-79a2-4d96-b1c2-31c30493b801", "subtree"],
            request.Element(Enumeration + "Filter")!.Elements().Elements().Select(e => e.Value));
        var selection = request.Element(Ad + "Selection")!.Elements(Ad + "SelectionProperty").ToArray();
        Assert.Equal(
            ["ad:objectReferenceProperty", "ad:distinguishedName", "addata:givenName", "addata:member"],
            selection.Select(e => e.Value));
        Assert.Equal(("0", "*"), (selection[3].Attribute("RangeLow")?.Value, selection[3].Attribute("RangeHigh")?.Value));
        var sorting = request.Element(Ad + "Sorting")!.Element(Ad + "SortingProperty")!;
        Assert.Equal(("addata:givenName", "true"), (sorting.Value, sorting.Attribute("Ascending")?.Value));

        foreach (var refused in new[] { "", "cn;lang-fr", "cn or something", "member;range=a-b" })
        {
            Assert.ThrowsAny<ArgumentException>(
                () => AdwsProtocol.Enumerate(To, Id, 389, search with { Attributes = [refused] }));
        }

        Assert.Throws<ArgumentException>(
            () => AdwsProtocol.Enumerate(To, Id, 389, search with { Scope = SearchScope.SubordinateSubtree }));
        Assert.Throws<ArgumentException>(
            () => AdwsProtocol.Enumerate(To, Id, 389, search, new SortKey("cn", "1.2.3")));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdwsProtocol.Pull(To, Id, 389, "c", 0, []));
    }

    [Fact]
    public void BothSidesOfASearch()
    {
        var search = new SearchRequest("DC=a", SearchScope.SingleLevel, Filter.Parse("(cn=*)"), "member;range=5-9", "cn");
        var message = Transfer(AdwsProtocol.Enumerate(To, Id, 389, search, new SortKey("cn", ReverseOrder: true)));
        var enumerate = Assert.IsType<AdwsRequest.Enumerate>(AdwsRequest.Read(message));
        Assert.Equal(389, AdwsRequest.DirectoryPort(message));
        Assert.Equal(("DC=a", SearchScope.SingleLevel), (enumerate.Base, enumerate.Scope));
        Assert.Equal(new SortKey("cn", ReverseOrder: true), enumerate.Sort);
        Assert.False(enumerate.Selection.IsAll);
        Assert.Equal(Synthetic, enumerate.Selection.Synthetic);
        Assert.Equal(search.Attributes, enumerate.ToSearch("DC=b").Attributes);
        Assert.Equal("(cn=*)", enumerate.Filter.ToString());
        Assert.Equal("context", AdwsProtocol.ReadContext(Transfer(AdwsRequest.Enumerate.Respond(message, "context"))));

        message = Transfer(AdwsProtocol.Pull(To, Id, 3268, "context", 7, Controls));
        Assert.Equal(3268, AdwsRequest.DirectoryPort(message));
        var pull = Assert.IsType<AdwsRequest.Pull>(AdwsRequest.Read(message));
        Assert.Equal(("context", 7), (pull.Context, pull.Count));
        AssertControls(pull.Controls);
        var page = new AdwsPage([User("John"), User("Robert")]) { Context = "next", Controls = Controls };
        var response = Transfer(AdwsRequest.Pull.Respond(message, page, Syntax));
        Assert.Equal((AdwsProtocol.PullAction + "Response", Id), (response.Action, response.RelatesTo));
        var read = AdwsProtocol.ReadPage(response);
        Assert.Equal(("next", false), (read.Context, read.IsLast));
        AssertControls(read.Controls);
        Assert.Equal(2, read.Objects.Count);
        AssertSame(User("John"), read.Objects[0]);
        AssertSame(User("Robert"), read.Objects[1]);
        read = AdwsProtocol.ReadPage(
            Transfer(AdwsRequest.Pull.Respond(message, new AdwsPage([]) { IsLast = true }, Syntax)));
        Assert.True(read is { IsLast: true, Context: null, Objects.Count: 0 });

        message = Transfer(AdwsProtocol.Release(To, Id, 389, "context"));
        Assert.Equal(new AdwsRequest.Release("context"), AdwsRequest.Read(message));
        Transfer(AdwsRequest.Release.Respond(message)).Check();
    }

    [Fact]
    public void BothSidesOfAnObject()
    {
        var found = User("John") with { Controls = Controls };
        foreach (var attributes in new string[][] { [], ["cn", "member;range=1-*"] })
        {
            var message = Transfer(AdwsProtocol.Get(To, Id, 389, "", attributes, Controls));
            Assert.Equal(AdwsProtocol.RootDse, message.Header("objectReferenceProperty")?.Value);
            var get = Assert.IsType<AdwsRequest.Get>(AdwsRequest.Read(message));
            Assert.Equal("", get.Reference);
            AssertControls(get.Controls);
            Assert.Equal(attributes.Length > 0 ? attributes : null, get.Selection?.Names);
            var read = AdwsProtocol.ReadObject(Transfer(get.Respond(message, found, Syntax)));
            Assert.Equal(attributes.Length > 0 ? "" : "user", read.Class);
            AssertSame(found, read with { Class = "user" });
            AssertControls(read.Controls);
        }
    }

    [Fact]
    public void ReadsAFault()
    {
        var fault = new SoapFault("Sender", "InvalidPropertyFault", "Sorting or Selection Property is invalid.")
        {
            Detail = new XElement(
                SoapMessage.Soap + "Detail",
                new XElement(
                    Ad + "EnumerateFault",
                    new XElement(Ad + "ShortError", "InvalidPropertyValueDetail"),
                    new XElement(Ad + "InvalidProperty", "addata:Invalid_Entry"))),
        };
        var response = SoapMessage.Response(AdwsProtocol.DataFaultAction, Id);
        response.Body.Add(fault.ToElement(Ad));
        var error = Assert.Throws<AdwsFaultException>(() => AdwsProtocol.ReadContext(Transfer(response)));
        Assert.Equal(("Sender", "InvalidPropertyFault"), (error.Fault.Code, error.Fault.Subcode));
        Assert.Null(error.Fault.DirectoryError);
        Assert.Equal(
            "InvalidPropertyFault: Sorting or Selection Property is invalid. [InvalidPropertyValueDetail] "
            + "[addata:Invalid_Entry]",
            error.Message);

        var directory = new AdwsDirectoryError
        {
            ResultCode = ResultCode.NoSuchObject,
            Win32Error = 8333,
            Message = "No such object.",
            DiagnosticMessage = "0000208D: NameErr",
            MatchedDn = "DC=fabrikam,DC=com",
            Referrals = ["ldap://a", "ldap://b"],
        };
        response.Body[0] = (fault with { Detail = directory.ToDetail() }).ToElement(Ad);
        error = Assert.Throws<AdwsFaultException>(() => AdwsProtocol.ReadObject(Transfer(response)));
        var read = error.Fault.DirectoryError!;
        Assert.Equal(directory.Referrals, read.Referrals);
        Assert.Equal(directory, read with { Referrals = directory.Referrals });
        Assert.EndsWith("(No such object.) [0000208D: NameErr]", error.Message, StringComparison.Ordinal);
        Assert.Throws<WireFormatException>(() => SoapMessage.FromElement(new XElement(SoapMessage.Soap + "Body")));
    }

    /// <summary>The examples of MS-WSTIM 4.1 and 4.4, and what a server reads of them.</summary>
    [Fact]
    public void ReadsTheChanges()
    {
        const string Factory = "net.tcp://server01.fabrikam.com:9389/ActiveDirectoryWebServices/Windows/ResourceFactory";
        var created = new AddRequest(
            "CN=Sample User, CN=Users,DC=fabrikam,DC=com",
            [
                new("objectClass", "top"),
                new("otherTelephone", "(425) 555-0100", "(206) 555-0100"),
                new("OBJECTCLASS", "user"),
            ]);
        var message = Transfer(AdwsProtocol.Create(Factory, Id, 389, created, Controls));
        Assert.NotNull(message.Headers.Single(e => e.Name.LocalName == "IdentityManagementOperation"));
        var create = Assert.IsType<AdwsRequest.Create>(AdwsRequest.Read(message));
        Assert.Equal(("CN=Sample User", "CN=Users,DC=fabrikam,DC=com"), (create.Rdn, create.Parent));
        Assert.Equal(
            ["objectClass: top user", "otherTelephone: (425) 555-0100 (206) 555-0100"],
            create.Attributes.Select(a => $"{a.AttributeType}: {string.Join(' ', a.StringValues)}"));
        AssertControls(create.Controls);
        var response = Transfer(AdwsRequest.Create.Respond(message, Guid));
        Assert.Equal(Guid, AdwsProtocol.ReadCreated(response));
        Assert.Equal(AdwsProtocol.CreateAction + "Response", response.Action);
        Assert.Equal(
            Factory[..^7], response.Body[0].Element(SoapMessage.Addressing + "Address")?.Value);

        var changes = new ModifyRequest(
            Guid,
            [
                Change.Replace("description", "New description."),
                Change.Add("otherTelephone", "(212) 555-0100"),
                Change.Delete("info"),
                Change.Replace("password", [0x61, 0]),
            ]);
        message = Transfer(AdwsProtocol.Modify(To, Id, 389, changes, Controls));
        var put = Assert.IsType<AdwsRequest.Put>(AdwsRequest.Read(message));
        Assert.Equal((Guid, null, null), (put.Reference, put.NewRdn, put.NewParent));
        Assert.Equal(
            changes.Changes.Select(c => (c.Operation, c.Modification.AttributeType, c.Modification.Values.Count)),
            put.Changes.Select(c => (c.Operation, c.Modification.AttributeType, c.Modification.Values.Count)));
        Assert.Equal([0x61, 0], put.Changes[3].Modification.Values[0]);
        AssertControls(put.Controls);
        Transfer(AdwsRequest.Put.Respond(message)).Check();

        message = Transfer(AdwsProtocol.Rename(To, Id, 389, new("CN=a", "CN=b", true, "DC=c"), []));
        put = Assert.IsType<AdwsRequest.Put>(AdwsRequest.Read(message));
        Assert.Equal(("CN=a", "CN=b", "DC=c", 0), (put.Reference, put.NewRdn, put.NewParent, put.Changes.Count));

        message = Transfer(AdwsProtocol.Delete(To, Id, 389, "CN=a", Controls));
        var delete = Assert.IsType<AdwsRequest.Delete>(AdwsRequest.Read(message));
        Assert.Equal("CN=a", delete.Reference);
        AssertControls(delete.Controls);
    }

    [Theory]
    [InlineData("replace", "addata:a", 0, true)]
    [InlineData("delete", "addata:a", 0, true)]
    [InlineData("replace", "ad:relativeDistinguishedName", 1, true)]
    [InlineData("Replace", "addata:a", 1, false)]
    [InlineData("add", "addata:a", 0, false)]
    [InlineData("replace", "other:a", 1, false)]
    [InlineData("replace", "addata:", 1, false)]
    [InlineData("replace", "ad:distinguishedName", 1, false)]
    [InlineData("replace", "ad:container-hierarchy-parent", 1, false)]
    [InlineData("add", "ad:relativeDistinguishedName", 1, false)]
    [InlineData("replace", "ad:relativeDistinguishedName", 0, false)]
    [InlineData("replace", "ad:relativeDistinguishedName", 2, false)]
    public void ReadsOnlyValidChanges(string operation, string name, int values, bool isValid)
    {
        var message = AdwsProtocol.Modify(To, Id, 389, new(Guid, [Change.Replace("a", [.. Enumerable.Repeat("CN=b", values)])]), []);
        var change = message.Body[0].Elements().Single();
        change.SetAttributeValue("Operation", operation);
        change.Elements().First().Value = name;
        if (isValid)
        {
            Assert.NotNull(AdwsRequest.Read(message));
        }
        else
        {
            Assert.Throws<WireFormatException>(() => AdwsRequest.Read(message));
        }
    }

    [Theory]
    [InlineData("subtree", "everything")]
    [InlineData("(cn=*)", "(cn=*")]
    [InlineData("ad:all", "ad:other")]
    [InlineData("ad:all", "other:cn")]
    [InlineData("ad:all", ":cn")]
    [InlineData("ad:all", "addata:cn)(a=b")]
    [InlineData("ldap:389", "ldap:70000")]
    public void RefusesRequestsThatAreNotValid(string value, string changed)
    {
        var search = new SearchRequest("DC=a", SearchScope.WholeSubtree, Filter.Parse("(cn=*)"));
        var envelope = AdwsProtocol.Enumerate(To, Id, 389, search).ToElement();
        envelope.Descendants().Single(e => !e.HasElements && e.Value == value).Value = changed;
        var message = SoapMessage.FromElement(envelope);
        Assert.Throws<WireFormatException>(() => (AdwsRequest.Read(message), AdwsRequest.DirectoryPort(message)));
    }

    [Fact]
    public void RefusesARequestWithoutAnObject()
    {
        Assert.Null(AdwsRequest.Read(new SoapMessage("http://example.com/Other", To)));
        Assert.Throws<WireFormatException>(() => AdwsRequest.Read(new SoapMessage(AdwsProtocol.GetAction, To)));
    }

    private static SoapMessage Transfer(SoapMessage message) =>
        SoapMessage.FromElement(BinaryXml.DecodeMessage(BinaryXml.EncodeMessage(message.ToElement()), new()));

    private static AdwsSyntax Syntax(string name) =>
        name == "objectSid" ? new("SidString", true) : new("UnicodeString", false);

    private static AdwsObject User(string name) => new(new SearchResultEntry(
        $"CN={name},DC=fabrikam,DC=com",
        [
            new("givenName", name),
            new("otherTelephone;range=0-1", "(425) 555-0100", "(206) 555-0100"),
            new("objectSid", [[1, 0, 255]]),
        ]))
    {
        Class = "user",
        Guid = Guid,
        ParentGuid = "41816238-95ca-48d9-9a99-3bd9ae9e0e42",
        RelativeDn = $"CN={name}",
    };

    private static void AssertSame(AdwsObject expected, AdwsObject actual)
    {
        Assert.Equal(
            (expected.Class, expected.Guid, expected.ParentGuid, expected.RelativeDn, expected.Entry.ObjectName),
            (actual.Class, actual.Guid, actual.ParentGuid, actual.RelativeDn, actual.Entry.ObjectName));
        Assert.Equal(
            expected.Entry.Attributes.Select(a => (a.AttributeType, string.Join(' ', a.Values.Select(Convert.ToHexString)))),
            actual.Entry.Attributes.Select(a => (a.AttributeType, string.Join(' ', a.Values.Select(Convert.ToHexString)))));
    }

    private static void AssertControls(IReadOnlyList<Control> actual) => Assert.Equal(
        Controls.Select(c => (c.ControlType, c.Criticality, c.ControlValue is null ? null : Convert.ToHexString(c.ControlValue))),
        actual.Select(c => (c.ControlType, c.Criticality, c.ControlValue is null ? null : Convert.ToHexString(c.ControlValue))));
}
