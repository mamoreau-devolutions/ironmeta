using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>
/// The rules of the proxy with requests and answers whose elements were edited: what goes on must pass again, unchanged, and name
/// nothing that the policy refuses.
/// </summary>
public class ProxyFuzzTests
{
    private const int Rounds = 20_000;
    private const string To = "net.tcp://proxy:9389/x";
    private const string Sales = "OU=Sales,DC=example,DC=com";
    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;

    private static readonly string[] Texts =
    [
        "",
        Sales,
        "ou=sales, dc=example, dc=com",
        "DC=example,DC=com",
        $"CN=a,<GUID=03020100050407060809>;{Sales}",
        "member",
        "addata:member",
        "ad:member",
        "addata:MEMBER",
        "addata:cn",
        "(member=*)",
        "(!(memberOf=a))",
        "1.2.3",
        AdwsProtocol.DeleteAction,
    ];

    [Fact]
    public void EditedMessages()
    {
        var random = new Random(20);
        var documents = Messages().Select(m => (m.Service, Document: m.Message.ToElement())).ToArray();
        var forwarded = 0;
        for (var round = 0; round < Rounds; round++)
        {
            var (service, document) = documents[round % documents.Length];
            document = new XElement(document);
            for (var edits = Math.Min(round / documents.Length, random.Next(1, 4)); edits > 0; edits--)
            {
                Edit(random, document);
            }

            var isReadOnly = random.Next(2) == 0;
            var text = document.ToString(SaveOptions.DisableFormatting);
            try
            {
                forwarded += Check(document, service, isReadOnly) ? 1 : 0;
            }
            catch (Exception e)
            {
                throw new InvalidOperationException($"{service}, read-only {isReadOnly}: {text}", e);
            }
        }

        // Not only refusals.
        Assert.InRange(forwarded, Rounds / 10, Rounds);
    }

    private static bool Check(XElement document, AdwsService service, bool isReadOnly)
    {
        var rules = new AdwsRules(
            new Policy
            {
                ReadOnly = isReadOnly,
                Subtrees = [Sales],
                HiddenAttributes = ["member"],
                DeniedControls = ["1.2.3"],
            },
            service,
            "net.tcp://real:9389/x");
        var answer = new XElement(document);
        try
        {
            rules.Clean(answer);
            var again = new XElement(answer);
            rules.Clean(again);
            Assert.True(XNode.DeepEquals(answer, again), "the answer changed the second time");
        }
        catch (WireFormatException)
        {
            // The session ends.
        }

        try
        {
            if (rules.Check(document) is not null)
            {
                return false;
            }
        }
        catch (WireFormatException)
        {
            return false;
        }

        var sent = new XElement(document);
        Assert.Null(rules.Check(sent));
        Assert.True(XNode.DeepEquals(document, sent), "the request changed the second time");
        if (isReadOnly)
        {
            var name = SoapMessage.FromElement(sent).Action.Split('/')[^1];
            Assert.True(name is "Enumerate" or "Pull" or "Release" || name.StartsWith("Get", StringComparison.Ordinal), name);
        }

        Assert.DoesNotContain(sent.Descendants(), IsRefused);
        return true;
    }

    /// <summary>
    /// Whether it names an object that the policy refuses, or an attribute to write, to compare or to sort by. A request may ask
    /// for a hidden attribute: the answer goes without it.
    /// </summary>
    private static bool IsRefused(XElement element)
    {
        const StringComparison Any = StringComparison.OrdinalIgnoreCase;
        var text = element.Value.Trim();
        return element.Name.LocalName switch
        {
            "objectReferenceProperty" or "BaseObject" =>
                text.Equals("DC=example,DC=com", Any) || text.Contains("<GUID=", Any),
            "SortingProperty" => text.EndsWith(":member", Any),
            "Filter" => text.Contains("(member=", Any) || text.Contains("(memberOf=", Any),
            "Change" or "AttributeTypeAndValue" => element.Elements()
                .Any(child => child.Name.LocalName == "AttributeType" && child.Value.Trim().Equals("addata:member", Any)),
            _ => false,
        };
    }

    /// <summary>Changes one element: its text, or its children.</summary>
    private static void Edit(Random random, XElement document)
    {
        var elements = document.DescendantsAndSelf().ToList();
        var element = elements[random.Next(elements.Count)];
        var children = element.Elements().ToList();
        switch (random.Next(4))
        {
            case 0 when children.Count > 0:
                children[random.Next(children.Count)].AddAfterSelf(new XElement(children[random.Next(children.Count)]));
                break;
            case 1 when children.Count > 0:
                children[random.Next(children.Count)].Remove();
                break;
            case 2 when children.Count > 0:
                var moved = children[random.Next(children.Count)];
                moved.Remove();
                element.Add(moved);
                break;
            default:
                element.Value = Texts[random.Next(Texts.Length)];
                break;
        }
    }

    private static IEnumerable<(AdwsService Service, SoapMessage Message)> Messages()
    {
        const int Port = 389;
        Control[] controls = [new("1.2.4")];
        yield return (AdwsService.Resource, AdwsProtocol.Get(To, "1", Port, Sales, ["cn"], controls));
        yield return (AdwsService.Resource, AdwsProtocol.Get(To, "1", Port, Sales, [], []));
        yield return (
            AdwsService.Resource,
            AdwsProtocol.Modify(To, "1", Port, new(Sales, [Change.Replace("description", "one")]), []));
        yield return (AdwsService.Resource, AdwsProtocol.Delete(To, "1", Port, Sales, controls));
        yield return (
            AdwsService.ResourceFactory,
            AdwsProtocol.Create(To, "1", Port, new($"CN=a,{Sales}", [new("objectClass", "group")]), []));
        var search = new SearchRequest(Sales, SearchScope.WholeSubtree, Filter.Parse("(&(cn=a)(objectClass=*))"));
        yield return (AdwsService.Enumeration, AdwsProtocol.Enumerate(To, "1", Port, search, new SortKey("cn")));
        yield return (AdwsService.Enumeration, AdwsProtocol.Pull(To, "1", Port, "a", 10, controls));
        AdwsAction[] actions =
        [
            new GroupMembersAction { Group = Sales },
            new SetPasswordAction { Account = Sales },
            new VersionAction(),
        ];
        foreach (var action in actions)
        {
            yield return (action.Service, action.ToMessage(To, "1", Port));
        }

        // An answer with two objects, of which one is elsewhere.
        var page = SoapMessage.Response("urn:page", "1");
        page.Body.Add(new XElement(
            AdwsProtocol.Enumeration + "PullResponse",
            new XElement(AdwsProtocol.Enumeration + "Items", Found(Sales), Found("DC=example,DC=com"))));
        yield return (AdwsService.Enumeration, page);
    }

    private static XElement Found(string dn) => new(
        AdwsProtocol.Data + "group",
        new XElement(Ad + "distinguishedName", new XElement(Ad + "value", dn)),
        new XElement(AdwsProtocol.Data + "member", new XElement(Ad + "value", dn)),
        new XElement(AdwsProtocol.Data + "seeAlso", new XElement(Ad + "value", dn), new XElement(Ad + "value", "CN=b")));
}
