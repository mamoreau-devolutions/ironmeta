using System.Net;
using System.Text;
using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The proxy of Active Directory Web Services between the client and the server, all in memory.</summary>
public class ProxyTests
{
    private const string Base = TestServer.Base;
    private const string Admin = $"CN=Admin,{Base}";
    private const string Sales = $"OU=Sales,{Base}";
    private const string Token = "token-1";
    private const string To = "net.tcp://dc.example.com:9389/x";

    private static readonly Policy ReadOnly = new() { ReadOnly = true };

    /// <summary>Only a part, without <c>member</c> and the back links.</summary>
    private static readonly Policy OnlySales = new()
    {
        Subtrees = [Sales],
        HiddenAttributes = ["member"],
        DeniedControls = ["1.2.3"],
    };

    [Fact]
    public async Task ForwardsWithItsOwnCredentials()
    {
        await using var client = ClientOf(TestForest.Create(), new Policy());
        var target = $"CN=New,{Base}";
        await client.AddAsync(new(target, [new("objectClass", "group")]));
        await client.ModifyAsync(new(target, [Change.Replace("description", "one")]));
        Assert.Equal(["one"], Texts(await client.GetAsync(target), "description"));
        await client.SetPasswordAsync(Base, Admin, "Second-1");
        await client.DeleteAsync(target);

        // The refusals of the server come through.
        await Assert.ThrowsAsync<AdwsFaultException>(() => client.GetAsync(target));
    }

    [Fact]
    public async Task OnlyReadsWithAReadOnlyPolicy()
    {
        await using var client = ClientOf(TestForest.Create(), ReadOnly);
        var users = new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(sAMAccountName=admin)"));
        await client.GetAsync("");
        Assert.Single(await client.SearchAsync(users));
        await client.GetDirectGroupsAsync(Base, Admin);
        await client.GetForestAsync();

        Func<Task>[] changes =
        [
            () => client.AddAsync(new($"CN=New,{Base}", [new("objectClass", "group")])),
            () => client.ModifyAsync(new(Admin, [Change.Replace("description", "one")])),
            () => client.RenameAsync(new(Admin, "CN=Other", true)),
            () => client.DeleteAsync(Admin),
            () => client.SetPasswordAsync(Base, Admin, "Second-1"),
            () => client.ChangePasswordAsync(Base, Admin, TestServer.Password, "Second-1"),
            () => client.SeizeOperationMasterRoleForGoodAsync(OperationMasterRole.PdcEmulator),
            () => client.EnableOptionalFeatureForGoodAsync(Base, OptionalFeature.RecycleBin),
        ];
        foreach (var change in changes)
        {
            var error = await RefusalAsync(change);
            Assert.Equal((ResultCode.InsufficientAccessRights, "the proxy is read-only"), error);
        }

        // The sessions go on, and nothing has changed.
        Assert.Null((await client.GetAsync(Admin)).Entry.Attribute("description"));
    }

    [Fact]
    public async Task LetsInOnlyThoseWhoMay()
    {
        var directory = TestForest.Create();
        AdwsClient[] refused =
        [
            ClientOf(directory, new Policy(), password: "wrong"),
            ClientOf(directory, new Policy(), upstreamPassword: "wrong"),
            ClientOf(directory, new Policy(), account: "banned"),
        ];
        foreach (var client in refused)
        {
            await using var owned = client;
            await Assert.ThrowsAsync<AdwsLogonException>(() => client.GetAsync(""));
        }
    }

    /// <summary>The domain is optional, but not another one.</summary>
    [Theory]
    [InlineData("guest", "GATE", true)]
    [InlineData("guest", "", true)]
    [InlineData("guest", "OTHER", false)]
    [InlineData("nobody", "", false)]
    [InlineData("banned", "", false)]
    public async Task NamesOfClients(string account, string domain, bool may)
    {
        var upstream = ClientTests.OptionsOf(TestForest.Create());
        await using var client = ClientOf(upstream, new Policy(), account, domain: domain);
        var error = await Record.ExceptionAsync(() => client.GetAsync(""));
        Assert.Equal(may ? null : typeof(AdwsLogonException), error?.GetType());
    }

    [Fact]
    public async Task ShowsOnlyWhatThePolicyAllows()
    {
        const string Alice = $"CN=Alice,{Sales}";
        const string Team = $"CN=Team,{Sales}";
        const string Boss = $"CN=Boss,{Base}";
        var directory = TestForest.Create()
            .Put(Sales, new PartialAttribute("objectClass", "organizationalUnit"))
            .Put(
                Alice,
                new("objectClass", "user"),
                new("cn", "Alice"),
                new("objectSid", "a"),
                new("objectGUID", "0123456789abcdea"),
                new("telephoneNumber", "555"),
                new("manager", Boss),
                new("seeAlso", Boss, Sales))
            .Put(Team, new("objectClass", "group"), new("objectSid", "t"), new("member", Alice, Admin));
        var policy = new Policy { Subtrees = [Sales], HiddenAttributes = ["telephoneNumber"] };
        await using var client = ClientOf(directory, policy);

        void Check(AdwsObject found)
        {
            Assert.Equal(Alice, found.Entry.ObjectName);
            Assert.Equal(["Alice"], Texts(found, "cn"));
            Assert.Equal([Sales], Texts(found, "seeAlso"));
            Assert.Null(found.Entry.Attribute("telephoneNumber"));
            Assert.Null(found.Entry.Attribute("manager"));
        }

        Check(await client.GetAsync(Alice));
        Assert.Single((await client.GetAsync(Alice, ["telephoneNumber", "cn"])).Entry.Attributes);
        var users = new SearchRequest(Sales, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"));
        Check(Assert.Single(await client.SearchAsync(users)));
        var member = Assert.Single(await client.GetGroupMembersAsync(Base, Team, false));
        Assert.Equal(Alice, member.DistinguishedName);

        Func<Task>[] refused =
        [
            () => client.SearchAsync(users with { BaseObject = Base }),
            () => client.GetAsync(Admin),
            () => client.DeleteAsync(Admin),
            () => client.GetDirectGroupsAsync(Base, Admin),
            () => client.GetDomainAsync(),
        ];
        foreach (var request in refused)
        {
            Assert.Equal(ResultCode.InsufficientAccessRights, (await RefusalAsync(request)).Code);
        }

        // A refusal of the server says nothing of what is around.
        var error = await Assert.ThrowsAsync<AdwsFaultException>(() => client.GetAsync($"CN=Gone,{Sales}"));
        Assert.DoesNotContain("best match", $"{error.Fault} {error.Fault.Detail}", StringComparison.Ordinal);
        await client.DeleteAsync(Alice);
    }

    [Fact]
    public void OnlyTheAddressChanges()
    {
        var message = GetOf(Sales);
        message.Headers.Add(new XElement(XName.Get("Other", "urn:x"), "kept"));
        var envelope = message.ToElement();
        var rules = new AdwsRules(ReadOnly, AdwsService.Resource, "net.tcp://real:9389/x");
        Assert.Null(rules.Check(envelope));
        var expected = message.ToElement();
        expected.Descendants(SoapMessage.Addressing + "To").Single().Value = "net.tcp://real:9389/x";
        Assert.True(XNode.DeepEquals(expected, envelope));
    }

    [Fact]
    public void UnknownActionsAreAlwaysRefused()
    {
        foreach (var policy in new[] { new Policy(), ReadOnly })
        {
            foreach (var service in Enum.GetValues<AdwsService>())
            {
                Assert.Equal("ActionNotSupported", Decide(policy, service, new("urn:unknown", To) { MessageId = "1" }));
            }

            // An action of another service.
            var elsewhere = new SetPasswordAction().ToMessage(To, "1", 389);
            Assert.Equal("ActionNotSupported", Decide(policy, AdwsService.TopologyManagement, elsewhere));
        }
    }

    [Fact]
    public void RequestsNameOnlyWhatTheyMay()
    {
        string? Get(string target, params Control[] controls) =>
            Decide(OnlySales, AdwsService.Resource, GetOf(target, controls));
        Assert.Null(Get(""));
        Assert.Null(Get(Sales));
        Assert.Null(Get(Sales, new Control("1.2.4")));
        Assert.Equal("AccessDenied", Get(Sales, new Control("1.2.3")));
        Assert.Equal("AccessDenied", Get(Sales, new Control(" 1.2.3")));
        Assert.Equal("AccessDenied", Get(Sales, Control.Create(new Asq("seeAlso"))));
        Assert.Equal("AccessDenied", Get(Base));
        Assert.Equal("AccessDenied", Get("03020100-0504-0706-0809-0a0b0c0d0e0f"));
        Assert.Equal("AccessDenied", Get($"<GUID=03020100050407060809>;{Sales}"));
        Assert.Equal("AccessDenied", Get($"CN=a,<GUID=03020100050407060809> ;{Sales}"));

        string? Create(string entry) => Decide(
            OnlySales,
            AdwsService.ResourceFactory,
            AdwsProtocol.Create(To, "1", 389, new(entry, [new("objectClass", "group")]), []));
        Assert.Null(Create($"CN=a,{Sales}"));
        Assert.Equal("AccessDenied", Create($"CN=a,{Base}"));
        Assert.Equal("AccessDenied", Create($"CN=a,<GUID=03020100050407060809>;{Sales}"));

        AdwsAction[] refused =
        [
            new GroupMembersAction { Group = Sales },
            new TranslateNamesAction(),
            new DomainAction(),
            new ForestAction(),
            new DomainControllersAction(),
            new MoveOperationMasterRoleAction(),
        ];
        Assert.All(refused, action => Assert.NotNull(Decide(OnlySales, action.Service, action.ToMessage(To, "1", 389))));
        Assert.Null(Decide(OnlySales, AdwsService.TopologyManagement, new VersionAction().ToMessage(To, "1", 389)));
    }

    [Fact]
    public void ARequestHasOneMeaning()
    {
        static SoapMessage Search(string filter, string sort = "cn") => AdwsProtocol.Enumerate(
            To, "1", 389, new(Sales, SearchScope.WholeSubtree, Filter.Parse(filter)), new SortKey(sort));
        static string? DecideOn(SoapMessage message) => Decide(OnlySales, AdwsService.Enumeration, message);
        const string Plain = "(&(cn=a)(objectClass=*))";
        Assert.Null(DecideOn(Search(Plain)));
        Assert.Equal("AccessDenied", DecideOn(Search("(member=*)")));
        Assert.Equal("AccessDenied", DecideOn(Search(Plain, "memberOf")));

        Action<SoapMessage>[] edits =
        [
            message => message.Body.Add(new XElement(message.Body[0])),
            message => message.Headers.Add(new XElement(message.Headers[0])),
            message => message.Body[0].Add(new XElement(message.Body[0].Element(AdwsProtocol.Enumeration + "Filter")!)),
            message => message.Body[0].Add(new XElement(XName.Get("Other", "urn:x"))),
            message => message.Body[0].Add(
                new XElement(
                    AdwsProtocol.Enumeration + "Expires",
                    new XAttribute(XNamespace.Xmlns + "addata", SoapMessage.ActiveDirectory))),
        ];
        foreach (var edit in edits)
        {
            var message = Search(Plain);
            edit(message);
            Assert.Equal("InvalidRequest", DecideOn(message));
        }

        // Without rules too.
        var envelope = GetOf(Sales).ToElement();
        var header = envelope.Element(SoapMessage.Soap + "Header")!;
        header.Add(new XElement(SoapMessage.Addressing + "Action", AdwsProtocol.DeleteAction));
        var rules = new AdwsRules(new Policy(), AdwsService.Resource, To);
        Assert.Throws<WireFormatException>(() => rules.Check(envelope));
    }

    private static SoapMessage GetOf(string target, params Control[] controls) =>
        AdwsProtocol.Get(To, "1", 389, target, ["cn"], controls);

    /// <summary>The error of the refusal; null when the request goes on.</summary>
    private static string? Decide(Policy policy, AdwsService service, SoapMessage message)
    {
        if (new AdwsRules(policy, service, To).Check(message.ToElement()) is not { } envelope)
        {
            return null;
        }

        var answer = SoapMessage.FromElement(envelope);
        Assert.Equal("1", answer.RelatesTo);
        return Assert.Throws<AdwsFaultException>(answer.Check).Fault.Subcode;
    }

    private static async Task<(ResultCode? Code, string Message)> RefusalAsync(Func<Task> request)
    {
        var error = (await Assert.ThrowsAsync<AdwsFaultException>(request)).Fault.DirectoryError;
        return (error?.ResultCode, error?.DiagnosticMessage ?? "");
    }

    private static string[] Texts(AdwsObject found, string name) =>
        [.. found.Entry.Attribute(name)!.Values.Select(Encoding.UTF8.GetString)];

    private static AdwsClient ClientOf(
        LdapDirectory directory,
        Policy policy,
        string account = "guest",
        string password = Token,
        string upstreamPassword = TestServer.Password) =>
        ClientOf(ClientTests.OptionsOf(directory, upstreamPassword), policy, account, password);

    /// <summary>A client of a proxy before a server, with the credentials of the proxy.</summary>
    internal static AdwsClient ClientOf(
        AdwsClientOptions upstream,
        Policy policy,
        string account = "guest",
        string password = Token,
        string domain = "GATE")
    {
        var proxy = new AdwsProxy(new()
        {
            Upstream = upstream,
            ClientAccounts = [new("guest", Token, "GATE"), new("banned", Token, "GATE")],
            NetBiosDomainName = "GATE",
            Policy = policy,
            Authorize = (identity, _) =>
            {
                Assert.Equal(ClientAuthenticationMethod.Ntlm, identity.Method);
                return identity.Name == "guest"
                    ? default
                    : throw new LdapResultException("logon", new(ResultCode.InvalidCredentials, "not this one"));
            },
        });
        return new(new()
        {
            ServerName = "proxy.example.com",
            Credentials = new LdapCredentials
            {
                Credential = new NetworkCredential(account, password, domain),
                Package = SecurityPackage.Ntlm,
            },
            Connector = new ProxyConnector(proxy),
        });
    }

    private sealed class ProxyConnector(AdwsProxy proxy) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            var (near, far) = Duplex.Create();
            _ = proxy.ServeAsync(far, CancellationToken.None);
            return new(new ConnectedStream(near));
        }
    }
}
