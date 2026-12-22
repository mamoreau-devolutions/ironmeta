using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Connector;

public class PolicyTests
{
    private const string Sales = "OU=Sales,DC=example,DC=com";
    private const string Bob = "CN=Bob,OU=Sales,DC=example,DC=com";
    private const string Eve = "CN=Eve,OU=IT,DC=example,DC=com";
    private const string TreeDeleteLike = "1.2.840.113556.1.4.417";

    private static readonly ResultCode Denied = ResultCode.InsufficientAccessRights;
    private static readonly Policy SalesOnly = new() { Subtrees = [Sales] };

    private static LdapMessage Search(
        string baseObject,
        string filter = "(objectClass=*)",
        params Control[] controls) =>
        new(1, new SearchRequest(baseObject, SearchScope.WholeSubtree, Filter.Parse(filter)), controls);

    private static LdapMessage Request(ProtocolOp operation) => new(1, operation);

    private static LdapMessage Entry(params PartialAttribute[] attributes) =>
        new(1, new SearchResultEntry(Bob, attributes));

    /// <summary>The result code the policy refuses a request with; null when it goes through.</summary>
    private static ResultCode? Check(Policy policy, LdapMessage request) =>
        policy.Filter(Direction.ClientToServer, request) is Verdict.Deny denied ? denied.Result.ResultCode : null;

    private static ResultCode? Check(Policy policy, ProtocolOp request) => Check(policy, Request(request));

    private static Verdict Respond(Policy policy, LdapMessage response) =>
        policy.Filter(Direction.ServerToClient, response);

    private static Verdict Respond(Policy policy, ProtocolOp response) => Respond(policy, Request(response));

    private static T Rewritten<T>(Verdict verdict)
        where T : ProtocolOp => Assert.IsType<T>(Assert.IsType<Verdict.Rewrite>(verdict).Message.ProtocolOp);

    private static void AssertRewritten(LdapMessage expected, Verdict verdict) =>
        Assert.Equal(expected.Encode(), Assert.IsType<Verdict.Rewrite>(verdict).Message.Encode());

    /// <summary>A comma escaped inside a value does not start an RDN.</summary>
    [Theory]
    [InlineData("CN=evil\\,OU=Sales,DC=example,DC=com", false)]
    [InlineData("CN=evil\\2COU=Sales,DC=example,DC=com", false)]
    [InlineData("CN=evil\\2cOU=Sales,DC=example,DC=com", false)]
    [InlineData("OU=Sales\\,DC=example,DC=com", false)]
    [InlineData("DC=example,DC=com", false)]
    [InlineData("", false)]
    [InlineData("CN=x,OU=Sales,DC=example,DC=com\\", false)]
    [InlineData("CN=x\\zz,OU=Sales,DC=example,DC=com", false)]
    [InlineData("CN=x\\2,OU=Sales,DC=example,DC=com", false)]
    [InlineData("CN=x\\ff,OU=Sales,DC=example,DC=com", false)]
    [InlineData("OU=Sales,DC=example,DC=com", true)]
    [InlineData("cn=Bob , ou = sales,dc=EXAMPLE, dc=com", true)]
    [InlineData("CN=Smith\\, Bob,OU=Sales,DC=example,DC=com", true)]
    [InlineData("CN=a\\20b,OU=Sales,DC=example,DC=com", true)]
    [InlineData("CN=\\c3\\a9,OU=Sales,DC=example,DC=com", true)]
    [InlineData("<GUID=1234>;CN=a,OU=Sales,DC=example,DC=com", true)]
    public void SubtreesCompareRdnByRdn(string dn, bool inside) => Assert.Equal(inside, SalesOnly.IsInSubtrees(dn));

    [Fact]
    public void SubtreesHaveNoWayAround()
    {
        Assert.Equal(Denied, Check(SalesOnly, Search($"<GUID=1234>;{Bob}")));
        Assert.Equal(Denied, Check(SalesOnly, new ExtendedRequest(ExtendedOids.PasswordModify)));
        Assert.Null(Check(SalesOnly, ExtendedRequest.WhoAmI()));
        var outside = Entry(new PartialAttribute("member", "CN=Smith\\, John,OU=HR,DC=example,DC=com"));
        Assert.Empty(Rewritten<SearchResultEntry>(Respond(SalesOnly, outside)).Attributes);
        var inside = Entry(new PartialAttribute("member", "CN=Smith\\, John,OU=Sales,DC=example,DC=com"));
        Assert.Equal(Verdict.Forward, Respond(SalesOnly, inside));
    }

    /// <summary>A rename whose new RDN leaves the subtree, or writes a hidden attribute.</summary>
    [Fact]
    public void NewRdnIsChecked()
    {
        static ResultCode? Rename(Policy policy, string newRdn) =>
            Check(policy, new ModifyDnRequest(Bob, newRdn, true));
        Assert.Null(Rename(SalesOnly, "CN=b"));
        Assert.Null(Rename(SalesOnly, "CN=Smith\\, John"));
        Assert.Equal(Denied, Rename(SalesOnly, "CN=b,OU=HR"));
        Assert.Equal(Denied, Rename(SalesOnly, ""));
        var hiding = new Policy { HiddenAttributes = ["employeeID"] };
        Assert.Null(Rename(hiding, "CN=b"));
        Assert.Equal(Denied, Rename(hiding, "employeeID=7"));
        Assert.Equal(Denied, Rename(hiding, "CN=b + EmployeeID=7"));
        Assert.Null(Rename(new Policy(), "employeeID=7"));
        Assert.Equal(Denied, Check(SalesOnly, new ModifyDnRequest(Bob, "CN=b", true, "DC=example,DC=com")));
    }

    [Fact]
    public void ControlsDoNotRevealHiddenAttributes()
    {
        var policy = new Policy { HiddenAttributes = ["telephoneNumber"] };
        Assert.Equal(4, Policy.RevealingControls.Count);
        foreach (var oid in Policy.RevealingControls)
        {
            Assert.Equal(Denied, Check(policy, Search("DC=example,DC=com", controls: new Control(oid))));
        }
    }

    [Fact]
    public void OperationsAndReadOnly()
    {
        var policy = new Policy { ReadOnly = true, DeniedOperations = [LdapOperationKind.Compare] };
        Assert.Equal(Denied, Check(policy, new DelRequest("CN=x")));
        Assert.Equal(Denied, Check(policy, new AddRequest("CN=x", [])));
        Assert.Equal(Denied, Check(policy, new ModifyRequest("CN=x", [])));
        Assert.Equal(Denied, Check(policy, new ModifyDnRequest("CN=x", "CN=y", true)));
        Assert.Equal(Denied, Check(policy, new CompareRequest("CN=x", "cn", "x"u8.ToArray())));
        Assert.Equal(Denied, Check(policy, new ExtendedRequest(ExtendedOids.PasswordModify)));
        Assert.Null(Check(policy, ExtendedRequest.WhoAmI()));
        Assert.Null(Check(policy, ExtendedRequest.StartTls()));
        Assert.Equal(Verdict.Forward, policy.Filter(Direction.ClientToServer, Search("DC=example,DC=com")));

        policy = new Policy { DeniedOperations = [LdapOperation.Extended(ExtendedOids.WhoAmI)] };
        Assert.Equal(Denied, Check(policy, ExtendedRequest.WhoAmI()));
        Assert.Null(Check(policy, ExtendedRequest.FastBind()));
        Assert.False(policy.IsEmpty);
        Assert.True(new Policy().IsEmpty);
    }

    [Fact]
    public void Subtrees()
    {
        var policy = new Policy { Subtrees = ["OU=Sales, DC=Example,DC=com"] };
        Assert.Null(Check(policy, Search("ou=sales,dc=example,dc=com")));
        Assert.Null(Check(policy, Search(Bob)));
        Assert.Equal(Denied, Check(policy, Search("DC=example,DC=com")));
        Assert.Equal(Denied, Check(policy, Search("OU=NotSales,DC=example,DC=com")));
        Assert.Equal(Denied, Check(policy, Search("<GUID=00>")));

        // The rootDSE stays readable, not what is below it.
        Assert.Null(Check(policy, SearchRequest.RootDse()));
        Assert.Equal(Denied, Check(policy, Search("")));

        static SearchResultEntry Named(string dn) => new(dn, []);
        Assert.Equal(Verdict.Forward, Respond(policy, Named(Bob)));
        Assert.Equal(Verdict.Forward, Respond(policy, Named($"<GUID=1>;{Bob}")));
        Assert.Equal(Verdict.Drop, Respond(policy, Named("CN=Admin,DC=example,DC=com")));
    }

    [Fact]
    public void HiddenAttributes()
    {
        var policy = new Policy { HiddenAttributes = ["telephoneNumber"] };

        // By name, by OID, by ambiguous name resolution, by an extensible match without an attribute.
        foreach (var filter in new[]
        {
            "(&(objectClass=*)(TelephoneNumber=555))",
            "(|(cn=a)(!(telephoneNumber>=5)))",
            "(telephoneNumber=5*)",
            "(telephoneNumber=*)",
            "(2.5.4.20=555*)",
            "(OID.2.5.4.20=555*)",
            "(anr=555)",
            "(:caseIgnoreMatch:=555)",
        })
        {
            Assert.Equal(Denied, Check(policy, Search("DC=example,DC=com", filter)));
        }

        Assert.Null(Check(policy, Search("DC=example,DC=com", "(cn=Bob)")));
        Assert.False(new Policy().Conceals("2.5.4.20"));
        Assert.Equal(Denied, Check(policy, new ModifyRequest("CN=x", [Change.Replace("telephoneNumber;binary", "1")])));
        Assert.Equal(Denied, Check(policy, new CompareRequest("CN=x", "telephoneNumber", [1])));

        // Sort keys and attribute scoped queries name attributes too, in every control.
        Control Sorted(string attribute) => Control.Create(new SortRequest(new SortKey(attribute)), true);
        Assert.Equal(Denied, Check(policy, Search("DC=x", controls: Sorted("telephoneNumber"))));
        Assert.Equal(Denied, Check(policy, Search("DC=x", controls: [Sorted("cn"), Sorted("telephoneNumber")])));
        Assert.Null(Check(policy, Search("DC=x", controls: Sorted("cn"))));
        Assert.Equal(Denied, Check(policy, Search("DC=x", controls: Control.Create(new Asq("TELEPHONENUMBER")))));
        Assert.Equal(Denied, Check(policy, Search("DC=x", controls: new Control(ControlOids.SortRequest, true, [4]))));

        var entry = Entry(
            new PartialAttribute("cn", "x"),
            new PartialAttribute("telephonenumber", "555"),
            new PartialAttribute("2.5.4.20", "555"));
        AssertRewritten(Entry(new PartialAttribute("cn", "x")), Respond(policy, entry));
    }

    [Fact]
    public void DeniedControls()
    {
        var policy = new Policy { DeniedControls = [TreeDeleteLike] };
        Assert.Equal(
            ResultCode.UnavailableCriticalExtension,
            Check(policy, Search("DC=x", controls: new Control(TreeDeleteLike, true))));
        var other = Control.Create(PagedResults.FirstPage(5));
        var optional = Search("DC=x", controls: [new Control(TreeDeleteLike), other]);
        AssertRewritten(Search("DC=x", controls: other), policy.Filter(Direction.ClientToServer, optional));
    }

    /// <summary>The rules apply to every request of a batch, and to the entries of its response.</summary>
    [Fact]
    public void Batches()
    {
        var policy = new Policy
        {
            Subtrees = [Sales],
            HiddenAttributes = ["telephoneNumber"],
            DeniedOperations = [LdapOperationKind.Delete],
            DeniedControls = [TreeDeleteLike],
        };
        static LdapMessage Batch(params LdapMessage[] messages) => Request(ExtendedRequest.Batch(messages));
        static LdapMessage Add(string dn, string attribute) =>
            Request(new AddRequest(dn, [new PartialAttribute(attribute, "x")]));

        var allowed = Batch(Add(Bob, "cn"), Search(Bob));
        Assert.Equal(Verdict.Forward, policy.Filter(Direction.ClientToServer, allowed));
        Assert.Equal(Denied, Check(policy, Batch(Add("CN=Bob,DC=example,DC=com", "cn"))));
        Assert.Equal(Denied, Check(policy, Batch(Add(Bob, "telephoneNumber"))));
        Assert.Equal(Denied, Check(policy, Batch(Add(Bob, "cn"), Request(new DelRequest(Bob)))));
        Assert.Equal(Denied, Check(policy, Batch(allowed)));
        Assert.Equal(Denied, Check(policy, new ExtendedRequest(ExtendedOids.BatchRequest, [4, 1])));

        // A denied control that is not critical goes from the batched request.
        var controlled = Add(Bob, "cn") with { Controls = [new Control(TreeDeleteLike)] };
        AssertRewritten(Batch(Add(Bob, "cn")), policy.Filter(Direction.ClientToServer, Batch(controlled)));

        // TTL refreshes name a DN too.
        Assert.Null(Check(policy, ExtendedRequest.TtlRefresh(Bob, 900)));
        Assert.Equal(Denied, Check(policy, ExtendedRequest.TtlRefresh("CN=Admin,DC=example,DC=com", 900)));
        Assert.Equal(Denied, Check(policy, new ExtendedRequest(ExtendedOids.TtlRefresh, [4, 1])));
    }

    /// <summary>Also when the server leaves out the name of the response, which is optional.</summary>
    [Theory]
    [InlineData(ExtendedOids.BatchRequest)]
    [InlineData(null)]
    public void BatchResponses(string? name)
    {
        var policy = new Policy { Subtrees = [Sales], HiddenAttributes = ["telephoneNumber"] };
        LdapMessage Response(params LdapMessage[] messages) =>
            Request(new ExtendedResponse(LdapResult.Success, name, new BatchResponse(messages).EncodeValue()));
        var phone = new PartialAttribute("telephoneNumber", "555");
        var cn = new PartialAttribute("cn", "x");
        var done = new LdapMessage(2, new SearchResultDone(LdapResult.Success));
        var elsewhere = Request(new SearchResultEntry("CN=Admin,DC=example,DC=com", [cn]));
        AssertRewritten(Response(Entry(cn), done), Respond(policy, Response(Entry(cn, phone), elsewhere, done)));
        Assert.Equal(Verdict.Forward, Respond(policy, Response(done)));

        // The result of the batch itself.
        var failed = (ExtendedResponse)Response(done).ProtocolOp with
        {
            Result = new LdapResult(ResultCode.NoSuchObject) { MatchedDn = "DC=example,DC=com" },
        };
        Assert.Equal("", Rewritten<ExtendedResponse>(Respond(policy, failed)).Result.MatchedDn);
    }

    [Fact]
    public void UnreadableBatchResponse()
    {
        var response = new ExtendedResponse(LdapResult.Success, ExtendedOids.BatchRequest, [4, 1]);
        var denied = Assert.IsType<Verdict.Deny>(Respond(SalesOnly, response));
        Assert.Equal(ResultCode.OperationsError, denied.Result.ResultCode);
    }

    /// <summary>
    /// Values naming entries elsewhere go, and an attribute left without values with them; other values, and the schema
    /// class in <c>objectCategory</c>, stay.
    /// </summary>
    [Fact]
    public void DnValuesElsewhere()
    {
        PartialAttribute[] kept =
        [
            new("cn", "Bob"),
            new("description", "a=b, c=d", "CN=Bob"),
            new("objectGUID", [[0xFF, 0xFE]]),
            new("objectCategory", "CN=Person,CN=Schema,CN=Configuration,DC=example,DC=com"),
            new("memberOf", "CN=Team,OU=Sales,DC=example,DC=com"),
        ];
        Assert.Equal(Verdict.Forward, Respond(SalesOnly, Entry(kept)));
        var memberOf = new PartialAttribute(
            "memberOf",
            "CN=Team,OU=Sales,DC=example,DC=com",
            "CN=Domain Admins,CN=Users,DC=example,DC=com",
            "<GUID=1>;<SID=S-1-5>;CN=Other,OU=IT,DC=example,DC=com");
        var manager = new PartialAttribute("manager", "cn=Boss, ou=IT, dc=example, dc=com");
        AssertRewritten(Entry(kept), Respond(SalesOnly, Entry([.. kept[..4], memberOf, manager])));

        // Without subtrees, values are not looked at.
        Assert.Equal(Verdict.Forward, Respond(new Policy(), Entry(manager)));
    }

    /// <summary>The other forms Active Directory writes DNs in, and the replication metadata.</summary>
    [Fact]
    public void DnValuesElsewhereInOtherForms()
    {
        PartialAttribute[] kept =
        [
            new("cn", "Bob"),
            new("binary", $"B:4:0AFF:{Bob}"),
            new("string", $"S:3:a:b:{Bob}", $"S:2:éa:{Bob}"),
            new("member", $"<TTL=60>,{Bob}", $"<TTL=60,{Bob}>"),
            new("description", "B:side", "S:1", "S:99999999999:x", "<TTL=x>,CN=a,OU=b"),
        ];
        Assert.Equal(Verdict.Forward, Respond(SalesOnly, Entry(kept)));
        foreach (var (name, value) in new[]
        {
            ("binary", $"B:4:0AFF:{Eve}"),
            ("string", $"S:3:a:b:{Eve}"),

            // A length in characters, in bytes, and in code points.
            ("string", $"S:2:éa:{Eve}"),
            ("string", $"S:3:éa:{Eve}"),
            ("string", $"S:1:😀:{Eve}"),
            ("member", $"<TTL=60>,{Eve}"),
            ("member", $"<TTL=60,{Eve}>"),
            ("member", $"<TTL=60>,<GUID=1>;<SID=S-1-5>;{Eve}"),
            ("msDS-ReplValueMetaData", $"<pszObjectDn>{Eve}</pszObjectDn>"),
            ("msds-replvaluemetadata;binary", Eve.Replace("=", "=\0", StringComparison.Ordinal)),
        })
        {
            var verdict = Respond(SalesOnly, Entry([.. kept, new PartialAttribute(name, value)]));
            Assert.True(verdict is Verdict.Rewrite, value);
            AssertRewritten(Entry(kept), verdict);
        }
    }

    /// <summary>
    /// The entry a pre-read or post-read control returns is in a control, where nothing would check it.
    /// </summary>
    [Theory]
    [InlineData("1.3.6.1.1.13.1")]
    [InlineData("1.3.6.1.1.13.2")]
    public void ReadControlsAreRefusedWithSubtrees(string oid) =>
        Assert.Equal(Denied, Check(SalesOnly, Search(Sales, controls: new Control(oid))));

    /// <summary>
    /// What is empty for another reason stays: the attributes of a <c>typesOnly</c> search, and a range whose values
    /// are all elsewhere, without which the client would not ask for the next one.
    /// </summary>
    [Fact]
    public void EmptyAttributesStay()
    {
        static PartialAttribute Empty(string name) => new(name);
        var hiding = new Policy { HiddenAttributes = ["mail"] };
        AssertRewritten(
            Entry(Empty("cn"), Empty("sn")),
            Respond(hiding, Entry(Empty("cn"), Empty("mail"), Empty("sn"))));
        static LdapMessage Range(string name) => Entry(Empty("member"), new PartialAttribute(name, Eve));
        AssertRewritten(
            Entry(Empty("member"), Empty("member;range=0-1499")),
            Respond(SalesOnly, Range("member;range=0-1499")));
        AssertRewritten(Entry(Empty("member")), Respond(SalesOnly, Range("member;range=1500-*")));
    }

    [Fact]
    public void ResultsNameNoDnElsewhere()
    {
        const string Diagnostic = "0000208D: NameErr: DSID-0310028F, problem 2001 (NO_OBJECT), data 0";
        var missing = new LdapResult(ResultCode.NoSuchObject, $"{Diagnostic}, best match of:\n\t'DC=example,DC=com'\n")
        {
            MatchedDn = "DC=example,DC=com",
        };
        var result = Rewritten<SearchResultDone>(Respond(SalesOnly, new SearchResultDone(missing))).Result;
        Assert.Equal(
            (ResultCode.NoSuchObject, "", Diagnostic),
            (result.ResultCode, result.MatchedDn, result.DiagnosticMessage));
        var inside = new LdapResult(ResultCode.NoSuchObject) { MatchedDn = Sales };
        Assert.Equal(Verdict.Forward, Respond(SalesOnly, new DelResponse(inside)));
    }

    /// <summary>Referrals keep their URLs in the subtrees; with none left, the result is a refusal.</summary>
    [Fact]
    public void ReferralsNameNoDnElsewhere()
    {
        static ModifyResponse Referral(params string[] urls) =>
            new(new LdapResult(ResultCode.Referral) { Referral = urls });
        const string Inside = $"ldap://a/{Sales}";
        const string Outside = "ldap://b/DC=other,DC=com";
        Assert.Equal(
            [Inside],
            Rewritten<ModifyResponse>(Respond(SalesOnly, Referral(Inside, Outside))).Result.Referral);
        var refused = Rewritten<ModifyResponse>(Respond(SalesOnly, Referral(Outside))).Result;
        Assert.Equal((Denied, null), (refused.ResultCode, refused.Referral));

        Assert.Equal(Verdict.Drop, Respond(SalesOnly, new SearchResultReference([Outside])));
        Assert.Equal(Verdict.Drop, Respond(SalesOnly, new SearchResultReference(["not a url"])));
        Assert.Equal(Verdict.Forward, Respond(SalesOnly, new SearchResultReference([Inside])));
        Assert.Equal(
            [Inside],
            Rewritten<SearchResultReference>(Respond(SalesOnly, new SearchResultReference([Inside, Outside]))).Uris);
    }

    /// <summary>Hiding an attribute hides the attributes that hold the same links.</summary>
    [Fact]
    public void LinkedAttributes()
    {
        var policy = new Policy { HiddenAttributes = ["Member"] };
        foreach (var name in new[] { "member", "memberOf;range=0-*", "TOKENGROUPS", "msds-memberOfTransitive" })
        {
            Assert.True(policy.IsHidden(name), name);
        }

        foreach (var name in new[]
        {
            "msDS-ReplValueMetaData",
            "msds-replvaluemetadata;binary",
            "msDS-ReplValueMetaDataExt",
        })
        {
            Assert.True(policy.Conceals(name), name);
        }

        Assert.False(policy.IsHidden("manager"));
        const string InChain = "(memberOf:1.2.840.113556.1.4.1941:=CN=Admins,DC=example,DC=com)";
        Assert.Equal(Denied, Check(policy, Search("DC=example,DC=com", InChain)));
        var managers = new Policy { HiddenAttributes = ["directReports"] };
        Assert.True(managers.IsHidden("manager"));
        Assert.False(managers.IsHidden("member"));
    }

    [Fact]
    public void NamesAreReadAsUtf8()
    {
        var policy = new Policy { Subtrees = ["OU=Été,DC=example,DC=com"] };
        Assert.True(policy.IsInSubtrees("CN=a,ou=\\c3\\89t\\C3\\A9,dc=example,dc=com"));
    }
}
