using System.Text;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class MessageTests
{
    private static readonly LdapResult Success = LdapResult.Success;

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    /// <summary>Encodes, decodes and encodes again: the same bytes. Records compare arrays by reference.</summary>
    private static LdapMessage RoundTrip(LdapMessage message)
    {
        var bytes = message.Encode();
        var decoded = LdapMessage.Decode(bytes);
        Assert.Equal(bytes, decoded.Encode());
        Assert.Equal(message.MessageId, decoded.MessageId);
        Assert.Equal(message.ProtocolOp.GetType(), decoded.ProtocolOp.GetType());
        return decoded;
    }

    private static void Check(LdapMessage message, byte[] expected)
    {
        Assert.Equal(expected, message.Encode());
        RoundTrip(message);
        Assert.True(LdapMessage.TryGetLength(expected, out var length));
        Assert.Equal(expected.Length, length);
    }

    private static LdapFormatException Refused(byte[] bytes) =>
        Assert.Throws<LdapFormatException>(() => LdapMessage.Decode(bytes));

    [Fact]
    public void AnonymousBind()
    {
        Check(new LdapMessage(1, BindRequest.Anonymous()), Hex("30 0C 02 01 01 60 07 02 01 03 04 00 80 00"));
        Check(new LdapMessage(1, new BindResponse(Success)), Hex("30 0C 02 01 01 61 07 0A 01 00 04 00 04 00"));
    }

    [Fact]
    public void Unbind() => Check(new LdapMessage(3, new UnbindRequest()), Hex("30 05 02 01 03 42 00"));

    [Fact]
    public void RootDseSearch()
    {
        // messageID 2; SearchRequest: base "", scope base, never dereference, no limits, not typesOnly, present.
        byte[] expected =
        [
            .. Hex("30 35 02 01 02 63 30 04 00 0A 01 00 0A 01 00 02 01 00 02 01 00 01 01 00 87 0B"),
            .. "objectClass"u8,
            0x30, 0x10, 0x04, 0x0E,
            .. "namingContexts"u8,
        ];
        Check(new LdapMessage(2, SearchRequest.RootDse("namingContexts")), expected);
    }

    /// <summary>Active Directory encodes every length on four bytes.</summary>
    [Fact]
    public void ActiveDirectoryLongLengths()
    {
        var bytes = Hex("30 84 00 00 00 10 02 01 02 65 84 00 00 00 07 0A 01 00 04 00 04 00");
        Assert.True(LdapMessage.TryGetLength(bytes, out var length));
        Assert.Equal(bytes.Length, length);
        var message = LdapMessage.Decode(bytes);
        Assert.Equal(2, message.MessageId);
        Assert.True(Assert.IsType<SearchResultDone>(message.ProtocolOp).Result.IsSuccess);
        Assert.Equal(Hex("30 0C 02 01 02 65 07 0A 01 00 04 00 04 00"), message.Encode());
    }

    [Fact]
    public void SicilyResponse()
    {
        byte[] challenge = [.. "NTLMSSP\0"u8, 2, 0, 0, 0, 0xFF, 0xFE];
        var bytes = LdapMessage.EncodeSicilyResponse(3, ResultCode.Success, "", challenge);
        var message = LdapMessage.Decode(bytes);
        var response = Assert.IsType<BindResponse>(message.ProtocolOp);
        Assert.Equal(3, message.MessageId);
        Assert.True(response.Result.IsSuccess);
        Assert.Equal("", response.Result.MatchedDn);
        Assert.Equal(challenge, response.SicilyServerCreds);

        // A UTF-8 matchedDN stays where it is; the Sicily creds are its bytes.
        var text = new BindResponse(new LdapResult { MatchedDn = "NTLM" });
        response = Assert.IsType<BindResponse>(RoundTrip(new LdapMessage(1, text)).ProtocolOp);
        Assert.Equal("NTLM", response.Result.MatchedDn);
        Assert.Null(response.ServerSaslCreds);
        Assert.Equal("NTLM"u8.ToArray(), response.SicilyServerCreds);

        // Only a bind response may carry something else than text there.
        bytes[5] = 0x65;
        Refused(bytes);
    }

    [Fact]
    public void NoticeOfDisconnection()
    {
        var message = RoundTrip(new LdapMessage(
            0,
            new ExtendedResponse(
                new LdapResult(ResultCode.Unavailable, "shutting down"),
                ExtendedOids.NoticeOfDisconnection)));
        Assert.True(message.IsUnsolicited);
        Assert.True(Assert.IsType<ExtendedResponse>(message.ProtocolOp).IsNoticeOfDisconnection);

        // responseName [10] is a primitive context tag.
        Assert.True(message.Encode().AsSpan().IndexOf(new byte[] { 0x8A, 0x16 }) > 0);
    }

    [Fact]
    public void EveryOperationRoundTrips()
    {
        var result = new LdapResult
        {
            ResultCode = ResultCode.Referral,
            MatchedDn = "DC=example,DC=com",
            DiagnosticMessage = "0000202B: RefErr",
            Referral = ["ldap://other.example.com/DC=other,DC=example,DC=com"],
        };
        ProtocolOp[] operations =
        [
            BindRequest.Simple("CN=admin,DC=example,DC=com", "secret"),
            BindRequest.Sasl("GSS-SPNEGO", [0x60, 0x01, 0x00]),
            BindRequest.Sasl("EXTERNAL", null),
            new BindRequest("", new BindAuthentication.SicilyPackageDiscovery([])),
            new BindRequest("NTLM", new BindAuthentication.SicilyNegotiate("NTLMSSP\0\u0001"u8.ToArray())),
            new BindRequest("NTLM", new BindAuthentication.SicilyResponse("NTLMSSP\0\u0003"u8.ToArray())),
            new BindResponse(new LdapResult(ResultCode.SaslBindInProgress), [0xA1, 0x00]),
            new UnbindRequest(),
            new SearchRequest(
                "DC=example,DC=com",
                SearchScope.SubordinateSubtree,
                Filter.Parse("(&(objectCategory=person)(sAMAccountName=adm*))"),
                "cn",
                "memberOf")
            {
                DerefAliases = DerefAliases.DerefAlways,
                SizeLimit = 1000,
                TimeLimit = 30,
                TypesOnly = true,
            },
            new SearchResultEntry(
                "CN=group,DC=example,DC=com",
                [new PartialAttribute("member", "CN=a", "CN=b"), new PartialAttribute("cn", "group")]),
            new SearchResultDone(result),
            new SearchResultReference(["ldap://a.example.com/", "ldap://b.example.com/"]),
            new ModifyRequest(
                "CN=group,DC=example,DC=com",
                [
                    Change.Add("member", "CN=a", "CN=b"),
                    Change.Delete("description"),
                    Change.Replace("cn", "x"),
                    new Change(ModifyOperation.Increment, new PartialAttribute("uidNumber", "1")),
                ]),
            new ModifyResponse(Success),
            new AddRequest("CN=new,DC=example,DC=com", [new PartialAttribute("objectClass", "top", "group")]),
            new AddResponse(new LdapResult(ResultCode.EntryAlreadyExists, "exists")),
            new DelRequest("CN=old,DC=example,DC=com"),
            new DelResponse(Success),
            new ModifyDnRequest("CN=a,DC=example,DC=com", "CN=b", true, "OU=x,DC=example,DC=com"),
            new ModifyDnRequest("CN=a,DC=example,DC=com", "CN=b", false),
            new ModifyDnResponse(Success),
            new CompareRequest("CN=a,DC=example,DC=com", "cn", "a"u8.ToArray()),
            new CompareResponse(new LdapResult(ResultCode.CompareTrue)),
            new AbandonRequest(7),
            ExtendedRequest.StartTls(),
            ExtendedRequest.PasswordModify("u:alice", "old"u8.ToArray(), null),
            new ExtendedResponse(Success, ExtendedOids.WhoAmI, "u:EXAMPLE\\alice"u8.ToArray()),
            new IntermediateResponse("1.3.6.1.4.1.4203.1.9.1.4", [0xA0, 0x00]),
            new IntermediateResponse(),
        ];
        var id = 0;
        foreach (var operation in operations)
        {
            var decoded = RoundTrip(new LdapMessage(++id, operation)).ProtocolOp;
            Assert.Equal(operation.Tag, decoded.Tag);
            Assert.Equal(BerTagClass.Application, decoded.Tag.Class);
            Assert.Equal(operation.GetType().Name, operation.Name.Replace("DN", "Dn", StringComparison.Ordinal));
        }

        var search = Assert.IsType<SearchRequest>(RoundTrip(new LdapMessage(1, operations[8])).ProtocolOp);
        Assert.Equal(
            ("DC=example,DC=com", SearchScope.SubordinateSubtree, DerefAliases.DerefAlways, 1000, 30, true),
            (search.BaseObject, search.Scope, search.DerefAliases,
                search.SizeLimit, search.TimeLimit, search.TypesOnly));
        Assert.Equal(["cn", "memberOf"], search.Attributes);
        var done = Assert.IsType<SearchResultDone>(RoundTrip(new LdapMessage(1, operations[10])).ProtocolOp);
        Assert.Equal(result.Referral, done.Result.Referral);
    }

    [Fact]
    public void ControlsOnMessages()
    {
        var search = new SearchRequest(
            "DC=example,DC=com",
            SearchScope.WholeSubtree,
            Filter.Equal("objectClass", "user"));
        var message = RoundTrip(new LdapMessage(
            5,
            search,
            [Control.Create(PagedResults.FirstPage(500), true), Control.Create(new ShowDeleted())]));
        Assert.Equal(500, message.Controls.Find<PagedResults>()!.Size);
        Assert.Equal([true, false], message.Controls.Select(c => c.Criticality));

        // controls [0] is a constructed context tag after the operation.
        var bytes = message.Encode();
        Assert.Equal([0x30, 0x81], bytes[..2]);
        Assert.Equal(0xA0, bytes[8 + bytes[7]]);
    }

    [Fact]
    public void Streaming()
    {
        var bytes = new LdapMessage(9, new DelRequest("CN=x")).Encode();
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.True(Refused(bytes[..length]).IsIncomplete, $"{length} bytes");
        }

        Assert.False(LdapMessage.TryGetLength([], out _));
        Assert.False(LdapMessage.TryGetLength([0x30], out _));
        Assert.True(LdapMessage.TryGetLength(bytes.AsSpan(0, 2), out var total));
        Assert.Equal(bytes.Length, total);
        Assert.Throws<LdapFormatException>(() => LdapMessage.TryGetLength([0x04, 0x00], out _));

        // Two messages back to back.
        byte[] two = [.. bytes, .. bytes];
        var reader = new BerReader(two, isPartial: true);
        Assert.Equal(9, LdapMessage.Decode(ref reader).MessageId);
        Assert.Equal(9, LdapMessage.Decode(ref reader).MessageId);
        Assert.True(reader.IsEmpty);
        Assert.False(Refused(two).IsIncomplete);

        // An inner length overrunning a complete message is malformed, not incomplete.
        Assert.False(Refused([0x30, 0x06, 0x02, 0x01, 0x01, 0x4A, 0x05, 0x41]).IsIncomplete);
    }

    [Fact]
    public void Rejects()
    {
        // A negative message ID.
        Refused(Hex("30 05 02 01 FF 42 00"));

        // Unknown operations: [APPLICATION 30], and a context tag.
        Refused(Hex("30 05 02 01 01 5E 00"));
        Refused(Hex("30 05 02 01 01 82 00"));

        // DelRequest in the constructed form, BindRequest in the primitive one.
        Refused(Hex("30 05 02 01 01 6A 00"));
        Refused(Hex("30 0C 02 01 01 40 07 02 01 03 04 00 80 00"));

        // Bind version 0.
        Refused(Hex("30 0C 02 01 01 60 07 02 01 00 04 00 80 00"));

        // Message IDs above maxInt (2^31) cannot be decoded, nor negative ones encoded.
        Refused(Hex("30 09 02 05 00 80 00 00 00 42 00"));
        Assert.Throws<ArgumentException>(() => new LdapMessage(-1, new UnbindRequest()).Encode());

        // An unknown scope.
        var search = new LdapMessage(2, SearchRequest.RootDse()).Encode();
        search[11] = 4;
        Refused(search);
    }

    [Fact]
    public void PasswordsAreNotInText()
    {
        var request = BindRequest.Simple("CN=admin", "hunter2");
        Assert.DoesNotContain("hunter2", request.ToString(), StringComparison.Ordinal);
        Assert.Contains("<7 bytes>", request.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(
            "hunter2",
            ModifyRequest.ResetPassword("CN=a", "hunter2").ToString(),
            StringComparison.Ordinal);
    }

    [Fact]
    public void ExtendedValues()
    {
        var cancel = ExtendedRequest.Cancel(42);
        Assert.Equal([0x30, 0x03, 0x02, 0x01, 0x2A], cancel.RequestValue);
        Assert.Equal(42, cancel.DecodeCancel());

        var refresh = ExtendedRequest.TtlRefresh("CN=dyn,DC=example,DC=com", 900);
        Assert.Equal([0x30, 0x1E, 0x80, 0x18], refresh.RequestValue![..4]);
        Assert.Equal(("CN=dyn,DC=example,DC=com", 900u), refresh.DecodeTtlRefresh());
        var response = new ExtendedResponse(Success, null, new TtlRefreshResponse(2000).EncodeValue());
        Assert.Equal(2000u, TtlRefreshResponse.Decode(response).ResponseTtl);
        response = response with { ResponseValue = Hex("30 04 81 02 03 84") };
        Assert.Equal(900u, TtlRefreshResponse.Decode(response).ResponseTtl);

        response = response with { ResponseValue = Hex("30 04 80 02 70 77") };
        Assert.Equal("pw"u8.ToArray(), PasswordModifyResponse.Decode(response).GeneratedPassword);
        Assert.Null(PasswordModifyResponse.Decode(new ExtendedResponse(Success)).GeneratedPassword);

        response = response with { ResponseValue = "u:EXAMPLE\\alice"u8.ToArray() };
        Assert.Equal("u:EXAMPLE\\alice", response.DecodeWhoAmI());
        Assert.Equal("", new ExtendedResponse(Success).DecodeWhoAmI());
        Assert.Throws<LdapFormatException>(() => new ExtendedRequest(ExtendedOids.Cancel).DecodeCancel());
    }

    [Fact]
    public void Batches()
    {
        LdapMessage[] requests = [new(1, new DelRequest("CN=a")), new(2, new DelRequest("CN=b"))];
        var decoded = ExtendedRequest.Batch(requests).DecodeBatch();
        Assert.Equal(["CN=a", "CN=b"], decoded.Select(m => ((DelRequest)m.ProtocolOp).Entry));

        var failure = new LdapResult(ResultCode.NoSuchObject, "gone");
        var responses = new BatchResponse([new(1, new DelResponse(Success)), new(2, new DelResponse(failure))]);
        var response = new ExtendedResponse(Success, null, responses.EncodeValue());
        var wrapped = BatchResponse.Decode(response);
        Assert.Equal(2, wrapped.Messages.Count);
        Assert.Equal(
            (2, ResultCode.NoSuchObject),
            (wrapped.Failure!.Value.MessageId, wrapped.Failure.Value.Result.ResultCode));

        // The messages unwrapped, as MS-ADTS writes the structure, decode too.
        var writer = new BerWriter();
        using (writer.WriteConstructed(BerTag.Sequence))
        {
            new LdapMessage(1, new DelResponse(Success)).Encode(writer);
            new LdapMessage(2, new DelResponse(Success)).Encode(writer);
        }

        var unwrapped = BatchResponse.Decode(response with { ResponseValue = writer.ToArray() });
        Assert.Equal([1, 2], unwrapped.Messages.Select(m => m.MessageId));
        Assert.Null(unwrapped.Failure);
    }

    [Fact]
    public void ResultCodes()
    {
        Assert.Equal("invalidCredentials (49)", ResultCode.InvalidCredentials.ToString());
        Assert.Equal("result code 9999", new ResultCode(9999).ToString());
        Assert.True(ResultCode.Success.IsSuccess);
        Assert.False(ResultCode.Referral.IsSuccess);
        var message = RoundTrip(new LdapMessage(1, new DelResponse(new LdapResult(new ResultCode(9999)))));
        Assert.Equal(new ResultCode(9999), ((DelResponse)message.ProtocolOp).Result.ResultCode);
    }

    [Fact]
    public void RangeDescriptions()
    {
        static (string, ValueRange)? Parse(string description) =>
            ValueRange.TryParseDescription(description, out var name, out var range) ? (name, range) : null;

        Assert.Equal(("member", ValueRange.Sized(0, 1500)), Parse("member;range=0-1499"));
        Assert.Equal(("member", ValueRange.From(1500)), Parse("member;Range=1500-*"));
        Assert.Equal(("member;binary", new ValueRange(3, 4)), Parse("member;binary;range=3-4"));
        Assert.Null(Parse("member"));
        Assert.Null(Parse("range=0-1"));
        Assert.Null(Parse("member;range=x-1"));
        Assert.Equal("member;range=2-3", ValueRange.Sized(2, 2).Describe("member"));
        Assert.Equal("member;range=4-*", ValueRange.From(4).Describe("member"));
    }

    [Fact]
    public void RangedAttributes()
    {
        // An empty `member` next to `member;range=0-1` is not "no members".
        var entry = new SearchResultEntry(
            "CN=Group",
            [
                new PartialAttribute("cn", "g"),
                new PartialAttribute("member"),
                new PartialAttribute("member;range=0-1", "CN=a", "CN=b"),
            ]);
        var (attribute, range) = entry.RangedAttribute("Member")!.Value;
        Assert.Equal(["CN=a", "CN=b"], attribute.StringValues);
        Assert.Equal(new ValueRange(0, 1), range);
        Assert.Equal(ValueRange.From(0), entry.RangedAttribute("cn")!.Value.Range);
        Assert.Null(entry.RangedAttribute("mail"));
        Assert.Equal("g"u8.ToArray(), entry.Attribute("CN")!.FirstValue);
    }

    /// <summary>Decoding any bytes returns a message or a format error, never anything else.</summary>
    [Fact]
    public void MutatedMessagesFailCleanly()
    {
        var random = new Random(20261222);
        byte[][] seeds =
        [
            new LdapMessage(
                5,
                new SearchRequest(
                    "DC=x",
                    SearchScope.WholeSubtree,
                    Filter.Parse("(&(a=b*c*d)(!(x:dn:1.2:=y))(z=*))"), "cn"),
                [Control.Create(PagedResults.FirstPage(5)), Control.Create(new VerifyName("gc"))]).Encode(),
            new LdapMessage(1, new BindResponse(new LdapResult { Referral = ["ldap://a/"] }, [1, 2])).Encode(),
            new LdapMessage(1, ModifyRequest.ChangePassword("CN=a", "old", "new")).Encode(),
            new LdapMessage(1, ExtendedRequest.Batch([new(1, new DelRequest("CN=a"))])).Encode(),
        ];
        for (var i = 0; i < 20_000; i++)
        {
            var bytes = (byte[])seeds[i % seeds.Length].Clone();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            try
            {
                var message = LdapMessage.Decode(bytes);
                _ = message.ToString();
                foreach (var control in message.Controls)
                {
                    control.ValueAs<PagedResults>();
                    control.ValueAs<VerifyName>();
                }

                LdapMessage.Decode(message.Encode());
                (message.ProtocolOp as ExtendedRequest)?.DecodeBatch();
            }
            catch (LdapFormatException)
            {
            }
        }
    }

    /// <summary>Values that are not text, and the first one that is.</summary>
    [Fact]
    public void ChangesWithBinaryValues()
    {
        byte[] value = [0xff, 0];
        foreach (var (change, operation) in new[]
        {
            (Change.Add("a", value), ModifyOperation.Add),
            (Change.Delete("a", value), ModifyOperation.Delete),
            (Change.Replace("a", value), ModifyOperation.Replace),
        })
        {
            Assert.Equal(operation, change.Operation);
            Assert.Equal([value], change.Modification.Values);
        }

        // Without values, the attribute itself goes.
        Assert.Empty(Change.Delete("a").Modification.Values);
        var entry = new SearchResultEntry("CN=x", [new("a", [value, "text"u8.ToArray()]), new("b")]);
        Assert.Equal(["text", null, null], new[] { "A", "b", "c" }.Select(entry.FirstText));
    }
}
