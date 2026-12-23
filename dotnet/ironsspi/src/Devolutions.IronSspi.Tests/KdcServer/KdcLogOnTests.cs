using System.Formats.Asn1;
using Devolutions.IronSspi.KdcServer;
using Devolutions.IronSspi.Kerberos;
using Xunit;
using static Devolutions.IronSspi.Tests.KdcServer.KdcExchange;

namespace Devolutions.IronSspi.Tests.KdcServer;

/// <summary>The AS exchange, as in the tests of the KDC of sspi-rs.</summary>
public sealed class KdcLogOnTests
{
    private const uint Forwardable = 0x40000000;
    private const uint Renewable = 0x00800000;

    [Fact]
    public void GivesATicketForThePassword()
    {
        var (reply, part) = LogOn(RequestBuilder.LogOn());

        Assert.Equal(Nonce, part.Nonce);
        Assert.Equal(Realm, part.Realm);
        Assert.Equal(["krbtgt", Realm], part.Service.Components);
        Assert.Equal(Realm, reply.ClientRealm);
        Assert.Equal([User], reply.Client.Components);
        using var ticket = OpenTicket(reply.Ticket);
        Assert.Equal(part.SessionKey.Value.ToArray(), ticket.SessionKey.Value.ToArray());
        Assert.Equal([User], ticket.Client.Components);
        Assert.Equal(Realm, ticket.ClientRealm);

        // INITIAL and PRE-AUTHENT.
        Assert.Equal(0x00600000u, ticket.Flags);
        Assert.Equal(ticket.Flags, part.Flags);
        Assert.Equal(Salt, Assert.Single(ReadKeyInfo(reply.Data)).Salt);
    }

    [Theory]
    [InlineData(17, 16)]
    [InlineData(18, 32)]
    public void UsesTheTypeOfTheRequest(int id, int keyLength)
    {
        var type = EncryptionType.Find(id)!;
        using var key = UserKey(type);
        var request = new RequestBuilder { Data = [Timestamp(key)], Types = [id] };

        var (reply, part) = LogOn(request, id);

        Assert.Equal(id, reply.Part.EncryptionType);
        Assert.Equal(id, part.SessionKey.Type.Id);
        Assert.Equal(keyLength, part.SessionKey.Value.Length);
    }

    /// <summary>RC4 is not supported, and not every service has a key for HMAC-SHA2.</summary>
    [Theory]
    [InlineData(18, 23, 18, 17)]
    [InlineData(17, 20, 19, 17, 18)]
    [InlineData(18, 18, 17)]
    public void TakesTheFirstTypeOfTheListThatItSupports(int expected, params int[] types)
    {
        // The type of the timestamp does not matter.
        using var key = UserKey(EncryptionType.Aes128Sha1);
        var request = new RequestBuilder { Data = [Timestamp(key)], Types = types };

        Assert.Equal(expected, LogOn(request, expected).Reply.Part.EncryptionType);
    }

    [Theory]
    [InlineData(PrincipalName.Enterprise, "user@example.com", "EXAMPLE.COM")]
    [InlineData(PrincipalName.Enterprise, "USER@Example.com", "EXAMPLE.COM")]
    [InlineData(PrincipalName.Principal, "USER", "example.com")]
    public void KnowsAUserInAnyCase(int type, string name, string realm)
    {
        var request = RequestBuilder.LogOn();
        request.Client = new PrincipalName(type, [name]);
        request.Realm = realm;
        request.Service = PrincipalName.OfTicketGranting(realm);

        _ = LogOn(request);
    }

    /// <summary>Names are in UTF-8, and have no case (MS-KILE 3.1.5.7).</summary>
    [Theory]
    [InlineData("élise")]
    [InlineData("ÉLISE")]
    public void KnowsAUserOutsideAscii(string name)
    {
        const string salt = "EXAMPLE.COMélise";
        using var kdc = new KeyDistributionCenter(new KdcOptions
        {
            Realm = Realm,
            Users = [new KdcUser { UserPrincipalName = "élise@example.com", Password = Password, Salt = salt }],
            Services = [],
            TicketGrantingKey = TicketGrantingKey,
            ServiceKey = ServiceKey,
        });
        var client = new PrincipalName(PrincipalName.Principal, [name]);

        var error = ReadError(kdc.Answer(new RequestBuilder { Client = client }.Encode()));
        Assert.Equal(KerberosErrorCode.PreAuthenticationRequired, error.Code);
        Assert.Equal(salt, Assert.Single(ReadKeyInfo(PreAuthenticationData.Decode(error.Data))).Salt);

        using var key = EncryptionType.Aes256Sha1.DeriveKey(Password, salt, default);
        var answer = kdc.Answer(new RequestBuilder { Client = client, Data = [Timestamp(key)] }.Encode());
        var (reply, _) = ReadReply(answer, KdcReply.Authentication, key, KeyUsage.AuthenticationReply);
        Assert.Equal([name], reply.Client.Components);
    }

    [Fact]
    public void RefusesAnotherPassword()
    {
        using var key = EncryptionType.Aes256Sha1.DeriveKey("wrong", Salt, default);

        Assert.Equal(24, Refuse(new RequestBuilder { Data = [Timestamp(key)] }).Code);
    }

    [Fact]
    public void DoesNotGiveWhatTheOptionsAskFor()
    {
        var request = RequestBuilder.LogOn();
        request.Options = Forwardable | Renewable;

        using var ticket = OpenTicket(LogOn(request).Reply.Ticket);

        Assert.Equal(0u, ticket.Flags & (Forwardable | Renewable));
    }

    [Fact]
    public void RepeatsTheAddressesAndTheNumberOfTheClient()
    {
        var addresses = KerberosAsn.Write(writer =>
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0, 20);
                writer.WriteOctets(1, "WORKSTATION"u8.ToArray());
            }
        });
        var request = RequestBuilder.LogOn();
        request.Addresses = addresses;

        // Some have it as a signed number.
        request.Nonce = -2;

        var part = LogOn(request).Part;

        Assert.Equal(addresses, part.Addresses);
        Assert.Equal(unchecked((uint)-2), part.Nonce);
    }

    [Theory]
    [InlineData(24 * 3600, 3600)]
    [InlineData(1800, 1800)]
    public void LimitsTheLifetime(int requested, int expected)
    {
        var request = RequestBuilder.LogOn();
        request.Till = DateTimeOffset.UtcNow.AddSeconds(requested);

        var lifetime = LogOn(request).Part.EndTime - DateTimeOffset.UtcNow;

        Assert.InRange(lifetime.TotalSeconds, expected - 30, expected);
    }

    [Theory]
    [InlineData(-200, true)]
    [InlineData(200, true)]
    [InlineData(-400, false)]
    [InlineData(400, false)]
    public void ComparesTheClocks(int seconds, bool isAccepted)
    {
        using var key = UserKey(EncryptionType.Aes256Sha1);
        var request = new RequestBuilder { Data = [Timestamp(key, DateTimeOffset.UtcNow.AddSeconds(seconds))] };

        if (isAccepted)
        {
            _ = LogOn(request);
        }
        else
        {
            Assert.Equal(37, Refuse(request).Code);
        }
    }

    [Fact]
    public void TakesAStartWithinTheSkewForNow()
    {
        var request = RequestBuilder.LogOn();
        request.From = DateTimeOffset.UtcNow.AddSeconds(100);

        Assert.InRange((LogOn(request).Part.StartTime - DateTimeOffset.UtcNow).TotalSeconds, -30, 1);
    }

    [Theory]
    [InlineData("no data", 25)]
    [InlineData("other data", 25)]
    [InlineData("unknown user", 6)]
    [InlineData("unknown type of name", 6)]
    [InlineData("name with two parts", 6)]
    [InlineData("no user", 6)]
    [InlineData("other realm", 68)]
    [InlineData("other service", 7)]
    [InlineData("no service", 7)]
    [InlineData("RC4 only", 14)]
    [InlineData("malformed timestamp", 24)]
    [InlineData("timestamp of unknown type", 14)]
    [InlineData("timestamp of DES3", 14)]
    [InlineData("short timestamp", 24)]
    [InlineData("other version", 3)]
    [InlineData("other message type", 40)]
    [InlineData("late start", 10)]
    [InlineData("past end", 11)]
    [InlineData("option 20000000", 13)]
    [InlineData("option 08000000", 13)]
    [InlineData("option 02000000", 13)]
    [InlineData("option 00000008", 13)]
    [InlineData("option 00000002", 13)]
    [InlineData("option 00000001", 13)]
    public void Refuses(string what, int code)
    {
        var request = RequestBuilder.LogOn();
        switch (what)
        {
            case "no data":
                request.Data = null;
                break;
            case "other data":
                request.Data = [new(PreAuthenticationData.TicketGrantingRequest, [])];
                break;
            case "unknown user":
                request.Client = new(PrincipalName.Principal, ["nobody"]);
                break;
            case "unknown type of name":
                request.Client = new(0x7F, [User]);
                break;
            case "name with two parts":
                request.Client = new(PrincipalName.Principal, [User, "admin"]);
                break;
            case "no user":
                request.Client = null;
                break;
            case "other realm":
                request.Realm = "OTHER.COM";
                break;
            case "other service":
                request.Service = new(PrincipalName.Service, ["host", Realm]);
                break;
            case "no service":
                request.Service = null;
                break;
            case "RC4 only":
                request.Types = [23];
                break;
            case "malformed timestamp":
                request.Data = [new(PreAuthenticationData.EncryptedTimestamp, [0xDE, 0xAD])];
                break;
            case "timestamp of unknown type":
                request.Data = [WriteTimestamp(99, new byte[32])];
                break;
            case "timestamp of DES3":
                request.Data = [WriteTimestamp(16, [0])];
                break;
            case "short timestamp":
                request.Data = [WriteTimestamp(18, [0])];
                break;
            case "other version":
                request.Version = 4;
                break;
            case "other message type":
                request.MessageType = KdcRequest.TicketGranting;
                break;
            case "late start":
                request.From = DateTimeOffset.UtcNow.AddHours(1);
                break;
            case "past end":
                request.Till = DateTimeOffset.UtcNow.AddMinutes(-10);
                break;
            default:
                request.Options = Convert.ToUInt32(what[^8..], 16);
                break;
        }

        Assert.Equal(code, Refuse(request).Code);
    }

    [Fact]
    public void TellsHowToMakeTheKey()
    {
        var error = Refuse(new RequestBuilder());

        Assert.Equal(25, error.Code);
        Assert.InRange((DateTimeOffset.UtcNow - error.ServerTime).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(30));
        var data = PreAuthenticationData.Decode(error.Data);
        Assert.Contains(data, static item => item.Type == PreAuthenticationData.EncryptedTimestamp);
        var info = Assert.Single(ReadKeyInfo(data));
        Assert.Equal((18, Salt), (info.Type, info.Salt));
    }

    [Fact]
    public void TellsNothingOfAnUnknownUser()
    {
        using var kdc = Create();
        var request = new RequestBuilder { Client = new(PrincipalName.Principal, ["nobody"]), Service = null };

        var answer = kdc.Answer(request.Encode());

        Assert.Null(ReadError(answer).Data);
        var fields = KerberosAsn.ReadMessage(answer, KerberosError.MessageType);
        for (var tag = 0; tag < 9; tag++)
        {
            fields.Skip(tag);
        }

        Assert.Equal(Realm, fields.ReadText(9));
        Assert.Equal(["krbtgt", Realm], PrincipalName.Read(fields, 10).Components);
    }

    private static PreAuthenticationData WriteTimestamp(int type, byte[] cipher)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        new EncryptedData(type, cipher).Write(writer);
        return new PreAuthenticationData(PreAuthenticationData.EncryptedTimestamp, writer.Encode());
    }

    private static List<EncryptionTypeInfo> ReadKeyInfo(List<PreAuthenticationData> data) => EncryptionTypeInfo.Decode(
        data.Single(static item => item.Type == PreAuthenticationData.EncryptionTypeInfo).Value);

    private static TicketPart OpenTicket(Ticket ticket)
    {
        using var key = Key(TicketGrantingKey);
        return KdcExchange.OpenTicket(ticket, key);
    }

    private static (KdcReply Reply, ReplyPart Part) LogOn(RequestBuilder request, int type = 18)
    {
        using var kdc = Create();
        using var key = UserKey(EncryptionType.Find(type)!);
        return ReadReply(kdc.Answer(request.Encode()), KdcReply.Authentication, key, KeyUsage.AuthenticationReply);
    }

    private static KerberosError Refuse(RequestBuilder request)
    {
        using var kdc = Create();
        return ReadError(kdc.Answer(request.Encode()));
    }
}
