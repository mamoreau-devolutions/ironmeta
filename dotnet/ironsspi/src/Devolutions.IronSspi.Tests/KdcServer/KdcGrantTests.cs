using Devolutions.IronSspi.KdcServer;
using Devolutions.IronSspi.Kerberos;
using Xunit;
using static Devolutions.IronSspi.Tests.KdcServer.KdcExchange;

namespace Devolutions.IronSspi.Tests.KdcServer;

/// <summary>The TGS exchange, as in the tests of the KDC of sspi-rs.</summary>
public sealed class KdcGrantTests
{
    private const uint EncryptInSessionKey = 8;
    private const string UserPrincipalName = "user@example.com";
    private const string Database = "MSSQLSvc/gateway.example.com:1433";

    private static readonly string[] s_services = [$"TERMSRV/{Host}", Database, "ldap/dc.example.com/example.com"];

    [Fact]
    public void GivesATicketForTheService()
    {
        var granting = new GrantingTicket();
        using var kdc = Create();

        var (reply, part) = Grant(kdc, RequestBuilder.Grant(), granting);

        Assert.Equal(Nonce, part.Nonce);
        Assert.Equal(Service.Components, part.Service.Components);
        Assert.Equal(Realm, part.Realm);
        Assert.Equal([User], reply.Client.Components);
        Assert.Equal(Realm, reply.ClientRealm);
        Assert.Equal(Service.Components, reply.Ticket.Service.Components);
        using var ticket = OpenTicket(reply.Ticket, ServiceKey);
        Assert.Equal(part.SessionKey.Value.ToArray(), ticket.SessionKey.Value.ToArray());
        Assert.Equal([User], ticket.Client.Components);
        Assert.Equal(Realm, ticket.ClientRealm);

        // The first authentication, and the start of this ticket.
        Assert.Equal(granting.AuthenticationTime, ticket.AuthenticationTime);
        Assert.Equal(granting.AuthenticationTime, part.AuthenticationTime);
        Assert.InRange((DateTimeOffset.UtcNow - part.StartTime).TotalSeconds, -1, 30);
        Assert.Equal(part.StartTime, ticket.StartTime);
    }

    [Fact]
    public void AnswersWithTheKeyOfTheClient()
    {
        var granting = new GrantingTicket { Subkey = Fill(0x44) };
        using var kdc = Create();
        using var subkey = Key(granting.Subkey);

        var answer = kdc.Answer(RequestBuilder.Grant().Encode(granting));

        _ = ReadReply(answer, KdcReply.TicketGranting, subkey, KeyUsage.TicketGrantingReplyWithSubkey);
    }

    [Fact]
    public void KeepsHowTheClientWasAuthenticated()
    {
        // INITIAL, PRE-AUTHENT and HW-AUTHENT, then options that no ticket is given with.
        var granting = new GrantingTicket { Flags = 0x00700000 };
        var request = RequestBuilder.Grant();
        request.Options = 0x40800000;
        using var kdc = Create();

        var (reply, part) = Grant(kdc, request, granting);

        using var ticket = OpenTicket(reply.Ticket, ServiceKey);
        Assert.Equal(0x00300000u, ticket.Flags);
        Assert.Equal(ticket.Flags, part.Flags);
    }

    [Theory]
    [InlineData(600, 3600, 600)]
    [InlineData(24 * 3600, 24 * 3600, 3600)]
    [InlineData(3600, 1800, 1800)]
    public void EndsNoLaterThanTheFirstTicket(int granting, int requested, int expected)
    {
        var request = RequestBuilder.Grant();
        request.Till = DateTimeOffset.UtcNow.AddSeconds(requested);
        using var kdc = Create();

        var (reply, _) = Grant(kdc, request, new() { EndTime = DateTimeOffset.UtcNow.AddSeconds(granting) });

        using var ticket = OpenTicket(reply.Ticket, ServiceKey);
        Assert.InRange((ticket.EndTime - DateTimeOffset.UtcNow).TotalSeconds, expected - 30, expected);
    }

    [Fact]
    public void ChoosesTheTypeOfTheNewKeyOnly()
    {
        var request = RequestBuilder.Grant();
        request.Types = [17];
        using var kdc = Create();

        var (reply, part) = Grant(kdc, request, new());

        Assert.Equal(18, reply.Part.EncryptionType);
        Assert.Equal(17, part.SessionKey.Type.Id);
    }

    [Fact]
    public void TakesTheClientFromTheTicket()
    {
        // A type of name says nothing.
        var granting = new GrantingTicket { ProofClient = new(PrincipalName.Enterprise, [User]) };
        var request = RequestBuilder.Grant();
        request.Realm = "example.com";
        using var kdc = Create();

        var (reply, _) = Grant(kdc, request, granting);

        using var ticket = OpenTicket(reply.Ticket, ServiceKey);
        Assert.Equal((Realm, Realm), (reply.ClientRealm, ticket.ClientRealm));
    }

    [Theory]
    [InlineData("starts now")]
    [InlineData("starts soon")]
    [InlineData("started")]
    [InlineData("authenticated soon")]
    [InlineData("client is late")]
    public void AcceptsAClockThatIsOff(string what)
    {
        var now = DateTimeOffset.UtcNow;
        var granting = what switch
        {
            "starts now" => new GrantingTicket { AuthenticationTime = now },
            "starts soon" => new GrantingTicket { StartTime = now.AddSeconds(100) },
            "started" => new GrantingTicket { StartTime = now.AddSeconds(-600) },
            "authenticated soon" => new GrantingTicket { AuthenticationTime = now.AddSeconds(100) },
            _ => new GrantingTicket { ProofTime = now.AddSeconds(-200) },
        };
        using var kdc = Create();

        _ = Grant(kdc, RequestBuilder.Grant(), granting);
    }

    [Theory]
    [InlineData("other realm", 68)]
    [InlineData("other version", 3)]
    [InlineData("other message type", 40)]
    [InlineData("no service", 7)]
    [InlineData("other class", 7)]
    [InlineData("other host", 7)]
    [InlineData("RC4 only", 14)]
    [InlineData("late start", 10)]
    [InlineData("past end", 11)]
    [InlineData("option 20000000", 13)]
    [InlineData("option 08000000", 13)]
    [InlineData("option 02000000", 13)]
    [InlineData("option 00000008", 13)]
    [InlineData("option 00000002", 13)]
    [InlineData("option 00000001", 13)]
    [InlineData("no additional ticket", 13)]
    public void RefusesARequest(string what, int code)
    {
        var request = RequestBuilder.Grant();
        switch (what)
        {
            case "other realm":
                request.Realm = "OTHER.COM";
                break;
            case "other version":
                request.Version = 4;
                break;
            case "other message type":
                request.MessageType = KdcRequest.Authentication;
                break;
            case "no service":
                request.Service = null;
                break;
            case "other class":
                request.Service = new(PrincipalName.Service, ["HTTP", Host]);
                break;
            case "other host":
                request.Service = new(PrincipalName.Service, ["TERMSRV", "other.example.com"]);
                break;
            case "RC4 only":
                request.Types = [23];
                break;
            case "late start":
                request.From = DateTimeOffset.UtcNow.AddHours(1);
                break;
            case "past end":
                request.Till = DateTimeOffset.UtcNow.AddMinutes(-10);
                break;
            case "no additional ticket":
                request.Options = EncryptInSessionKey;
                request.AdditionalTickets = [];
                break;
            default:
                request.Options = Convert.ToUInt32(what[^8..], 16);
                break;
        }

        Assert.Equal(code, Refuse(request, new()));
    }

    [Theory]
    [InlineData("no data", 25)]
    [InlineData("other data", 25)]
    [InlineData("malformed data", 24)]
    [InlineData("changed body", 41)]
    public void RefusesARequestWithoutItsProof(string what, int code)
    {
        var request = RequestBuilder.Grant();
        var proof = new GrantingTicket().Prove(request.EncodeBody());
        request.Data = what switch
        {
            "no data" => null,
            "other data" => [new(PreAuthenticationData.EncryptedTimestamp, [])],
            "malformed data" => [new(PreAuthenticationData.TicketGrantingRequest, [0xDE, 0xAD])],
            _ => [proof],
        };
        request.Nonce++;
        using var kdc = Create();

        Assert.Equal(code, ReadError(kdc.Answer(request.Encode())).Code);
    }

    [Theory]
    [InlineData("other client", 36)]
    [InlineData("other realm of the client", 36)]
    [InlineData("client is late", 37)]
    [InlineData("client is early", 37)]
    [InlineData("no checksum", 50)]
    [InlineData("other checksum", 50)]
    [InlineData("proof with another key", 41)]
    [InlineData("proof of DES3", 14)]
    [InlineData("subkey of DES3", 14)]
    [InlineData("subkey of wrong length", 24)]
    [InlineData("expired", 32)]
    [InlineData("just expired", 11)]
    [InlineData("authenticated later", 33)]
    [InlineData("starts later", 33)]
    [InlineData("invalid", 33)]
    [InlineData("other version of the ticket", 39)]
    [InlineData("ticket of another realm", 68)]
    [InlineData("ticket for a service", 7)]
    [InlineData("ticket with another key", 41)]
    [InlineData("ticket of DES3", 14)]
    [InlineData("ticket of AES-128", 41)]
    public void RefusesATicket(string what, int code) => Assert.Equal(code, Refuse(RequestBuilder.Grant(), Spoil(what)));

    [Theory]
    [InlineData("expired", 32)]
    [InlineData("invalid", 33)]
    [InlineData("ticket of another realm", 68)]
    [InlineData("ticket for a service", 7)]
    [InlineData("ticket with another key", 41)]
    public void RefusesAnAdditionalTicket(string what, int code)
    {
        var request = RequestBuilder.Grant();
        request.Options = EncryptInSessionKey;
        request.AdditionalTickets = [Spoil(what).EncodeTicket()];

        Assert.Equal(code, Refuse(request, new(), UserPrincipalName));
    }

    [Theory]
    [InlineData(UserPrincipalName, 18, true)]
    [InlineData("USER@EXAMPLE.COM", 18, false)]
    [InlineData(UserPrincipalName, 17, true)]
    public void EncryptsWithTheKeyOfTheAdditionalTicket(string serviceUser, int type, bool hasServiceKey)
    {
        var user = new GrantingTicket
        {
            KeyType = EncryptionType.Find(type)!,
            SessionKey = Fill(0x55, EncryptionType.Find(type)!.KeyLength),
        };
        var request = RequestBuilder.Grant();
        request.Options = EncryptInSessionKey;
        request.Service = new(PrincipalName.Service, Database.Split('/'));
        request.AdditionalTickets = [user.EncodeTicket()];
        using var kdc = Create(serviceUser, hasServiceKey, s_services);

        var (reply, _) = Grant(kdc, request, new());

        Assert.Equal(type, reply.Ticket.Part.EncryptionType);
        using var key = user.CreateSessionKey();
        using var ticket = KdcExchange.OpenTicket(reply.Ticket, key);
        Assert.Equal([User], ticket.Client.Components);
    }

    /// <summary>Otherwise a client could choose the key of the ticket.</summary>
    [Theory]
    [InlineData(null, 13)]
    [InlineData("service@example.com", 26)]
    public void RefusesTheTicketOfAnotherUserThanTheServices(string? serviceUser, int code)
    {
        var request = RequestBuilder.Grant();
        request.Options = EncryptInSessionKey;
        request.AdditionalTickets = [new GrantingTicket().EncodeTicket()];

        Assert.Equal(code, Refuse(request, new(), serviceUser));
    }

    [Fact]
    public void NeedsAKeyForTheService()
    {
        using var kdc = Create(hasServiceKey: false);

        Assert.Equal(60, ReadError(kdc.Answer(RequestBuilder.Grant().Encode(new GrantingTicket()))).Code);
    }

    [Theory]
    [InlineData("MSSQLSvc/gateway.example.com:1433", true)]
    [InlineData("mssqlsvc/GATEWAY.example.com:1433", true)]
    [InlineData("ldap/dc.example.com/example.com", true)]
    [InlineData("MSSQLSvc/gateway.example.com:1434", false)]
    [InlineData("MSSQLSvc/gateway.example.com", false)]
    [InlineData("TERMSRV/gateway.example.com:1433", false)]
    [InlineData("ldap/dc.example.com", false)]
    [InlineData("ldap/other.example.com", false)]
    [InlineData("TERMSRV/gateway.example.com/extra", false)]
    [InlineData("cifs/gateway.example.com", false)]
    public void KnowsItsServicesOnly(string name, bool isKnown)
    {
        var request = RequestBuilder.Grant();

        // A type of name says nothing.
        request.Service = new(PrincipalName.Principal, name.Split('/'));
        using var kdc = Create(null, true, s_services);
        var granting = new GrantingTicket();

        if (isKnown)
        {
            var (reply, _) = Grant(kdc, request, granting);
            OpenTicket(reply.Ticket, ServiceKey).Dispose();
        }
        else
        {
            Assert.Equal(7, ReadError(kdc.Answer(request.Encode(granting))).Code);
        }
    }

    private static GrantingTicket Spoil(string what)
    {
        var now = DateTimeOffset.UtcNow;
        return what switch
        {
            "other client" => new() { ProofClient = new(PrincipalName.Principal, ["mallory"]) },
            "other realm of the client" => new() { ProofRealm = "OTHER.COM" },
            "client is late" => new() { ProofTime = now - MaxSkew - TimeSpan.FromMinutes(1) },
            "client is early" => new() { ProofTime = now + MaxSkew + TimeSpan.FromMinutes(1) },
            "no checksum" => new() { HasChecksum = false },
            "other checksum" => new() { ChecksumType = 1 },
            "proof with another key" => new() { ProofKey = Fill(0x99) },
            "proof of DES3" => new() { RawProof = new EncryptedData(16, [0]) },
            "subkey of DES3" => new() { Subkey = Fill(0x44, 24), SubkeyType = 16 },
            "subkey of wrong length" => new() { Subkey = Fill(0x44, 5) },
            "expired" => new() { EndTime = now - MaxSkew - TimeSpan.FromMinutes(1) },
            "just expired" => new() { EndTime = now - MaxSkew + TimeSpan.FromSeconds(100) },
            "authenticated later" => new() { AuthenticationTime = now.AddHours(1) },
            "starts later" => new() { StartTime = now.AddHours(1) },
            "invalid" => new() { Flags = 0x01000000 },
            "other version of the ticket" => new() { TicketVersion = 4 },
            "ticket of another realm" => new() { TicketRealm = "OTHER.COM" },
            "ticket for a service" => new() { Service = new(PrincipalName.Service, ["host", Realm]) },
            "ticket with another key" => new() { TicketKey = Fill(0x99) },
            "ticket of DES3" => new() { RawTicketPart = new EncryptedData(16, [0]) },
            "ticket of AES-128" => new() { RawTicketPart = new EncryptedData(17, new byte[100]) },
            _ => throw new ArgumentOutOfRangeException(nameof(what)),
        };
    }

    private static TicketPart OpenTicket(Ticket ticket, byte[] key)
    {
        using var value = Key(key);
        return KdcExchange.OpenTicket(ticket, value);
    }

    private static (KdcReply Reply, ReplyPart Part) Grant(
        KeyDistributionCenter kdc, RequestBuilder request, GrantingTicket ticket)
    {
        using var key = ticket.CreateSessionKey();
        return ReadReply(
            kdc.Answer(request.Encode(ticket)), KdcReply.TicketGranting, key, KeyUsage.TicketGrantingReply);
    }

    private static int Refuse(RequestBuilder request, GrantingTicket ticket, string? serviceUser = null)
    {
        using var kdc = Create(serviceUser);
        return ReadError(kdc.Answer(request.Encode(ticket))).Code;
    }
}
