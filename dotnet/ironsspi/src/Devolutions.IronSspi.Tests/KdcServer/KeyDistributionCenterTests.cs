using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kdc;
using Devolutions.IronSspi.KdcServer;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;
using static Devolutions.IronSspi.Tests.KdcServer.KdcExchange;

namespace Devolutions.IronSspi.Tests.KdcServer;

public sealed class KeyDistributionCenterTests
{
    [Fact]
    public void AnswersThroughAKdcProxy()
    {
        using var kdc = Create();

        var reply = kdc.AnswerProxyMessage(KdcProxyClient.EncodeRequest(new RequestBuilder().Encode(), Realm));

        Assert.Equal(25, ReadError(KdcProxyClient.DecodeReply(reply).ToArray()).Code);
        var fields = KerberosAsn.ReadSequence(reply);
        fields.Skip(0);
        Assert.Equal(Realm, fields.ReadText(1));
        Assert.False(fields.HasData);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    [InlineData(null)]
    public void ProxyMessagesNeedTheirLength(int? difference)
    {
        using var kdc = Create();
        var message = new RequestBuilder().Encode();
        var framed = new byte[sizeof(int) + message.Length];
        BinaryPrimitives.WriteInt32BigEndian(framed, message.Length + (difference ?? 0));
        message.CopyTo(framed, sizeof(int));
        var request = KerberosAsn.Write(writer => writer.WriteOctets(0, difference is null ? [0, 0, 1] : framed));

        _ = Assert.Throws<WireFormatException>(() => kdc.AnswerProxyMessage(request));
        _ = Assert.Throws<WireFormatException>(() => kdc.AnswerProxyMessage(new byte[] { 0x30, 0x03, 0xDE }));
    }

    [Fact]
    public void AnswersGarbageWithAnError()
    {
        using var kdc = Create();

        foreach (var message in new byte[][] { [], [0xDE, 0xAD, 0xBE, 0xEF], [0x6A, 0x02, 0x30, 0x00], [0x60, 0x80] })
        {
            Assert.Equal(60, ReadError(kdc.Answer(message)).Code);
        }
    }

    /// <summary>Whatever a byte is changed to, and wherever a message is cut, there is an answer.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnswersAlteredRequests(bool grants)
    {
        using var kdc = Create("user@example.com");
        var ticket = new GrantingTicket();
        var request = grants ? RequestBuilder.Grant() : RequestBuilder.LogOn();
        if (grants)
        {
            request.Options = KdcRequestBody.EncryptInSessionKey;
            request.AdditionalTickets = [ticket.EncodeTicket()];
        }

        var message = grants ? request.Encode(ticket) : request.Encode();
        for (var i = 0; i < message.Length; i++)
        {
            _ = Assert.NotNull(KerberosAsn.GetMessageType(kdc.Answer(message.AsMemory(0, i))));
            foreach (var change in new byte[] { 0x01, 0x80, 0xFF })
            {
                var altered = message.ToArray();
                altered[i] ^= change;
                _ = Assert.NotNull(KerberosAsn.GetMessageType(kdc.Answer(altered)));
            }
        }
    }

    [Theory]
    [InlineData("realm")]
    [InlineData("ticket key")]
    [InlineData("service key")]
    [InlineData("skew")]
    [InlineData("negative skew")]
    [InlineData("user without realm")]
    [InlineData("no password")]
    [InlineData("two users")]
    [InlineData("empty service")]
    [InlineData("service with an empty part")]
    [InlineData("service with a realm")]
    public void ChecksItsOptions(string what)
    {
        var user = new KdcUser
        {
            UserPrincipalName = what == "user without realm" ? "user" : "user@example.com",
            Password = what == "no password" ? string.Empty : Peers.Password,
            Salt = Salt,
        };
        var other = new KdcUser { UserPrincipalName = "USER@example.com", Password = Password, Salt = Salt };
        var options = new KdcOptions
        {
            Realm = what == "realm" ? string.Empty : Realm,
            Users = what == "two users" ? [user, other] : [user],
            Services = what switch
            {
                "empty service" => [string.Empty],
                "service with an empty part" => ["host/"],
                "service with a realm" => ["host/a@EXAMPLE.COM"],
                _ => [],
            },
            TicketGrantingKey = new byte[what == "ticket key" ? 16 : 32],
            ServiceKey = new byte[what == "service key" ? 31 : 32],
            MaxClockSkew = what switch
            {
                "skew" => TimeSpan.FromDays(2),
                "negative skew" => TimeSpan.FromSeconds(-1),
                _ => MaxSkew,
            },
        };

        var exception = Assert.ThrowsAny<ArgumentException>(() => new KeyDistributionCenter(options));

        Assert.DoesNotContain(Peers.Password, exception.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The clients and the servers of the port, and the client of sspi-rs.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task ServesClientsAndServers(SecurityPackage package, bool isClientOurs)
    {
        using var kdc = CreateForServer(out var service, out var client);
        await using var listener = new KdcListener(kdc.Answer);
        ISecurityContextFactory factory =
            isClientOurs ? IronSspiSecurityContextFactory.Instance : SspiSecurityContextFactory.Instance;
        using var initiator = factory.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = client,
            TargetName = service.ServicePrincipalName,
            KdcUrl = isClientOurs ? listener.Url : listener.GetSharedUrl(),
        });
        using var acceptor = IronSspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = service });

        await Peers.AuthenticateAsync(initiator, acceptor);

        Assert.Equal("Kerberos", acceptor.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", acceptor.ClientName);
        Peers.ExchangeMessages(initiator, acceptor);
    }

    /// <summary>
    /// The names of the client, of the service and of its account, for the port and sspi-rs. Those of an account in
    /// other capitals than the KDC's still have its salt.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task ServesNamesOutsideAscii(bool isClientOurs, bool isServerOurs)
    {
        // sspi-rs' server, as the shared library has it, takes no such name for the service.
        var service = new KerberosServiceKey
        {
            ServicePrincipalName = isServerOurs ? "host/sérver.example.com" : TestKdc.ServiceName,
            Realm = Realm,
            Account = new NetworkCredential("svc-sérver", "Another 7 staple ü"),
        };
        var salt = Realm + service.Account.UserName;
        using var kdc = new KeyDistributionCenter(new KdcOptions
        {
            Realm = Realm,
            Users = [new KdcUser { UserPrincipalName = "élise@example.com", Password = Peers.Password, Salt = Realm + "élise" }],
            Services = [service.ServicePrincipalName],
            TicketGrantingKey = RandomNumberGenerator.GetBytes(KeyDistributionCenter.KeyLength),
            ServiceKey = KeyDistributionCenter.DeriveKey(service.Account.Password, salt),
        });
        await using var listener = new KdcListener(kdc.Answer);
        using var initiator = Factory(isClientOurs).CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Kerberos,
            Credential = new NetworkCredential("Élise", Peers.Password, Realm),
            TargetName = service.ServicePrincipalName,
            KdcUrl = isClientOurs ? listener.Url : listener.GetSharedUrl(),
        });
        using var acceptor = Factory(isServerOurs).CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Kerberos, Accounts = [], KerberosKey = service });

        await Peers.AuthenticateAsync(initiator, acceptor);

        Assert.Equal("Élise@EXAMPLE.COM", acceptor.ClientName);
        Peers.ExchangeMessages(initiator, acceptor);

        static ISecurityContextFactory Factory(bool isOurs) =>
            isOurs ? IronSspiSecurityContextFactory.Instance : SspiSecurityContextFactory.Instance;
    }

    internal static KeyDistributionCenter CreateForServer(out KerberosServiceKey service, out NetworkCredential client)
    {
        service = TestKdc.Service;
        client = new NetworkCredential("alice", Peers.Password, Realm);
        var salt = Realm + service.Account.UserName;
        return new KeyDistributionCenter(new KdcOptions
        {
            Realm = Realm,
            Users =
            [
                new KdcUser { UserPrincipalName = "alice@example.com", Password = client.Password, Salt = Realm + "alice" },
                new KdcUser
                {
                    UserPrincipalName = service.Account.UserName + "@example.com",
                    Password = service.Account.Password,
                    Salt = salt,
                },
            ],
            Services = [service.ServicePrincipalName],
            TicketGrantingKey = RandomNumberGenerator.GetBytes(KeyDistributionCenter.KeyLength),
            ServiceKey = KeyDistributionCenter.DeriveKey(service.Account.Password, salt),
            ServiceUser = service.Account.UserName + "@example.com",
        });
    }
}
