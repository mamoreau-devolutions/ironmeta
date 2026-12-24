using System.Net;
using System.Net.Security;
using System.Security.Principal;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The client of Active Directory Web Services against the test server: objects, searches, errors.</summary>
public class ClientTests
{
    private const string Base = TestServer.Base;
    private const string DomainGuid = "03020100-0504-0706-0809-0a0b0c0d0e0f";

    private static readonly SearchRequest Groups =
        new(Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=group)"));

    [Fact]
    public async Task ReadsObjects()
    {
        await using var client = new AdwsClient(Options());
        var root = await client.GetAsync("");
        Assert.Equal([Base], root.Entry.Texts("defaultNamingContext"));
        var domain = await client.GetAsync(Base);
        Assert.Equal(("domainDNS", DomainGuid, Base), (domain.Class, domain.Guid, domain.Entry.ObjectName));
        Assert.Equal(16, domain.Entry.Attribute("objectGUID")?.FirstValue?.Length);

        var group = await client.GetAsync($"CN=Group6,{Base}");
        Assert.Equal((DomainGuid, "CN=Group6"), (group.ParentGuid, group.RelativeDn));

        // More values than the server gives at once.
        Assert.Equal(5, group.Entry.Texts("member;range=0-4").Length);
        var rest = await client.GetAsync(group.Entry.ObjectName, ["member;range=5-*", "description"]);
        Assert.Equal([$"CN=User5,{Base}"], rest.Entry.Texts("member;range=5-*"));
        Assert.Single(rest.Entry.Attributes);
        Assert.Equal(Base, (await client.GetAsync(DomainGuid, ["objectClass"])).Entry.ObjectName);
    }

    [Fact]
    public async Task Searches()
    {
        await using var client = new AdwsClient(Options());
        var options = new AdwsSearchOptions { Sort = new SortKey("cn", ReverseOrder: true), PageSize = 3 };
        List<int> sizes = [];
        List<string> names = [];
        await foreach (var page in client.SearchPagesAsync(Groups with { Attributes = ["cn"] }, options))
        {
            sizes.Add(page.Objects.Count);
            names.AddRange(page.Objects.Select(o => o.Entry.Text("cn")));
            Assert.All(page.Objects, o => Assert.Equal(("group", 1), (o.Class, o.Entry.Attributes.Count)));
        }

        Assert.Equal([3, 3, 1], sizes);
        Assert.Equal(["Group6", "Group5", "Group4", "Group3", "Group2", "Group1", "Group0"], names);

        // The server keeps five searches: those that the caller leaves are ended.
        for (var i = 0; i < 10; i++)
        {
            await foreach (var page in client.SearchPagesAsync(Groups, new() { PageSize = 1 }))
            {
                Assert.Single(page.Objects);
                break;
            }
        }

        var searches = Enumerable.Range(0, 6)
            .Select(_ => client.SearchPagesAsync(Groups, new() { PageSize = 1 }).GetAsyncEnumerator())
            .ToArray();
        foreach (var search in searches[..5])
        {
            Assert.True(await search.MoveNextAsync());
        }

        var error = await Assert.ThrowsAsync<AdwsFaultException>(async () => await searches[5].MoveNextAsync());
        Assert.Equal("EnumerationContextLimitExceeded", error.Fault.Subcode);
        foreach (var search in searches)
        {
            await search.DisposeAsync();
        }

        Assert.Equal(7, (await client.SearchAsync(Groups)).Count);
    }

    [Fact]
    public async Task CreatesChangesAndDeletes()
    {
        static async Task AssertFaultAsync(string subcode, ResultCode code, Func<Task> act)
        {
            var fault = (await Assert.ThrowsAsync<AdwsFaultException>(act)).Fault;
            Assert.Equal((subcode, code), (fault.Subcode, fault.DirectoryError?.ResultCode));
        }

        await using var client = new AdwsClient(Options());
        var unit = new AddRequest($@"OU=A\, B,{Base}", [new("objectClass", "organizationalUnit")]);
        Assert.Equal(unit.Entry, await client.AddAsync(unit));
        var user = new AddRequest(
            $"CN=John,{unit.Entry}",
            [
                new("objectClass", "top", "user"),
                new("otherTelephone", "1", "2"),
                new("objectGUID", [[.. Enumerable.Range(16, 16).Select(i => (byte)i)]]),
            ]);
        var john = await client.AddAsync(user);
        Assert.Equal("13121110-1514-1716-1819-1a1b1c1d1e1f", john);
        await AssertFaultAsync("AlreadyExists", ResultCode.EntryAlreadyExists, () => client.AddAsync(user));

        await client.ModifyAsync(new(
            john,
            [
                Change.Replace("description", "<text>\r\n & more "),
                Change.Delete("otherTelephone", "1"),
                Change.Add("otherTelephone", "3", "4"),
                new(ModifyOperation.Replace, new("photo", [[0xFF, 0], "text"u8.ToArray()])),
                Change.Add("data;binary", "text"),
            ]));
        var found = (await client.GetAsync(john)).Entry;
        Assert.Equal(user.Entry, found.ObjectName);
        Assert.Equal("<text>\r\n & more ", found.Text("description"));
        Assert.Equal(["2", "3", "4"], found.Texts("otherTelephone"));
        Assert.Equal("text", found.Text("data"));
        Assert.Equal(["FF00", "74657874"], found.Attribute("photo")!.Values.Select(Convert.ToHexString));

        // All of them, or none.
        await AssertFaultAsync("InvalidRepresentation", ResultCode.NoSuchAttribute, () => client.ModifyAsync(new(
            john, [Change.Delete("description"), Change.Delete("otherTelephone", "1")])));
        Assert.NotNull((await client.GetAsync(john)).Entry.Attribute("description"));

        await client.RenameAsync(new(john, "CN=Jack", DeleteOldRdn: true, DomainGuid));
        Assert.Equal($"CN=Jack,{Base}", (await client.GetAsync(john)).Entry.ObjectName);
        await client.RenameAsync(new(john, "CN=Jack", DeleteOldRdn: true, unit.Entry));

        await AssertFaultAsync(
            "UnwillingToPerform", ResultCode.NotAllowedOnNonLeaf, () => client.DeleteAsync(unit.Entry));
        await client.DeleteAsync(unit.Entry, [Control.Create(new TreeDelete(), criticality: true)]);
        await AssertFaultAsync("DestinationUnreachable", ResultCode.NoSuchObject, () => client.DeleteAsync(john));
    }

    /// <summary>What the web services cannot do is refused before anything is sent.</summary>
    [Fact]
    public async Task RefusesChangesThatOnlyLdapHas()
    {
        var connector = new Connector(Server());
        await using var client = new AdwsClient(Options() with { Connector = connector });
        foreach (var change in new[]
        {
            new Change(ModifyOperation.Increment, new PartialAttribute("a", "1")),
            Change.Add("a;lang-fr", "1"),
            Change.Add(";binary", "1"),
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.ModifyAsync(new(Base, [change])));
        }

        await Assert.ThrowsAsync<ArgumentException>(() => client.RenameAsync(new(Base, "DC=a", DeleteOldRdn: false)));
        foreach (var dn in new[] { "", "CN=a", "CN=a,", ",DC=b", @"CN=a\,DC=b" })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.AddAsync(new(dn, [])));
        }

        Assert.Equal(0, connector.Count);
    }

    [Fact]
    public async Task StopsAtTheLimitsOfTheClient()
    {
        foreach (var options in new[] { Options() with { MaxResults = 4 }, Options() with { MaxResultBytes = 100 } })
        {
            await using var client = new AdwsClient(options);
            for (var i = 0; i < 6; i++)
            {
                await Assert.ThrowsAsync<LdapLimitExceededException>(
                    () => client.SearchAsync(Groups, new() { PageSize = 3 }));
            }
        }

        await using var small = new AdwsClient(Options() with { MaxMessage = 500 });
        await Assert.ThrowsAsync<WireFormatException>(() => small.GetAsync(Base));
    }

    [Fact]
    public async Task Refuses()
    {
        await using var wrong = new AdwsClient(Options("wrong"));
        var logon = await Assert.ThrowsAsync<AdwsLogonException>(() => wrong.GetAsync(""));
        Assert.Equal(0x8009_030C, logon.Status);

        // A domain controller may close the connection before its refusal arrives.
        var (near, far) = Duplex.Create();
        await using var closed = new AdwsClient(Options() with { Connector = new FixedConnector(near) });
        var refused = Assert.ThrowsAsync<AdwsLogonException>(() => closed.GetAsync(""));
        var bytes = new byte[1000];
        Assert.NotEqual(0, await far.ReadAsync(bytes));
        await far.WriteAsync(new[] { (byte)FramingRecordType.UpgradeResponse });
        Assert.NotEqual(0, await far.ReadAsync(bytes));
        await far.DisposeAsync();
        Assert.Equal(0u, (await refused).Status);

        await using var client = new AdwsClient(Options());
        var error = await Assert.ThrowsAsync<AdwsFaultException>(() => client.GetAsync($"CN=Nobody,{Base}"));
        Assert.Equal("DestinationUnreachable", error.Fault.Subcode);
        var directory = error.Fault.DirectoryError;
        Assert.Equal((ResultCode.NoSuchObject, Base), (directory?.ResultCode, directory?.MatchedDn));
        await client.GetAsync(Base);

        await using var other = new AdwsClient(Options() with { DirectoryPort = 3268 });
        error = await Assert.ThrowsAsync<AdwsFaultException>(() => other.GetAsync(""));
        Assert.Equal("InvalidInstance", error.Fault.Subcode);
    }

    [Fact]
    public async Task ARequestThatWasGivenUpLeavesNoAnswer()
    {
        var connector = new Connector(Server());
        await using var client = new AdwsClient(Options() with { Connector = connector });
        await client.GetAsync("");
        using (var stop = new CancellationTokenSource())
        {
            var waits = connector.Last!.HoldWrites();
            var given = client.GetAsync(Base, cancellationToken: stop.Token);
            await waits.WaitAsync(ScriptedServer.Patience);
            await stop.CancelAsync();
            var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => given);
            Assert.Equal(stop.Token, error.CancellationToken);
        }

        Assert.Equal("", (await client.GetAsync("")).Entry.ObjectName);
        Assert.Equal(2, connector.Count);

        // A search is lost with its session; the next one has another.
        await using (var search = client.SearchPagesAsync(Groups, new() { PageSize = 1 }).GetAsyncEnumerator())
        {
            Assert.True(await search.MoveNextAsync());
            await connector.Last!.DisposeAsync();
            await Assert.ThrowsAnyAsync<Exception>(async () => await search.MoveNextAsync());
        }

        Assert.Equal(7, (await client.SearchAsync(Groups)).Count);
    }

    [Fact]
    public async Task DoesNotWaitForever()
    {
        // A server that says nothing.
        var (near, far) = Duplex.Create();
        await using var end = far;
        await using var client = new AdwsClient(Options() with
        {
            Connector = new FixedConnector(near),
            ConnectTimeout = TimeSpan.FromMilliseconds(100),
        });
        await Assert.ThrowsAsync<TimeoutException>(() => client.GetAsync(""));

        await using var other = new AdwsClient(Options() with
        {
            Connector = new Connector(Server()) { LosesRequests = true },
            OperationTimeout = TimeSpan.FromMilliseconds(100),
        });
        await Assert.ThrowsAsync<TimeoutException>(() => other.GetAsync(""));
    }

    /// <summary>The server with the stream of .NET, which is what the client of Windows uses.</summary>
    [SkippableFact]
    public async Task ProtectsTheStreamAsDotNet()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "the system has no NTLM");
        var (near, far) = Duplex.Create();
        await using var stream = near;
        var serving = Server().ServeAdwsAsync(far);
        var to = AdwsService.Resource.GetAddress("dc.example.com", 9389);
        await stream.WriteAsync(MessageFraming.Preamble(to));
        var response = new byte[1];
        await stream.ReadExactlyAsync(response);
        Assert.Equal((byte)FramingRecordType.UpgradeResponse, response[0]);

        await using var negotiate = new NegotiateStream(stream, leaveInnerStreamOpen: true);
        await negotiate.AuthenticateAsClientAsync(
            new NetworkCredential("admin", TestServer.Password, "EXAMPLE"),
            "host/dc.example.com",
            ProtectionLevel.EncryptAndSign,
            TokenImpersonationLevel.Identification);
        await negotiate.WriteAsync(new[] { (byte)FramingRecordType.PreambleEnd });
        await negotiate.ReadExactlyAsync(response);
        Assert.Equal((byte)FramingRecordType.PreambleAck, response[0]);

        var body = BinaryXml.EncodeMessage(AdwsProtocol.Get(to, "urn:uuid:1", 389, Base, [], []).ToElement());
        var record = new System.Buffers.ArrayBufferWriter<byte>();
        MessageFraming.Write(record, FramingRecordType.SizedEnvelope, body);
        await negotiate.WriteAsync(record.WrittenMemory);
        var received = new List<byte>();
        FramingRecord answer;
        while (!MessageFraming.TryRead(received.ToArray(), 100_000, out answer, out _))
        {
            var part = new byte[1000];
            var count = await negotiate.ReadAsync(part);
            Assert.NotEqual(0, count);
            received.AddRange(part.Take(count));
        }

        var message = SoapMessage.FromElement(BinaryXml.DecodeMessage(answer.Payload, new()));
        Assert.Equal(Base, AdwsProtocol.ReadObject(message).Entry.ObjectName);
        await stream.DisposeAsync();
        await serving.WaitAsync(ScriptedServer.Patience);
    }

    private static LdapDirectory Directory()
    {
        var guid = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var directory = new LdapDirectory()
            .PutNamingContext(Base, new("objectClass", "top", "domainDNS"), new("objectGUID", [guid]))
            .Put(
                $"CN=Admin,{Base}",
                new("objectClass", "user"),
                new("sAMAccountName", "admin"),
                new("userPassword", TestServer.Password));
        for (var i = 0; i < 7; i++)
        {
            var members = Enumerable.Range(0, i).Select(n => $"CN=User{n},{Base}").ToArray();
            directory.Put(
                $"CN=Group{i},{Base}",
                new("objectClass", "top", "group"),
                new("cn", $"Group{i}"),
                new("member", members));
        }

        return directory;
    }

    private static AdwsClientOptions Options(string password = TestServer.Password) => OptionsOf(Directory(), password);

    private static LdapServer Server() => ServerOf(Directory());

    private static LdapServer ServerOf(LdapDirectory directory) => new(directory, new LdapServerOptions
    {
        MaxValueRange = 5,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    });

    /// <summary>For a client whose connections go to a server of <paramref name="directory"/>, in memory.</summary>
    internal static AdwsClientOptions OptionsOf(LdapDirectory directory, string password = TestServer.Password) => new()
    {
        ServerName = "dc.example.com",
        Credentials = new LdapCredentials
        {
            Credential = new NetworkCredential("admin", password, "EXAMPLE"),
            Package = SecurityPackage.Ntlm,
        },
        Connector = new Connector(ServerOf(directory)),
    };

    /// <summary>Connects in memory.</summary>
    private sealed class Connector(LdapServer server) : IStreamConnector
    {
        public Duplex? Last { get; private set; }

        public int Count { get; private set; }

        /// <summary>Nothing leaves the client once its session is open.</summary>
        public bool LosesRequests { get; init; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            var writes = 0;
            var (near, far) = Duplex.Create(serverWrites: () =>
            {
                // Its answers to the preamble, to the two tokens, and to the end of the preamble.
                if (LosesRequests && ++writes == 4)
                {
                    _ = Last!.HoldWrites();
                }
            });
            _ = ServeAsync(far);
            Last = near;
            Count++;
            return new(new ConnectedStream(near));
        }

        private async Task ServeAsync(Stream stream)
        {
            await Task.Yield();
            try
            {
                await server.ServeAdwsAsync(stream);
            }
            catch (Exception e) when (e is IOException or WireFormatException or ObjectDisposedException
                or System.Security.Authentication.AuthenticationException)
            {
                // The client sees the connection close.
            }
        }
    }

    private sealed class FixedConnector(Stream stream) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            new(new ConnectedStream(stream));
    }
}
