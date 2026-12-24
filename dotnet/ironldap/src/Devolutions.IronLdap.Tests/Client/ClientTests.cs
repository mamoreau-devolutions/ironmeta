using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>The client against a scripted server over an in-memory stream.</summary>
public class ClientTests
{
    private static readonly SearchRequest Everything =
        new("DC=example,DC=com", SearchScope.WholeSubtree, new Filter.Present("cn"));

    private static readonly LdapAuthentication Admin =
        LdapAuthentication.Simple("cn=admin,dc=example,dc=com", "secret");

    private static readonly LdapClientOptions InClear = new()
    {
        ServerName = "dc.example.com",
        AllowCleartextPassword = true,
    };

    private static readonly SearchResultDone Done = new(LdapResult.Success);

    private static SearchResultEntry Entry(string name) =>
        new($"CN={name},DC=example,DC=com", [new PartialAttribute("cn", name)]);

    private static SearchResultEntry Member(string attribute, params string[] values) =>
        new("CN=g,DC=example,DC=com", [new PartialAttribute(attribute, values)]);

    private static BindResponse Bound(ResultCode code = default) => new(new LdapResult(code));

    private static Task<T> Soon<T>(Task<T> task) => task.WaitAsync(ScriptedServer.Patience);

    private static Task Soon(Task task) => task.WaitAsync(ScriptedServer.Patience);

    [Fact]
    public async Task ConcurrentSearchesAreMultiplexed()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        Assert.False(client.HasSaslLayer || client.IsTls);
        var first = client.Search(Everything);
        var second = client.Search(Everything);
        var a = await server.ReceiveAsync<SearchRequest>();
        var b = await server.ReceiveAsync<SearchRequest>();
        Assert.Equal((first.MessageId, second.MessageId), (a, b));

        // Interleaved answers, the second search finishing first.
        await server.SendAsync(b, Entry("b1"));
        await server.SendAsync(a, Entry("a1"));
        await server.SendAsync(b, Done);
        await server.SendAsync(a, Entry("a2"));
        await server.SendAsync(a, Done);
        Assert.Single((await Soon(second.ToResultsAsync())).Entries);
        var names = new List<string>();
        await foreach (var item in first)
        {
            names.Add(Assert.IsType<SearchItem.Entry>(item).Value.ObjectName);
        }

        Assert.Equal(["CN=a1,DC=example,DC=com", "CN=a2,DC=example,DC=com"], names);
        Assert.True(first.Response!.Result.IsSuccess);
    }

    [Fact]
    public async Task PagedSearchFollowsTheCookie()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var serving = Task.Run(async () =>
        {
            for (byte page = 0; page < 3; page++)
            {
                var message = await server.ReceiveAsync();
                var asked = message.Controls.Find<PagedResults>()!;
                Assert.Equal(2, asked.Size);
                Assert.Equal(page == 0 ? [] : [page], asked.Cookie);
                await server.SendAsync(message.MessageId, Entry($"p{page}a"));
                await server.SendAsync(message.MessageId, Entry($"p{page}b"));
                byte[] cookie = page == 2 ? [] : [(byte)(page + 1)];
                await server.SendAsync(message.MessageId, Done, Control.Create(new PagedResults(0, cookie)));
            }
        });
        var paged = client.SearchPaged(Everything, 2);
        Assert.Equal(6, (await Soon(paged.ToResultsAsync())).Entries.Count);
        Assert.Equal(3, paged.Pages);
        await serving;

        // A page of 0 asks for no entry: the search would succeed and find nothing.
        Assert.Throws<ArgumentOutOfRangeException>(() => client.SearchPaged(Everything, 0));
    }

    /// <summary>
    /// Once there is a next page, one without the control is not the last: the rest is missing. The first page may lack
    /// it, as that of the rootDSE does on a domain controller.
    /// </summary>
    [Fact]
    public async Task APageWithoutItsControl()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var searching = client.SearchPaged(Everything).ToResultsAsync();
        var id = await server.ReceiveAsync<SearchRequest>();
        await server.SendAsync(id, Entry("a"));
        await server.SendAsync(id, Done);
        Assert.Single((await Soon(searching)).Entries);

        searching = client.SearchPaged(Everything).ToResultsAsync();
        await server.SendAsync(
            await server.ReceiveAsync<SearchRequest>(),
            Done,
            Control.Create(new PagedResults(0, [1])));
        await server.SendAsync(await server.ReceiveAsync<SearchRequest>(), Done);
        await Assert.ThrowsAsync<LdapProtocolException>(() => Soon(searching));
    }

    /// <summary>A page whose control cannot be read ends the search: going on would give its entries again.</summary>
    [Fact]
    public async Task APageWithAnUnreadableControl()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        using var paged = client.SearchPaged(Everything);
        var reading = paged.ReadAsync().AsTask();
        var id = await server.ReceiveAsync<SearchRequest>();
        await server.SendAsync(id, Done, new Control(ControlOids.PagedResults, false, [1, 2, 3]));
        await Assert.ThrowsAsync<LdapFormatException>(() => Soon(reading));
        Assert.Null(await paged.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)));
    }

    /// <summary>
    /// A server that goes without a word, as when it loses power, ends no search that may stay quiet: only TCP finds
    /// out.
    /// </summary>
    [Fact]
    public async Task ConnectionsProbeASilentServer()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var connected = await new LdapClientOptions { ServerName = "dc.example.com" }.Connector
            .ConnectAsync("127.0.0.1", port);
        await using var stream = Assert.IsType<NetworkStream>(connected.Stream);
        Assert.NotEqual(0, stream.Socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive));
        Assert.Equal(60, stream.Socket.GetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime));
    }

    /// <summary>What a search found before an error, such as the size limit, is not lost.</summary>
    [Fact]
    public async Task PartialResults()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var limit = new SearchResultDone(new LdapResult(ResultCode.SizeLimitExceeded, "00002020: limit"));
        for (var paged = 0; paged < 2; paged++)
        {
            var searching = paged == 0
                ? client.SearchAsync(Everything)
                : client.SearchPaged(Everything).ToResultsAsync();
            var id = await server.ReceiveAsync<SearchRequest>();
            await server.SendAsync(id, Entry("a"));
            await server.SendAsync(id, new SearchResultReference(["ldap://b/"]));
            await server.SendAsync(id, limit);
            var error = await Assert.ThrowsAsync<LdapSearchException>(() => Soon(searching));
            Assert.Equal(ResultCode.SizeLimitExceeded, error.ResultCode);
            Assert.Equal("00002020: limit", error.Result.DiagnosticMessage);
            Assert.Single(error.Results.Entries);
            Assert.Single(error.Results.References);
        }

        var search = client.Search(Everything);
        await server.SendAsync(await server.ReceiveAsync<SearchRequest>(), limit);
        await Assert.ThrowsAsync<LdapResultException>(async () => await search.ReadAsync());
    }

    [Fact]
    public async Task FailedOperationsAndAbandon()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var search = client.Search(Everything);
        var id = await server.ReceiveAsync<SearchRequest>();
        search.Dispose();
        search.Dispose();
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);

        // A late entry of the abandoned search is dropped.
        await server.SendAsync(id, Entry("late"));
        var deleting = client.DeleteAsync("CN=x,DC=example,DC=com");
        id = await server.ReceiveAsync<DelRequest>();
        await server.SendAsync(id, new DelResponse(new LdapResult(ResultCode.NoSuchObject, "gone")));
        var error = await Assert.ThrowsAsync<LdapResultException>(() => Soon(deleting));
        Assert.Equal((ResultCode.NoSuchObject, "delete"), (error.ResultCode, error.Operation));
        Assert.Contains("noSuchObject", error.Message, StringComparison.Ordinal);

        // Leaving an enumeration abandons the search.
        var reading = Task.Run(async () =>
        {
            await foreach (var item in client.Search(Everything))
            {
                break;
            }
        });
        id = await server.ReceiveAsync<SearchRequest>();
        await server.SendAsync(id, Entry("a"));
        await Soon(reading);
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);
    }

    [Fact]
    public async Task NoticeOfDisconnectionFailsPendingRequests()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var asking = client.WhoAmIAsync();
        await server.ReceiveAsync();
        var notice = new LdapResult(ResultCode.Unavailable, "shutting down");
        await server.SendAsync(0, new ExtendedResponse(notice, ExtendedOids.NoticeOfDisconnection));
        var error = await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(asking));
        Assert.Contains("Notice of Disconnection", error.Message, StringComparison.Ordinal);
        Assert.Contains("shutting down", error.Message, StringComparison.Ordinal);
        error = await Assert.ThrowsAsync<LdapConnectionClosedException>(() => client.WhoAmIAsync());
        Assert.Contains("shutting down", error.Message, StringComparison.Ordinal);
        Assert.True(client.IsClosed);
    }

    [Theory]
    [InlineData(new byte[] { })]
    [InlineData(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 })]
    [InlineData(new byte[] { 0x04, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF })]
    public async Task GarbageClosesTheConnection(byte[] garbage)
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var asking = client.WhoAmIAsync();
        await server.ReceiveAsync();
        await server.Stream.WriteAsync(garbage);
        if (garbage.Length == 0)
        {
            server.Stream.Dispose();
        }

        var error = await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(asking));
        Assert.Equal(garbage.Length == 0, error.InnerException is not WireFormatException);
    }

    /// <summary>Passwords are not sent in clear, even for the server to refuse them.</summary>
    [Fact]
    public async Task CleartextPasswordsAreRefused()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.BindAsync(Admin));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ChangePasswordAsync("CN=a", "old", "new"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ResetPasswordAsync("CN=a", "new"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.BindAsync(LdapAuthentication.External()));
        using var search = client.Search(Everything);
        await server.ReceiveAsync<SearchRequest>();
        Assert.Throws<ArgumentException>(() => LdapAuthentication.Simple("cn=admin", ""));
        Assert.Throws<ArgumentException>(() => LdapAuthentication.Simple("", "secret"));
        Assert.DoesNotContain("secret", $"{InClear with { Authentication = Admin }}", StringComparison.Ordinal);
    }

    /// <summary>
    /// A bind pauses reading after its response and resumes once the client has handled it: a response in the same read
    /// still reaches its request. A refused bind is an error, and the connection goes on.
    /// </summary>
    [Fact]
    public async Task ABindPausesAndResumes()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(InClear);
        await using var closing = client;
        var searching = client.SearchAsync(Everything);
        var searchId = await server.ReceiveAsync<SearchRequest>();
        var binding = client.BindAsync(Admin);
        var message = await server.ReceiveAsync();
        var request = Assert.IsType<BindRequest>(message.ProtocolOp);
        Assert.Equal("cn=admin,dc=example,dc=com", request.BindName);
        Assert.Equal("secret"u8, Assert.IsType<BindAuthentication.Simple>(request.Authentication).Password);
        await server.Stream.WriteAsync((byte[])[
            .. server.Encode(message.MessageId, Bound()),
            .. server.Encode(searchId, Done)]);
        await Soon(binding);
        Assert.Empty((await Soon(searching)).Entries);

        binding = client.BindAsync(Admin);
        await server.SendAsync(await server.ReceiveAsync<BindRequest>(), Bound(ResultCode.InvalidCredentials));
        var error = await Assert.ThrowsAsync<LdapResultException>(() => Soon(binding));
        Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
        foreach (var code in new[] { ResultCode.CompareTrue, ResultCode.CompareFalse })
        {
            var comparing = client.CompareAsync(new CompareRequest("CN=x", "cn", "x"u8.ToArray()));
            await server.SendAsync(
                await server.ReceiveAsync<CompareRequest>(),
                new CompareResponse(new LdapResult(code)));
            Assert.Equal(code == ResultCode.CompareTrue, await Soon(comparing));
        }
    }

    /// <summary>
    /// A bind given up before the server's answer closes the connection: nobody knows which identity, and which
    /// security layer, it has. The bind may not even have left: then it never does.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task BindGivenUp(bool cancelled, bool isHeld)
    {
        var options = InClear with { OperationTimeout = TimeSpan.FromMilliseconds(cancelled ? 20_000 : 50) };
        var (clientEnd, serverEnd) = Duplex.Create();
        await using var client = await LdapClient.ConnectAsync(new ConnectedStream(clientEnd), options);
        var server = new ScriptedServer(serverEnd);
        var held = isHeld ? clientEnd.HoldWrites() : null;
        using var source = new CancellationTokenSource();
        var binding = client.BindAsync(Admin, source.Token);
        if (cancelled)
        {
            await Soon(held ?? server.ReceiveAsync<BindRequest>());
            source.Cancel();
        }

        // The time may be up before the bind leaves: the server cannot count on it.
        var error = await Assert.ThrowsAnyAsync<Exception>(() => Soon(binding));
        Assert.True(cancelled ? error is OperationCanceledException : error is TimeoutException, $"{error}");
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => client.WhoAmIAsync());
        if (isHeld)
        {
            Assert.Equal(0, await Soon(serverEnd.ReadAsync(new byte[1]).AsTask()));
        }
    }

    [Fact]
    public async Task ReferralResult()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var searching = client.SearchAsync(Everything);
        const string Url = "ldap://other.example.com/DC=example,DC=com";
        var result = new LdapResult(ResultCode.Referral) { Referral = [Url] };
        await server.SendAsync(await server.ReceiveAsync<SearchRequest>(), new SearchResultDone(result));
        Assert.Equal([Url], (await Assert.ThrowsAsync<LdapSearchException>(() => Soon(searching))).Referrals);
    }

    /// <summary>
    /// Ranged retrieval follows the ranges the server returns until <c>*</c>, or until there is no value left. A range
    /// without values (a filtering proxy removed them) is not the end, nor an error.
    /// </summary>
    [Fact]
    public async Task RangedValues()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        async Task<IEnumerable<string>> Read(int? size, params (string Asked, SearchResultEntry Answer)[] rounds)
        {
            var reading = client.ReadAllValuesAsync("CN=g,DC=example,DC=com", "member", size);
            foreach (var (asked, answer) in rounds)
            {
                var message = await server.ReceiveAsync();
                Assert.Equal([asked], Assert.IsType<SearchRequest>(message.ProtocolOp).Attributes);
                Assert.Equal(AdControlOids.RangeOption, Assert.Single(message.Controls).ControlType);
                await server.SendAsync(message.MessageId, answer);
                await server.SendAsync(message.MessageId, Done);
            }

            return (await Soon(reading)).Select(System.Text.Encoding.UTF8.GetString);
        }

        Assert.Equal(["a", "b"], await Read(
            2,
            ("member;range=0-1", Member("member;range=0-0", "a")),
            ("member;range=1-2", Member("member;range=1-*", "b"))));
        Assert.Equal(["a"], await Read(
            null,
            ("member;range=0-*", Member("member;range=0-1")),
            ("member;range=2-*", Member("member;range=2-*", "a"))));
        Assert.Equal(["a"], await Read(
            null,
            ("member;range=0-*", Member("member;range=0-0", "a")),
            ("member;range=1-*", Member("cn", "g"))));

        // Values that do not go on where the last ones ended would be missing, or there twice.
        foreach (var second in new[] { "member;range=0-*", "member;range=5-*" })
        {
            await Assert.ThrowsAsync<LdapProtocolException>(() => Read(
                null,
                ("member;range=0-*", Member("member;range=0-1", "a", "b")),
                ("member;range=2-*", Member(second, "a", "b"))));
        }
    }

    /// <summary>
    /// The client reads while it writes: a server that sends a response before it reads the next request does not block
    /// a client whose requests fill the transport too.
    /// </summary>
    [Fact]
    public async Task ReadsWhileItWrites()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var large = new string('x', 1024 * 1024);
        var request = new SearchRequest(large, SearchScope.BaseObject, Filter.MatchAll);
        Task<LdapSearchResults>[] searches = [client.SearchAsync(request), client.SearchAsync(request)];
        for (var i = 0; i < 2; i++)
        {
            var id = await server.ReceiveAsync<SearchRequest>();
            await Soon(server.SendAsync(id, Entry(large)).AsTask());
            await Soon(server.SendAsync(id, Done).AsTask());
        }

        Assert.All(await Soon(Task.WhenAll(searches)), results => Assert.Single(results.Entries));
    }

    /// <summary>The unbind request has a message ID, as any request, and follows those already sent.</summary>
    [Fact]
    public async Task UnbindOnDispose()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        var asking = client.WhoAmIAsync();
        var clock = Stopwatch.StartNew();
        await client.DisposeAsync();
        await client.DisposeAsync();
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(4), $"{clock.Elapsed}");
        await server.ReceiveAsync<ExtendedRequest>();
        Assert.NotEqual(0, await server.ReceiveAsync<UnbindRequest>());
        Assert.Equal(0, await server.Stream.ReadAsync(new byte[1]));
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(asking));
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => client.WhoAmIAsync());
    }

    /// <summary>
    /// With a limit, a server whose responses nobody reads waits instead of filling the memory; all of them come once
    /// they are read, and those of an abandoned request do not count.
    /// </summary>
    [Fact]
    public async Task UnreadResponsesMakeTheServerWait()
    {
        const int Count = 200;
        var (client, server) = await ScriptedServer.ConnectAsync(InClear with { MaxUnreadBytes = 256 * 1024 });
        await using var closing = client;
        var sent = 0;
        async Task Serve()
        {
            var id = await server.ReceiveAsync<SearchRequest>();
            for (var i = 0; i < Count; i++)
            {
                await server.SendAsync(id, Entry(new string('x', 32 * 1024)));
                Interlocked.Increment(ref sent);
            }

            await server.SendAsync(id, Done);
        }

        var search = client.Search(Everything);
        var serving = Serve();
        await Task.Delay(500);
        Assert.True(Volatile.Read(ref sent) < Count / 2, $"{sent} entries of 64 KiB held");
        Assert.Equal(Count, (await Soon(search.ToResultsAsync())).Entries.Count);
        await serving;

        search = client.Search(Everything);
        serving = Serve();
        await Task.Delay(100);
        search.Dispose();
        await Soon(serving);
        await server.ReceiveAsync<AbandonRequest>();
    }

    [Fact]
    public async Task DirSync()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        async Task Answer(byte[] expected, byte[] cookie, bool more)
        {
            var message = await server.ReceiveAsync();
            Assert.Equal(expected, message.Controls.Find<DirSyncRequest>()!.Value.Cookie);
            await server.SendAsync(message.MessageId, Entry("x"));
            await server.SendAsync(message.MessageId, Done, Control.Create(new DirSyncResponse(more, cookie)));
        }

        var synchronizing = client.DirSyncAsync(Everything, DirSyncFlags.None, [1]);
        await Answer([1], [2], true);
        await Answer([2], [3], false);
        var (entries, last) = await Soon(synchronizing);
        Assert.Equal(2, entries.Count);
        Assert.Equal([3], last);

        // More results with the cookie it was given: that would go on forever.
        synchronizing = client.DirSyncAsync(Everything, DirSyncFlags.None);
        await Answer([], [7], true);
        await Answer([7], [7], true);
        await Assert.ThrowsAsync<LdapProtocolException>(() => Soon(synchronizing));
    }

    /// <summary>
    /// A change notification search outlives the operation timeout; any other does not, unless told to.
    /// </summary>
    [Fact]
    public async Task QuietSearches()
    {
        var options = InClear with { OperationTimeout = TimeSpan.FromMilliseconds(100) };
        var (client, server) = await ScriptedServer.ConnectAsync(options);
        await using var closing = client;
        using var watch = client.Search(Everything, [Control.Create(new Notification(), true)]);
        using var patient = client.Search(Everything);
        patient.Timeout = null;
        Task<SearchItem?>[] reading = [watch.ReadAsync().AsTask(), patient.ReadAsync().AsTask()];
        await Task.Delay(400);
        for (var i = 0; i < 2; i++)
        {
            await server.SendAsync(await server.ReceiveAsync<SearchRequest>(), Entry("changed"));
        }

        Assert.All(await Soon(Task.WhenAll(reading)), Assert.NotNull);
        using var search = client.Search(Everything);
        await Assert.ThrowsAsync<TimeoutException>(async () => await search.ReadAsync());
    }

    /// <summary>A search that times out goes on: its next result is still read. Disposed, it is abandoned.</summary>
    [Fact]
    public async Task ASearchGoesOnAfterATimeout()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var search = client.Search(Everything);
        search.Timeout = TimeSpan.FromMilliseconds(50);
        var id = await server.ReceiveAsync<SearchRequest>();
        await Assert.ThrowsAsync<TimeoutException>(async () => await search.ReadAsync());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await search.ReadAsync(new CancellationToken(true)));
        search.Timeout = ScriptedServer.Patience;
        await server.SendAsync(id, Entry("late"));
        Assert.IsType<SearchItem.Entry>(await search.ReadAsync());
        search.Dispose();
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);
    }

    /// <summary>Intermediate responses (RFC 4511 section 4.13) come before the response, not instead of it.</summary>
    [Fact]
    public async Task IntermediateResponses()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var asking = client.WhoAmIAsync();
        var id = await server.ReceiveAsync<ExtendedRequest>();
        await server.SendAsync(id, new IntermediateResponse("1.2.3"));
        await server.SendAsync(id, new ExtendedResponse(LdapResult.Success, null, "u:admin"u8.ToArray()));
        Assert.Equal("u:admin", await Soon(asking));
    }

    /// <summary>A request given up, by the operation timeout or a cancellation, is abandoned.</summary>
    [Fact]
    public async Task RequestsGivenUpAreAbandoned()
    {
        var options = InClear with { OperationTimeout = TimeSpan.FromMilliseconds(50) };
        var (client, server) = await ScriptedServer.ConnectAsync(options);
        await using var closing = client;
        await Assert.ThrowsAsync<TimeoutException>(() => client.WhoAmIAsync());
        var id = await server.ReceiveAsync<ExtendedRequest>();
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.WhoAmIAsync(new CancellationToken(true)));
        id = await server.ReceiveAsync<ExtendedRequest>();
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);
    }

    /// <summary>A server whose rootDSE has no end.</summary>
    [Fact]
    public async Task EndlessRootDse()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        var reading = client.ReadRootDseAsync();
        var id = await server.ReceiveAsync<SearchRequest>();
        using var stop = new CancellationTokenSource();
        var bytes = server.Encode(id, new SearchResultEntry("", [new PartialAttribute("dnsHostName", "dc.example.com")]));
        var sending = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await server.Stream.WriteAsync(bytes, stop.Token);
            }
        });
        await Assert.ThrowsAsync<LdapProtocolException>(() => reading.WaitAsync(TimeSpan.FromSeconds(5)));
        await stop.CancelAsync();
        await sending.ContinueWith(_ => { }, TaskScheduler.Default);
    }

    /// <summary>These would leave the client and the server in different states.</summary>
    [Fact]
    public async Task RequestsThatChangeTheConnectionAreRefused()
    {
        var (client, _) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        foreach (var operation in new ProtocolOp[]
        {
            new UnbindRequest(), new AbandonRequest(1), ExtendedRequest.StartTls(), BindRequest.Anonymous(), Done,
        })
        {
            Assert.Throws<ArgumentException>(() => client.Send(operation));
        }
    }

    /// <summary>A connection that never answers does not hold the caller.</summary>
    [Fact]
    public async Task ConnectTimesOut()
    {
        var options = InClear with { ConnectTimeout = TimeSpan.FromMilliseconds(100), Authentication = Admin };
        await Assert.ThrowsAsync<TimeoutException>(() => Soon(ScriptedServer.ConnectAsync(options)));
        await Assert.ThrowsAsync<TimeoutException>(
            () => Soon(ScriptedServer.ConnectAsync(options with { Tls = LdapTlsMode.StartTls })));
        await Assert.ThrowsAsync<TimeoutException>(
            () => Soon(ScriptedServer.ConnectAsync(options with { Tls = LdapTlsMode.Ldaps })));
        using var source = new CancellationTokenSource(50);
        var (stream, _) = Duplex.Create();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Soon(
            LdapClient.ConnectAsync(
                new ConnectedStream(stream),
                InClear with { Authentication = Admin },
                source.Token)));
    }

    /// <summary>
    /// Every call that gathers results, against a server that sends more than the limit and never an end: it throws, and
    /// gives the search up. A caller that reads the results one by one decides itself.
    /// </summary>
    [Theory]
    [InlineData(3, null)]
    [InlineData(null, 200)]
    public async Task LimitsOnGatheredResults(int? maxResults, int? maxBytes)
    {
        var options = InClear with { MaxResults = maxResults, MaxResultBytes = maxBytes };
        var (client, server) = await ScriptedServer.ConnectAsync(options);
        await using var closing = client;
        foreach (var call in new Func<Task>[]
        {
            () => client.SearchAsync(Everything),
            () => client.Search(Everything).ToResultsAsync(),
            () => client.SearchPaged(Everything, 2).ToResultsAsync(),
            () => client.DirSyncAsync(Everything, DirSyncFlags.None),
            () => client.ReadAllValuesAsync("CN=g", "member"),
            () => client.FindPrincipalsAsync("DC=example", "x"),
        })
        {
            var calling = call();
            var id = await server.ReceiveAsync<SearchRequest>();
            await server.SendAsync(id, new SearchResultReference(["ldap://other.example.com/"]));
            for (var i = 0; i < 6; i++)
            {
                await server.SendAsync(id, Entry("x"));
            }

            await Assert.ThrowsAsync<LdapLimitExceededException>(() => Soon(calling));
            var abandon = Assert.IsType<AbandonRequest>((await server.ReceiveAsync()).ProtocolOp);
            Assert.Equal(id, abandon.MessageId);
        }

        // As many as the limit, and one by one more than that.
        using var search = client.Search(Everything);
        var searching = await server.ReceiveAsync<SearchRequest>();
        for (var i = 0; i < 6; i++)
        {
            await server.SendAsync(searching, Entry("x"));
            Assert.NotNull(await search.ReadAsync());
        }

        if (maxResults is { } count)
        {
            for (var i = 0; i < count; i++)
            {
                await server.SendAsync(searching, Entry("x"));
            }

            await server.SendAsync(searching, Done);
            Assert.Equal(count, (await Soon(search.ToResultsAsync())).Entries.Count);
        }
    }

    /// <summary>The limits are for all the pages together, also when every page is empty.</summary>
    [Theory]
    [InlineData(10, null)]
    [InlineData(null, 1000)]
    public async Task LimitsOnPagesWithoutEnd(int? maxResults, int? maxBytes)
    {
        var options = InClear with { MaxResults = maxResults, MaxResultBytes = maxBytes };
        var (client, server) = await ScriptedServer.ConnectAsync(options);
        await using var closing = client;
        var searching = client.SearchPaged(Everything, 2).ToResultsAsync();
        for (var page = 1; page <= 100 && !searching.IsCompleted; page++)
        {
            var asked = server.ReceiveAsync<SearchRequest>();
            if (await Task.WhenAny(asked, searching) == searching)
            {
                break;
            }

            var id = await asked;
            if (maxResults is not null)
            {
                await server.SendAsync(id, Entry("x"));
            }

            await server.SendAsync(id, Done, Control.Create(new PagedResults(0, [(byte)page])));
        }

        await Assert.ThrowsAsync<LdapLimitExceededException>(() => Soon(searching));
    }

    /// <summary>
    /// Of two controls that say whether there is another page, one says that there is not: entries would be missing
    /// without a word.
    /// </summary>
    [Fact]
    public async Task DoubledControlsInAnAnswer()
    {
        var (client, server) = await ScriptedServer.ConnectAsync();
        await using var closing = client;
        Task searching = client.SearchPaged(Everything, 2).ToResultsAsync();
        await server.SendAsync(
            await server.ReceiveAsync<SearchRequest>(),
            Done,
            Control.Create(new PagedResults(0, [])),
            Control.Create(new PagedResults(0, [1])));
        await Assert.ThrowsAsync<LdapFormatException>(() => Soon(searching));

        searching = client.DirSyncAsync(Everything, DirSyncFlags.None);
        await server.SendAsync(
            await server.ReceiveAsync<SearchRequest>(),
            Done,
            Control.Create(new DirSyncResponse(false, [1])),
            Control.Create(new DirSyncResponse(true, [1])));
        await Assert.ThrowsAsync<LdapFormatException>(() => Soon(searching));
    }
}
