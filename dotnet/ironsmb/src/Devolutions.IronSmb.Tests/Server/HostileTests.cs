using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>Clients that break the rules on purpose, and servers that a man in the middle speaks for.</summary>
public abstract class HostileTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : HostileTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        // [MS-SMB2] 3.3.6.3: connections on which nobody logs in end at the limit, wherever they stopped; the others stay.
        // The limit is by the clock of the test: how long the logins take does not matter.
        [Fact]
        public async Task ConnectionsWithoutALoginEnd()
        {
            var time = new ManualTime();
            await using var server = LocalServer.Start(customize: options => options with { Time = time });
            using var loggedIn = await RawClient.AuthenticateAsync(server);
            using var silent = await RawClient.OpenAsync(server);
            using var halfWay = await RawClient.ConnectAsync(server);
            Assert.Equal(1, await halfWay.StartSessionsAsync(1));
            await time.TimersAsync(3);
            var limit = new SmbServerOptions { SecurityContextFactory = SspiSecurityContextFactory.Instance }.LoginTimeout;
            time.Advance(limit - TimeSpan.FromTicks(1));
            Assert.Equal(1, await halfWay.StartSessionsAsync(1));
            time.Advance(TimeSpan.FromTicks(1));
            await silent.ExpectEndAsync();
            await halfWay.ExpectEndAsync();
            Assert.Equal(NtStatus.Success, await loggedIn.RequestAsync(loggedIn.NextHeader(), new EchoRequest()));
        }

        // [MS-SMB2] 3.3.5.3: Windows clients begin in SMB1. They do so once, and get SMB 2.0.2 when there is nothing
        // newer.
        [Fact]
        public async Task Smb1NegotiatesSmb2()
        {
            await using var server = LocalServer.Start();
            using var client = await RawClient.ConnectAsync(
                server.Address, server.Options, TestServer.Credential, fromSmb1: true);
            await client.AuthenticateAsync();
            Assert.Equal(NtStatus.Success, await client.RequestAsync(client.NextHeader(), new EchoRequest()));

            using var twice = await RawClient.OpenAsync(server);
            await twice.SendAsync(RawClient.Smb1Negotiate);
            await twice.ReceiveAsync();
            await twice.SendAsync(RawClient.Smb1Negotiate);
            await twice.ExpectEndAsync();

            await using var old = LocalServer.Start(
                customize: options => options with { Dialects = [Dialect.Smb202] });
            using var first = await RawClient.OpenAsync(old);
            await first.SendAsync(RawClient.Smb1Negotiate);
            var response = Assert.Single(await first.ReceiveAsync());
            Assert.Equal(Dialect.Smb202, Assert.IsType<NegotiateResponse>(response.Body).Dialect);
        }

        // A client that does not read the NEGOTIATE response.
        [Fact]
        public async Task ConnectionsThatAreNotReadEndToo()
        {
            await using var server = LocalServer.Start();
            var (client, stream) = DuplexStream.CreatePair(16);
            using var smb = new SmbServer(new SmbServerOptions
            {
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                LoginTimeout = TimeSpan.FromSeconds(1),
            });
            var serving = smb.ServeAsync(stream);
            var negotiator = new Negotiator(server.Options, "localhost");
            await SmbTransport.WriteFrameAsync(client, negotiator.Request.EncodeRequest(new Header { Credits = 1 }));
            await serving.WaitAsync(TestServer.Patience);
        }

        // On Linux, an accept tells what the network had to say of the connection it was to return.
        [Fact]
        public void ErrorsOfOneConnectionDoNotStopTheListener()
        {
            foreach (var error in new[]
            {
                SocketError.ConnectionReset, SocketError.NetworkDown, SocketError.HostUnreachable,
                SocketError.AccessDenied, SocketError.TooManyOpenSockets, SocketError.TimedOut,
            })
            {
                Assert.False(SmbServer.IsOfListener(error), $"{error}");
            }

            Assert.True(SmbServer.IsOfListener(SocketError.OperationAborted));
            Assert.True(SmbServer.IsOfListener(SocketError.NotSocket));
        }

        // [MS-SMB2] 3.3.5.18: no directory listing larger than MaxTransactSize.
        [Fact]
        public async Task ResponsesAreNotLargerThanNegotiated()
        {
            await using var server = LocalServer.Start(customize: options => options with { MaxIOSize = 65536 });
            using var client = await RawClient.AuthenticateAsync(server);
            Assert.Equal(NtStatus.InvalidParameter, await client.RequestAsync(
                client.NextHeader(2), new QueryDirectoryRequest { OutputBufferLength = 65537 }));
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : HostileTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    // [MS-SMB2] 3.3.5.2.3: whether it is one multi-credit request or the second message of a compound chain sent with
    // one credit.
    [SkippableFact]
    public async Task RequestsBeyondTheCreditsGrantedEndTheConnection()
    {
        await using var server = await StartAsync();
        using (var client = await NegotiatedAsync(server))
        {
            await client.SendAsync(Encode(1, 1, new EchoRequest()));
            await client.ReceiveAsync();
            await client.SendAsync(Encode(2, 64, new EchoRequest())); // It has one.
            await client.ExpectEndAsync();
        }

        using (var client = await NegotiatedAsync(server))
        {
            var chain = new[] { Encode(1, 1, new EchoRequest()), Encode(2, 1, new EchoRequest()) };
            Framing.ChainCompound(chain);
            await client.SendAsync(chain.SelectMany(message => message).ToArray());
            await client.ExpectEndAsync();
        }
    }

    // What a client may make the server keep, and compare for each new lock, is limited.
    [SkippableFact]
    public async Task LocksAndUnreadPipesAreLimited()
    {
        const LockFlags Exclusive = LockFlags.ExclusiveLock | LockFlags.FailImmediately;
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("locks.bin", ReadWrite);
        await file.LockAsync([.. Enumerable.Range(0, 8192).Select(at => new LockElement((ulong)at, 1, Exclusive))]);
        await FailsAsync(
            NtStatus.InsufficientResources, () => file.LockAsync([new LockElement(9000, 1, Exclusive)]));

        var ipc = await tree.Session.ConnectTreeAsync("IPC$");
        await using var pipe = await ipc.OpenAsync("srvsvc", SmbOpenOptions.Pipe);
        var mebibyte = new byte[1 << 20];
        for (var i = 0; i < 16; i++)
        {
            await pipe.WriteAsync(0, mebibyte);
        }

        await FailsAsync(NtStatus.InsufficientResources, () => pipe.WriteAsync(0, mebibyte));
        await pipe.ReadBlockAsync(0, 4096);
        await pipe.WriteAsync(0, mebibyte);
    }

    // The keys of an encrypted session protect the refusal of its reauthentication; it ends then.
    [SkippableFact]
    public async Task AFailedReauthenticationIsAnsweredEncrypted()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.AuthenticateAsync(server);
        var setup = new SessionSetupRequest { SecurityBuffer = new byte[] { 1, 2, 3 } };
        Assert.Equal(NtStatus.LogonFailure, await client.RequestAsync(client.NextHeader(), setup));
        await client.SendEncryptedAsync(
            (client.NextHeader(), new TreeConnectRequest { Path = @"\\server\share" }));
        await client.ExpectEndAsync();
    }

    // A transport header announces 16 MiB, then nothing comes: the server goes on with the others.
    [SkippableFact]
    public async Task AnAnnouncedFrameThatNeverComes()
    {
        await using var server = await StartAsync();
        var idle = new List<RawClient>();
        for (var i = 0; i < 32; i++)
        {
            idle.Add(await RawClient.OpenAsync(server));
            await idle[^1].SendUnframedAsync(new byte[] { 0, 0xFF, 0xFF, 0xFF });
        }

        using var client = await NegotiatedAsync(server);
        await client.SendAsync(Encode(1, 1, new EchoRequest()));
        await client.ReceiveAsync();
        idle.ForEach(connection => connection.Dispose());
    }

    // [MS-SMB2] 3.3.5.2.1.1: the header names the session whose key decrypted the request.
    [SkippableFact]
    public async Task EncryptedRequestsNameTheirOwnSession()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.AuthenticateAsync(server);
        Assert.Equal(NtStatus.Success, await client.RequestAsync(client.NextHeader(), new EchoRequest()));
        await client.SendEncryptedAsync((
            client.NextHeader() with { SessionId = client.SessionId + 1 }, new EchoRequest()));
        await client.ExpectEndAsync();
    }

    // [MS-SMB2] 3.2.5.1.3: the client checks a response with the keys of the session of its request, whatever session
    // the response names.
    [SkippableFact]
    public async Task ForgedResponsesAreRefused()
    {
        await using var server = await StartAsync();
        await File.WriteAllBytesAsync(server.PathOf("true.txt"), "true"u8.ToArray());
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, RequireSigning = true });
        var file = await tree.OpenAsync("true.txt", SmbOpenOptions.Read);
        Assert.Equal("true"u8.ToArray(), (await file.ReadBlockAsync(0, 4)).ToArray());
        relay.OnResponse = Forger.Forge;
        await Assert.ThrowsAsync<SmbProtocolException>(() => file.ReadBlockAsync(0, 4));
    }

    // [MS-SMB2] 3.2.5.1.3, 3.2.5.3.1: the server signs it on every dialect, and a client that requires signing (or
    // whose server does) wants to see it.
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheFinalSessionSetupResponseMustBeSigned(bool serverRequires)
    {
        await using var server = await StartAsync(new() { RequireSigning = serverRequires });
        foreach (var dialect in Dialects.All)
        {
            var client = await server.ConnectAsync(o => o.WithDialectRange(dialect, dialect) with
            {
                Connector = new RelayConnector { OnResponse = Forger.UnsignSessionSetup },
                RequireSigning = !serverRequires,
            });
            var error = await Assert.ThrowsAsync<SmbProtocolException>(
                () => client.AuthenticateAsync(TestServer.Credential));
            Assert.Contains("not signed", error.Message, StringComparison.Ordinal);
        }
    }

    // [MS-SMB2] 3.3.5.2.3: a message id is good for one request.
    [SkippableFact]
    public async Task AReplayedMessageIdEndsTheConnection()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.AuthenticateAsync(server);
        var header = client.NextHeader();
        Assert.Equal(NtStatus.Success, await client.RequestAsync(header, new EchoRequest()));
        await client.SendEncryptedAsync((header, new EchoRequest()));
        await client.ExpectEndAsync();
    }

    // [MS-SMB2] 3.3.5.2.5: a request pays for the payload it moves.
    [SkippableFact]
    public async Task UnderchargedRequestsAreRefused()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.AuthenticateAsync(server);
        var read = new ReadRequest { Length = 65537 };
        Assert.Equal(NtStatus.InvalidParameter, await client.RequestAsync(client.NextHeader(1), read));

        // It has no tree: that is what the server says once the charge is right.
        Assert.Equal(NtStatus.NetworkNameDeleted, await client.RequestAsync(client.NextHeader(2), read));
    }

    // [MS-SMB2] 3.3.5.2.7.2: a related request uses the handle that the one before it names, not only one it opened,
    // and one without a handle before it fails.
    [SkippableFact]
    public async Task RelatedRequestsTakeTheHandleOfTheOneBefore()
    {
        await using var server = await StartAsync();
        await (await server.ConnectTreeAsync()).WriteAllBytesAsync("a.txt", new byte[3]);
        using var client = await RawClient.AuthenticateAsync(server);
        await client.SendEncryptedAsync(
            (client.NextHeader(), new TreeConnectRequest { Path = $@"\\localhost\{TestServer.Share}" }));
        var treeId = (await client.ReceiveAsync())[0].Header.TreeId;
        await client.SendEncryptedAsync((client.NextHeader() with { TreeId = treeId }, new CreateRequest
        {
            Name = "a.txt",
            DesiredAccess = AccessMask.FileReadData,
            CreateDisposition = CreateDisposition.Open,
        }));
        var fileId = Assert.IsType<CreateResponse>((await client.ReceiveAsync())[0].Body).FileId;

        async Task<NtStatus[]> ChainAsync(params RequestBody[] bodies)
        {
            await client.SendEncryptedAsync([.. bodies.Select((body, index) => (
                client.NextHeader() with
                {
                    TreeId = treeId,
                    Flags = index == 0 ? 0 : HeaderFlags.RelatedOperations,
                },
                body))]);
            return [.. (await client.ReceiveAsync()).Select(response => response.Header.Status)];
        }

        var related = new ReadRequest { Length = 3, FileId = FileId.Related };
        var close = new CloseRequest { FileId = FileId.Related };
        Assert.Equal(
            [NtStatus.Success, NtStatus.Success], await ChainAsync(related with { FileId = fileId }, close));
        Assert.Equal(
            [NtStatus.Success, NtStatus.InvalidHandle, NtStatus.InvalidHandle],
            await ChainAsync(new EchoRequest(), related, close));

        // Related to nothing.
        using var other = await NegotiatedAsync(server);
        await other.SendAsync(new EchoRequest().EncodeRequest(
            new Header { MessageId = 1, CreditCharge = 1, Credits = 1, Flags = HeaderFlags.RelatedOperations }));
        Assert.Equal(NtStatus.InvalidParameter, (await other.ReceiveAsync())[0].Header.Status);
    }

    // [MS-SMB2] 3.3.5.2.9: CLOSE, LOCK and LOGOFF go on while the session reauthenticates.
    [SkippableFact]
    public async Task ClosesGoOnDuringAReauthentication()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.AuthenticateAsync(server);
        using var setup = client.NewSetup();
        Assert.Equal(
            NtStatus.MoreProcessingRequired, await client.RequestAsync(client.NextHeader(), await setup.StartAsync()));

        // It has no tree: the CLOSE gets past the session, a CREATE does not.
        Assert.Equal(
            NtStatus.NetworkNameDeleted, await client.RequestAsync(client.NextHeader(), new CloseRequest()));
        Assert.Equal(
            NtStatus.UserSessionDeleted, await client.RequestAsync(client.NextHeader(), new CreateRequest()));
    }

    // Sessions nobody authenticated do not pile up on a connection.
    [SkippableFact]
    public async Task SessionsBeingSetUpAreLimited()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.ConnectAsync(server);
        Assert.InRange(await client.StartSessionsAsync(200), 1, 199);
    }

    // [MS-SMB2] 3.3.5.2.6.
    [SkippableFact]
    public async Task AnUnknownCommandEndsTheConnection()
    {
        await using var server = await StartAsync();
        using var client = await NegotiatedAsync(server);
        var message = Encode(1, 1, new EchoRequest());
        message[Header.CommandOffset] = 0x50;
        await client.SendAsync(message);
        await client.ExpectEndAsync();
    }

    // [MS-SMB2] 3.3.5.2.4: nothing can have signed it.
    [SkippableFact]
    public async Task ASignedNegotiateIsRefused()
    {
        await using var server = await StartAsync();
        using var client = await RawClient.OpenAsync(server);
        var message = Encode(0, 1, Negotiate());
        message[Header.FlagsOffset] |= (byte)HeaderFlags.Signed;
        await client.SendAsync(message);
        Assert.Equal(NtStatus.InvalidParameter, (await client.ReceiveAsync())[0].Header.Status);
    }

    // The counts would send the caller past its data.
    [SkippableFact]
    public async Task CountsBeyondTheRequestAreRefused()
    {
        await using var server = await StartAsync();
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, AlwaysSign = false });
        var file = await tree.OpenAsync("count.txt", ReadWrite);
        await file.WriteAsync(0, "data"u8.ToArray());
        relay.OnResponse = Forger.AddOneByte;
        await Assert.ThrowsAsync<SmbProtocolException>(() => file.WriteAsync(0, "data"u8.ToArray()));
        await Assert.ThrowsAsync<SmbProtocolException>(() => file.ReadBlockAsync(0, 4));
    }

    // Nor can it return more than the client has room for.
    [SkippableFact]
    public async Task OutputsBeyondTheRequestAreRefused()
    {
        await using var server = await StartAsync();
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, AlwaysSign = false });
        await using var file = await tree.OpenAsync("output.txt", ReadWrite);
        await using var directory = await tree.OpenAsync(
            "", SmbOpenOptions.Read with { Options = CreateOptions.DirectoryFile });
        relay.OnResponse = Forger.LengthenOutputs;
        await Assert.ThrowsAsync<SmbProtocolException>(() => file.GetMetadataAsync());
        await Assert.ThrowsAsync<SmbProtocolException>(() => tree.Session.GetNetworkInterfacesAsync());
        await Assert.ThrowsAsync<SmbProtocolException>(() => FileTests.ToListAsync(directory.ListAsync()));
        var changes = directory.WaitForChangesAsync(CompletionFilter.FileName, false);
        await Task.Delay(100);
        await File.WriteAllBytesAsync(server.PathOf("new.txt"), new byte[1]);
        await using var other = await tree.OpenAsync("another.txt", ReadWrite);
        await Assert.ThrowsAsync<SmbProtocolException>(() => changes.WaitAsync(TestServer.Patience));
    }

    // Nothing signs the guest flag of a SESSION_SETUP response: it is no reason to go on in clear.
    [SkippableFact]
    public async Task AForgedGuestSessionDoesNotTurnEncryptionOff()
    {
        await using var server = await StartAsync();
        var client = await server.ConnectAsync(o => o with
        {
            Connector = new RelayConnector { OnResponse = Forger.MakeGuest },
            Encryption = EncryptionMode.Required,
        });
        var error = await Assert.ThrowsAsync<SmbProtocolException>(
            () => client.AuthenticateAsync(TestServer.Credential));
        Assert.Contains("guest", error.Message, StringComparison.Ordinal);
    }

    // [MS-SMB2] 3.2.4.2.4, 3.3.5.7: the TREE_CONNECT of SMB 3.1.1 is signed even when nobody requires signing, and
    // FSCTL_VALIDATE_NEGOTIATE_INFO always is.
    [SkippableFact]
    public async Task TreeConnectsAreSignedWhateverTheConfiguration()
    {
        await using var server = await StartAsync();
        foreach (var dialect in new[] { Dialect.Smb302, Dialect.Smb311 })
        {
            var tree = await server.ConnectTreeAsync(
                o => o.WithDialectRange(dialect, dialect) with { AlwaysSign = false });
            await tree.WriteAllBytesAsync("unsigned.txt", "data"u8.ToArray());
        }

        using var client = await RawClient.AuthenticateAsync(server);
        await client.SendAsync(
            new TreeConnectRequest { Path = $@"\\localhost\{TestServer.Share}" }.EncodeRequest(client.NextHeader()));
        await client.ExpectEndAsync();
    }

    // [MS-SMB2] 3.2.5.5: a man in the middle who takes SMB 3.x off the client's offer gets it SMB 2.1, without
    // encryption: the validation finds that out, signed even when the client does not sign its other requests.
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADowngradeToSmb2IsNoticed(bool alwaysSign)
    {
        await using var server = await StartAsync();
        var relay = new RelayConnector
        {
            OnFirstRequest = frame =>
            {
                // DialectCount: SMB 2.1, the first, stays alone.
                frame[Header.Size + 2] = 1;
                return frame;
            },
        };
        var session = await server.AuthenticateAsync(
            o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb302) with { Connector = relay, AlwaysSign = alwaysSign });
        Assert.Equal(Dialect.Smb21, session.Client.ConnectionInfo.Dialect);
        await Assert.ThrowsAnyAsync<Exception>(() => session.ConnectTreeAsync(TestServer.Share));
        Assert.False(session.Client.IsConnected);
    }

    // A server that does not finish the authentication has not proven who it is.
    [SkippableFact]
    public async Task AnUnfinishedAuthenticationIsRefused()
    {
        await using var server = await StartAsync();
        var client = await server.ConnectAsync(o => o.WithDialectRange(Dialect.Smb30, Dialect.Smb302) with
        {
            Connector = new RelayConnector { OnResponse = Forger.DropLastToken },
        });
        await Assert.ThrowsAsync<SmbProtocolException>(() => client.AuthenticateAsync(TestServer.Credential));
    }

    // A READ may return less than it was asked for before the end of the file.
    [SkippableFact]
    public async Task ShortReadsAreContinued()
    {
        await using var server = await StartAsync();
        var data = TestData.Pattern(300_000, 7);
        await File.WriteAllBytesAsync(server.PathOf("short.bin"), data);
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, AlwaysSign = false });
        relay.OnResponse = Forger.HalveReads;
        FileTests.Same(data, await tree.ReadAllBytesAsync("short.bin"));
    }

    // A name in a listing is one of a file in the directory: with a separator, a download would leave its folder.
    [SkippableFact]
    public async Task ListedNamesHaveNoSeparators()
    {
        await using var server = await StartAsync();
        await File.WriteAllBytesAsync(server.PathOf("..#up.txt"), new byte[1]);
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, AlwaysSign = false });
        Assert.Equal("..#up.txt", Assert.Single(await FileTests.ToListAsync(tree.ListAsync(""))).FileName);
        foreach (var separator in @"\/")
        {
            relay.OnResponse = frame => Forger.ReplaceHashes(frame, separator);
            await Assert.ThrowsAnyAsync<WireFormatException>(() => FileTests.ToListAsync(tree.ListAsync("")));
        }
    }

    // The chunks of a file said to end at the largest offset do not go beyond it.
    [SkippableFact]
    public async Task ReadsNearTheLargestOffset()
    {
        await using var server = await StartAsync();
        await File.WriteAllBytesAsync(server.PathOf("small.bin"), new byte[10]);
        var relay = new RelayConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay, AlwaysSign = false });
        await using var file = await tree.OpenAsync("small.bin", SmbOpenOptions.Read);
        relay.OnResponse = Forger.EndlessFile;
        Assert.Equal(ulong.MaxValue, (await file.GetMetadataAsync()).Length);
        try
        {
            Assert.Empty(await file.ReadToEndAsync(ulong.MaxValue - 100).WaitAsync(TestServer.Patience));
        }
        catch (SmbStatusException)
        {
            // The server has nothing there, or refuses the offset.
        }

        Assert.Equal(10, (await file.ReadBlockAsync(0, 100)).Length);
    }

    // Data that would end beyond the largest offset does not go on at the start of the file.
    [SkippableFact]
    public async Task WritesDoNotWrapAround()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("wrap.bin", ReadWrite);
        await file.WriteAsync(0, "start"u8.ToArray());
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => file.WriteAsync(ulong.MaxValue, new byte[tree.Session.Client.MaxWriteSize + 1]));
        Assert.Equal("start"u8.ToArray(), await tree.ReadAllBytesAsync("wrap.bin"));

        // One request with this offset appends ([MS-SMB2] 2.2.21).
        await file.WriteAsync(ulong.MaxValue, " end"u8.ToArray());
        Assert.Equal("start end"u8.ToArray(), await tree.ReadAllBytesAsync("wrap.bin"));
    }

    // [MS-SMB2] 3.3.5.14: a LOCK sent again with its LockSequence succeeds without being carried out twice.
    [SkippableFact]
    public async Task ARepeatedLockIsNotTakenTwice()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var file = await tree.OpenAsync("locked.txt", ReadWrite);
        async Task<NtStatus> LockAsync(uint sequence, LockFlags flags) => (await tree.Session.RequestRawAsync(
            new LockRequest
            {
                LockSequence = sequence,
                FileId = file.FileId,
                Locks = [new LockElement(0, 10, flags)],
            },
            tree.TreeId)).Header.Status;

        // Bucket 1, number 1; then the same again.
        const LockFlags Exclusive = LockFlags.ExclusiveLock | LockFlags.FailImmediately;
        Assert.Equal(NtStatus.Success, await LockAsync(0x11, Exclusive));
        Assert.Equal(NtStatus.Success, await LockAsync(0x11, Exclusive));

        // Another number is another request, and bucket 0 keeps none.
        Assert.Equal(NtStatus.LockNotGranted, await LockAsync(0x12, Exclusive));
        Assert.Equal(NtStatus.LockNotGranted, await LockAsync(0x01, Exclusive));
        Assert.Equal(NtStatus.Success, await LockAsync(0x13, LockFlags.Unlock));
        Assert.Equal(NtStatus.Success, await LockAsync(0x13, LockFlags.Unlock));
        Assert.Equal(NtStatus.RangeNotLocked, await LockAsync(0x14, LockFlags.Unlock));
    }

    // [MS-SMB2] 3.3.5.15: IOCTLs that are not FSCTLs, and FSCTLs about no file that name one.
    [SkippableFact]
    public async Task MalformedIoctlsAreRefused()
    {
        await using var server = await StartAsync();
        var session = await server.AuthenticateAsync();
        var ipc = await session.ConnectTreeAsync("IPC$");
        async Task<NtStatus> ControlAsync(IoctlFlags flags, FileId file) => (await session.RequestRawAsync(
            new IoctlRequest
            {
                ControlCode = ControlCode.QueryNetworkInterfaceInfo,
                FileId = file,
                MaxOutputResponse = 65536,
                Flags = flags,
            },
            ipc.TreeId)).Header.Status;
        Assert.Equal(NtStatus.NotSupported, await ControlAsync(IoctlFlags.None, FileId.Related));
        Assert.Equal(NtStatus.InvalidParameter, await ControlAsync(IoctlFlags.IsFsctl, new FileId(1, 1)));
    }

    // [MS-SMB2] 3.2.5.14.12: a negotiation that cannot be validated ends the connection.
    [SkippableFact]
    public async Task ADoubtfulNegotiationEndsTheConnection()
    {
        await using var server = await StartAsync();
        var relay = new RelayConnector();
        var client = await server.ConnectAsync(
            o => o.WithDialectRange(Dialect.Smb30, Dialect.Smb302) with { Connector = relay });
        var session = await client.AuthenticateAsync(TestServer.Credential);
        await client.EchoAsync();
        relay.OnResponse = Forger.UnsignIoctls;
        await Assert.ThrowsAsync<SmbProtocolException>(() => session.ConnectTreeAsync(TestServer.Share));
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => client.EchoAsync());
    }

    // [MS-SMB2] 3.3.5.15.12: a client without room for the answer is not one to talk to.
    [SkippableFact]
    public async Task AValidationWithoutRoomForItsAnswerEndsTheConnection()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(Dialect.Smb30, Dialect.Smb302));
        var info = tree.Session.Client.ConnectionInfo;
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => tree.Session.RequestRawAsync(
            new IoctlRequest
            {
                ControlCode = ControlCode.ValidateNegotiateInfo,
                FileId = FileId.Related,
                Input = new ValidateNegotiateInfoRequest
                {
                    Capabilities = info.ClientCapabilities,
                    Guid = info.ClientGuid,
                    SecurityMode = info.ClientSecurityMode,
                    Dialects = info.OfferedDialects,
                }.Encode(),
                MaxOutputResponse = 23,
                Flags = IoctlFlags.IsFsctl,
            },
            tree.TreeId));
    }

    private static byte[] Encode(ulong messageId, ushort charge, RequestBody body) => body.EncodeRequest(
        new Header { MessageId = messageId, CreditCharge = charge, Credits = 1 });

    private static NegotiateRequest Negotiate() => new()
    {
        SecurityMode = SecurityMode.SigningEnabled,
        Capabilities = Capabilities.LargeMtu,
        ClientGuid = Guid.NewGuid(),
        Dialects = [Dialect.Smb302],
    };

    /// <summary>A connection that negotiated SMB 3.0.2, with one credit.</summary>
    private static async Task<RawClient> NegotiatedAsync(TestServer server)
    {
        var client = await RawClient.OpenAsync(server);
        await client.SendAsync(Encode(0, 1, Negotiate()));
        Assert.Equal(NtStatus.Success, (await client.ReceiveAsync())[0].Header.Status);
        return client;
    }
}
