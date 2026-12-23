using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>The multiplexed connection, against a server played by the test.</summary>
public class ConnectionTests
{
    private static readonly TimeSpan Moment = TimeSpan.FromMilliseconds(100);

    [Fact]
    public async Task ResponsesAreMatchedByMessageId()
    {
        using var peer = new Peer();
        await peer.GrantAsync(10);
        var first = peer.SendAsync(new EchoRequest());
        var second = peer.SendAsync(new EchoRequest());
        var one = await peer.ReceiveAsync();
        var two = await peer.ReceiveAsync();
        Assert.Equal((1u, 2u), (one.Header.MessageId, two.Header.MessageId));
        await peer.AnswerAsync(two, new EchoResponse());
        await second;
        Assert.False(first.IsCompleted);

        // An interim response, then one nobody asked for, change nothing.
        await peer.AnswerAsync(one, new ErrorResponse(), NtStatus.Pending, asyncId: 7);
        await peer.AnswerAsync(one with { Header = one.Header with { MessageId = 99 } }, new EchoResponse());
        await Task.Delay(Moment);
        Assert.False(first.IsCompleted);
        await peer.AnswerAsync(one, new EchoResponse());
        await first;
    }

    /// <summary>
    /// A CANCEL costs no credit, and may be what gives some back: it does not wait for credits, even behind a request
    /// that does.
    /// </summary>
    [Fact]
    public async Task CancelsDoNotWaitForCredits()
    {
        using var peer = new Peer();
        using var left = new CancellationTokenSource();
        var waiting = peer.SendAsync(new EchoRequest(), left.Token);
        var request = await peer.ReceiveAsync();
        await peer.AnswerAsync(request, new ErrorResponse(), NtStatus.Pending, asyncId: 42, credits: 0);
        var next = peer.SendAsync(new EchoRequest());
        await Task.Delay(Moment);
        left.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        var cancel = await peer.ReceiveAsync();
        Assert.IsType<CancelRequest>(cancel.Body);
        Assert.True(cancel.Header.IsAsync);
        Assert.Equal(42u, cancel.Header.AsyncId);
        Assert.False(next.IsCompleted);

        await peer.AnswerAsync(request, new ErrorResponse(), NtStatus.Cancelled, credits: 1);
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse());
        await next;
    }

    [Fact]
    public async Task ACancelBeforeAnyResponseNamesTheMessage()
    {
        using var peer = new Peer();
        await peer.GrantAsync(5);
        using var left = new CancellationTokenSource(Moment);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => peer.SendAsync(new EchoRequest(), left.Token));
        var request = await peer.ReceiveAsync();
        var cancel = await peer.ReceiveAsync();
        Assert.Equal(Command.Cancel, cancel.Header.Command);
        Assert.Equal(request.Header.MessageId, cancel.Header.MessageId);
        Assert.False(cancel.Header.IsAsync);
    }

    /// <summary>
    /// The server may have opened the file before the CANCEL of a CREATE reached it: nobody knows the handle, which
    /// would keep the file open as long as the session lives.
    /// </summary>
    [Fact]
    public async Task WhatAnAbandonedRequestMadeIsUndone()
    {
        using var peer = new Peer();
        await peer.GrantAsync(10);
        using (var left = new CancellationTokenSource(Moment))
        {
            var opening = peer.Connection.SendAsync(
                new Request(new CreateRequest { Name = "a" }) { TreeId = 5 }, left.Token);
            var create = await peer.ReceiveAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening);
            Assert.IsType<CancelRequest>((await peer.ReceiveAsync()).Body);
            await peer.AnswerAsync(create, new CreateResponse { FileId = new FileId(3, 4) });
        }

        var close = await peer.ReceiveAsync();
        Assert.Equal(new FileId(3, 4), Assert.IsType<CloseRequest>(close.Body).FileId);
        Assert.Equal(5u, close.Header.TreeId);
        await peer.AnswerAsync(close, new CloseResponse());

        using (var left = new CancellationTokenSource(Moment))
        {
            var connecting = peer.SendAsync(new TreeConnectRequest { Path = @"\\s\t" }, left.Token);
            var connect = await peer.ReceiveAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connecting);
            await peer.ReceiveAsync();
            await peer.AnswerAsync(connect, new TreeConnectResponse { ShareType = ShareType.Disk }, treeId: 9);
        }

        var disconnect = await peer.ReceiveAsync();
        Assert.IsType<TreeDisconnectRequest>(disconnect.Body);
        Assert.Equal(9u, disconnect.Header.TreeId);
        await peer.AnswerAsync(disconnect, new TreeDisconnectResponse());

        var range = new LockElement { Offset = 10, Length = 20, Flags = LockFlags.ExclusiveLock };
        using (var left = new CancellationTokenSource(Moment))
        {
            var locking = peer.SendAsync(new LockRequest { FileId = new FileId(3, 4), Locks = [range] }, left.Token);
            var request = await peer.ReceiveAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => locking);
            await peer.ReceiveAsync();
            await peer.AnswerAsync(request, new LockResponse());
        }

        var unlock = Assert.IsType<LockRequest>((await peer.ReceiveAsync()).Body);
        Assert.Equal(new FileId(3, 4), unlock.FileId);
        Assert.Equal([range with { Flags = LockFlags.Unlock }], unlock.Locks);
    }

    /// <summary>A request given up while its frame is written leaves whole frames, and is cancelled.</summary>
    [Fact]
    public async Task ARequestGivenUpWhileItIsWrittenLeavesWholeFrames()
    {
        using var peer = new Peer(window: 4096);
        await peer.GrantAsync(10);
        using var left = new CancellationTokenSource(Moment);
        var write = new WriteRequest { Data = TestData.Pattern(60_000, 1) };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => peer.SendAsync(write, left.Token));
        var echo = peer.SendAsync(new EchoRequest());
        Assert.Equal(60_000, Assert.IsType<WriteRequest>((await peer.ReceiveAsync()).Body).Data.Length);
        Assert.IsType<CancelRequest>((await peer.ReceiveAsync()).Body);
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse());
        await echo;
    }

    [Fact]
    public async Task TheTimeoutCoversCreditsAndWriting()
    {
        using (var peer = new Peer())
        {
            // Waiting for credits, behind a request that is not answered.
            var first = peer.SendAsync(new EchoRequest());
            peer.Connection.RequestTimeout = Moment;
            await Assert.ThrowsAsync<TimeoutException>(() => peer.SendAsync(new EchoRequest()));
            Assert.False(first.IsCompleted);
        }

        using (var peer = new Peer(window: 4096))
        {
            // The server does not read.
            await peer.GrantAsync(10);
            peer.Connection.RequestTimeout = Moment;
            var write = new WriteRequest { Data = new byte[60_000] };
            await Assert.ThrowsAsync<TimeoutException>(() => peer.SendAsync(write));
            await Assert.ThrowsAsync<TimeoutException>(() => peer.SendAsync(new EchoRequest()));
        }
    }

    /// <summary>
    /// On a slow link, the answers to earlier requests start the time again, those to later ones do not: a request that
    /// the server forgot ends.
    /// </summary>
    [Fact]
    public async Task TheTimeoutStartsAgainWithEarlierAnswers()
    {
        var timeout = TimeSpan.FromSeconds(3);
        using var peer = new Peer();
        await peer.GrantAsync(10);
        peer.Connection.RequestTimeout = timeout;
        var first = peer.SendAsync(new EchoRequest());
        var one = await peer.ReceiveAsync();
        await Task.Delay(timeout / 2);
        var second = peer.SendAsync(new EchoRequest());
        var two = await peer.ReceiveAsync();
        await Task.Delay(timeout / 3);
        await peer.AnswerAsync(one, new EchoResponse());
        await first;
        await Task.Delay(timeout * 0.8);

        // Longer than the timeout after it was sent.
        Assert.False(second.IsCompleted);
        var third = peer.SendAsync(new EchoRequest());
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse());
        await third;
        await Assert.ThrowsAsync<TimeoutException>(() => second.WaitAsync(timeout * 0.8));
        Assert.Equal(two.Header.MessageId, (await peer.ReceiveAsync()).Header.MessageId);
    }

    [Fact]
    public async Task RequestsThatWaitForOthersHaveNoTimeout()
    {
        using var peer = new Peer();
        peer.Connection.RequestTimeout = Moment;
        var waiting = peer.Connection.SendAsync(new Request(new ChangeNotifyRequest()) { Waits = true }, default);
        var request = await peer.ReceiveAsync();
        await Task.Delay(3 * Moment);
        await peer.AnswerAsync(request, new ChangeNotifyResponse());
        await waiting;
    }

    /// <summary>The server refuses an older ChannelSequence than it has seen: a request that waits takes the new
    /// one.</summary>
    [Fact]
    public async Task TheChannelSequenceIsThatOfTheSending()
    {
        using var peer = new Peer();
        var first = peer.SendAsync(new EchoRequest());
        ushort sequence = 1;
        var second = peer.Connection.SendAsync(
            new Request(new EchoRequest()) { ChannelSequence = () => sequence }, default);
        await Task.Delay(Moment);
        sequence = 2;
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse());
        await first;
        var late = await peer.ReceiveAsync();
        Assert.Equal(2u, (uint)late.Header.Status);
        await peer.AnswerAsync(late, new EchoResponse());
        await second;
    }

    /// <summary>
    /// Some failures of an IOCTL carry an IOCTL body ([MS-SMB2] 3.3.4.4), such as a refused server-side copy.
    /// </summary>
    [Fact]
    public async Task AnErrorStatusIsAnErrorWhateverTheBody()
    {
        using var peer = new Peer();
        var control = peer.SendAsync(new IoctlRequest());
        await peer.AnswerAsync(await peer.ReceiveAsync(), new IoctlResponse(), NtStatus.InvalidParameter);
        var response = await control;
        Assert.IsType<IoctlResponse>(response.Body);
        var error = Assert.Throws<SmbStatusException>(() => response.Check(Command.Ioctl));
        Assert.Equal(NtStatus.InvalidParameter, error.Status);
    }

    [Fact]
    public async Task WithoutCreditsNorRequestsNothingCanBeSent()
    {
        using var peer = new Peer();
        var echo = peer.SendAsync(new EchoRequest());
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse(), credits: 0);
        await echo;
        await Assert.ThrowsAsync<SmbCreditsException>(() => peer.SendAsync(new EchoRequest()));
    }

    /// <summary>
    /// A session ends with a request waiting in it: its caller hears of it, and an encrypted answer that comes all the
    /// same does not end the connection, which has other sessions to serve.
    /// </summary>
    [Fact]
    public async Task AnEncryptedAnswerAfterTheSession()
    {
        using var peer = new Peer();
        using var key = new EncryptionKey(Cipher.Aes128Gcm, new byte[16]);
        var crypto = new SessionCrypto { Encryption = key, Decryption = key };
        peer.Connection.RegisterSession(5, crypto);
        var waiting = peer.Connection.SendAsync(
            new Request(new EchoRequest()) { SessionId = 5, Session = crypto, Encrypt = true }, default);
        await SmbTransport.ReadFrameAsync(peer.Stream);
        Assert.True(peer.Connection.UnregisterSession(5));
        var error = await Assert.ThrowsAsync<SmbStatusException>(() => waiting.WaitAsync(TestServer.Patience / 6));
        Assert.Equal(NtStatus.UserSessionDeleted, error.Status);

        var header = new Header(Command.Echo) { SessionId = 5, Credits = 10, Flags = HeaderFlags.ServerToRedir };
        var late = new ResponseMessage(header, new EchoResponse()).Encode();
        await SmbTransport.WriteFrameAsync(peer.Stream, key.Encrypt(5, late));
        var other = peer.SendAsync(new EchoRequest());
        await peer.AnswerAsync(await peer.ReceiveAsync(), new EchoResponse());
        await other;
    }

    [Fact]
    public async Task TheEndOfTheConnectionFailsItsRequests()
    {
        using (var peer = new Peer())
        {
            var echo = peer.SendAsync(new EchoRequest());
            var behind = peer.SendAsync(new EchoRequest());
            await peer.ReceiveAsync();
            await peer.Stream.DisposeAsync();
            foreach (var request in new[] { echo, behind, peer.SendAsync(new EchoRequest()) })
            {
                var error = await Assert.ThrowsAsync<SmbConnectionClosedException>(() => request);
                Assert.Equal("the server closed the connection", error.Reason);
            }

            Assert.True(peer.Connection.IsClosed);
        }

        foreach (var garbage in new[] { "00000004 01020304", "00000000", "85000000" })
        {
            using var peer = new Peer();
            var echo = peer.SendAsync(new EchoRequest());
            await peer.ReceiveAsync();
            await peer.Stream.WriteAsync(TestData.Hex(garbage));
            await Assert.ThrowsAsync<SmbConnectionClosedException>(() => echo.WaitAsync(TestServer.Patience));
        }
    }

    [Fact]
    public async Task RequestsThatAreTooLargeCostNothing()
    {
        using var peer = new Peer();
        await Assert.ThrowsAsync<ArgumentException>(
            () => peer.SendAsync(new WriteRequest { Data = new byte[1 << 24] }));
        var echo = peer.SendAsync(new EchoRequest());
        var request = await peer.ReceiveAsync();
        Assert.Equal(0u, request.Header.MessageId);
        await peer.AnswerAsync(request, new EchoResponse());
        await echo;
    }

    /// <summary>A server that answers with another command has not done what it was asked.</summary>
    [Fact]
    public async Task AResponseToAnotherCommandIsRefused()
    {
        using var peer = new Peer();
        var flush = peer.SendAsync(new FlushRequest { FileId = new FileId(1, 2) });
        var request = await peer.ReceiveAsync();
        await peer.AnswerAsync(
            request with { Header = new Header(Command.Echo) { MessageId = request.Header.MessageId } },
            new EchoResponse());
        await Assert.ThrowsAsync<SmbProtocolException>(() => flush.WaitAsync(TestServer.Patience));
    }

    /// <summary>
    /// A server that breaks a lease for ever, and answers no acknowledgment, does not get as many tasks as it likes.
    /// </summary>
    [Fact]
    public async Task UnansweredBreakAcknowledgmentsAreLimited()
    {
        using var peer = new Peer();
        var key = Guid.NewGuid();
        peer.Connection.RegisterOpen(new OpenRecord(
            new FileId(1, 2), 0, 1, false, new Caching(OplockLevel.Lease, key, LeaseState.ReadWrite)));
        var header = new Header(Command.OplockBreak)
        {
            MessageId = Header.UnsolicitedMessageId,
            Flags = HeaderFlags.ServerToRedir,
        };
        var notice = new ResponseMessage(header, new LeaseBreakNotification
        {
            LeaseKey = key,
            CurrentState = LeaseState.ReadWrite,
            NewState = LeaseState.Read,
            AckRequired = true,
        }).Encode();
        for (var i = 0; i < 200 && !peer.Connection.IsClosed; i++)
        {
            try
            {
                await SmbTransport.WriteFrameAsync(peer.Stream, notice);
            }
            catch (IOException)
            {
                break;
            }
        }

        await Task.Delay(Moment);
        Assert.True(peer.Connection.IsClosed);
    }

    /// <summary>Lease epochs wrap around ([MS-SMB2] 3.2.5.19.2).</summary>
    [Fact]
    public void Epochs()
    {
        Assert.True(BreakRegistry.IsNewer(2, 1));
        Assert.False(BreakRegistry.IsNewer(1, 1));
        Assert.False(BreakRegistry.IsNewer(1, 2));
        Assert.True(BreakRegistry.IsNewer(0, 0xFFFF));
        Assert.False(BreakRegistry.IsNewer(0xFFFF, 0));
    }

    /// <summary>A break that comes before the response to its CREATE was handled is not lost.</summary>
    [Fact]
    public void EarlyBreaksAreKept()
    {
        var registry = new BreakRegistry();
        using var breaks = registry.Subscribe();
        var id = new FileId(1, 2);
        Assert.Null(registry.Handle(new OplockBreakResponse(OplockLevel.LevelII, id)));
        var record = new OpenRecord(id, 1, 1, false, new Caching(OplockLevel.Batch));
        var early = Assert.Single(registry.Register(record));
        var (acknowledgment, _) = registry.Handle(early)!.Value;
        Assert.IsType<OplockBreakAcknowledgment>(acknowledgment);
        Assert.Equal(OplockLevel.LevelII, record.Caching.Level);

        // Level II is broken without a word, and an open that is closed is of no interest.
        Assert.Null(registry.Handle(new OplockBreakResponse(OplockLevel.None, id)));
        registry.Unregister(record);
        Assert.Null(registry.Handle(new OplockBreakResponse(OplockLevel.None, id)));
    }

    /// <summary>Late lease breaks change nothing, and are answered with the state the client has.</summary>
    [Fact]
    public void LateLeaseBreaks()
    {
        var registry = new BreakRegistry();
        var key = Guid.NewGuid();
        var record = new OpenRecord(
            new FileId(1, 2), 1, 1, false, new Caching(OplockLevel.Lease, key, LeaseState.ReadHandle, 5));
        registry.Register(record);
        LeaseBreakNotification Notice(ushort epoch, LeaseState state) => new()
        {
            LeaseKey = key,
            NewEpoch = epoch,
            NewState = state,
            CurrentState = LeaseState.ReadHandle,
            AckRequired = true,
        };

        var late = registry.Handle(Notice(5, LeaseState.None))!.Value;
        Assert.Equal(LeaseState.ReadHandle, Assert.IsType<LeaseBreakAcknowledgment>(late.Acknowledgment).State);
        Assert.Equal(LeaseState.ReadHandle, record.Caching.LeaseState);
        var fresh = registry.Handle(Notice(6, LeaseState.Read))!.Value;
        Assert.Equal(LeaseState.Read, Assert.IsType<LeaseBreakAcknowledgment>(fresh.Acknowledgment).State);
        Assert.Equal(new Caching(OplockLevel.Lease, key, LeaseState.Read, 6), record.Caching);
    }

    [Fact]
    public async Task GateLetsRequestsShareAndReauthenticationWait()
    {
        var gate = new SessionGate();
        var first = await gate.EnterSharedAsync(default);
        var second = await gate.EnterSharedAsync(default);
        var exclusive = gate.EnterExclusiveAsync(default);
        var behind = gate.EnterSharedAsync(default);
        first.Dispose();
        first.Dispose();
        Assert.False(exclusive.IsCompleted);
        Assert.False(behind.IsCompleted, "first come, first served");
        second.Dispose();
        var alone = await exclusive;
        Assert.False(behind.IsCompleted);
        alone.Dispose();
        using (await behind)
        {
            // One that gives up lets those behind it pass.
            using var left = new CancellationTokenSource();
            var abandoned = gate.EnterExclusiveAsync(left.Token);
            var last = gate.EnterSharedAsync(default);
            Assert.False(last.IsCompleted);
            left.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned);
            (await last).Dispose();
        }

        (await gate.EnterExclusiveAsync(default)).Dispose();
    }

    /// <summary>A connection and the server's end of it.</summary>
    private sealed class Peer : IDisposable
    {
        public Peer(int window = 1 << 20)
        {
            var (client, server) = DuplexStream.CreatePair(window);
            Stream = server;
            Connection = Connection.Start(client);
        }

        public Connection Connection { get; }

        public Stream Stream { get; }

        public Task<Response> SendAsync(RequestBody body, CancellationToken cancellationToken = default) =>
            Connection.SendAsync(new Request(body), cancellationToken);

        public async Task<RequestMessage> ReceiveAsync()
        {
            var frame = await SmbTransport.ReadFrameAsync(Stream).AsTask().WaitAsync(TestServer.Patience);
            return RequestMessage.Decode(frame);
        }

        public async Task AnswerAsync(
            RequestMessage request,
            ResponseBody body,
            NtStatus status = NtStatus.Success,
            ulong? asyncId = null,
            uint? treeId = null,
            ushort credits = 1)
        {
            var header = new Header(request.Header.Command)
            {
                MessageId = request.Header.MessageId,
                Status = status,
                Credits = credits,
                Flags = HeaderFlags.ServerToRedir,
            };
            if (treeId is { } tree)
            {
                header.TreeId = tree;
            }

            if (asyncId is { } id)
            {
                header.Flags |= HeaderFlags.AsyncCommand;
                header.AsyncId = id;
            }

            await SmbTransport.WriteFrameAsync(Stream, new ResponseMessage(header, body).Encode());
        }

        /// <summary>An exchange that leaves the client with this many credits; it takes message id 0.</summary>
        public async Task GrantAsync(ushort credits)
        {
            var echo = SendAsync(new EchoRequest());
            await AnswerAsync(await ReceiveAsync(), new EchoResponse(), credits: credits);
            await echo;
        }

        public void Dispose()
        {
            Connection.Close("the test is over");
            Stream.Dispose();
        }
    }
}
