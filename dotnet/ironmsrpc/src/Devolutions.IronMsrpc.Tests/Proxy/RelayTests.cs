using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>The relay, one PDU at a time.</summary>
public class RelayTests
{
    private const ushort MaxFragment = 4280;

    private static readonly SyntaxId A = new("0000000a-0000-0000-0000-000000000000", 1, 0);
    private static readonly SyntaxId B = new("0000000b-0000-0000-0000-000000000000", 1, 0);

    /// <summary>Whole PDUs count, so that fragments without stub data are bounded, too.</summary>
    [Theory]
    [InlineData(60_000)]
    [InlineData(0)]
    public void HeldCallsAreBoundedTogether(int length)
    {
        var relay = new Relay(new Inspector());
        var firsts = Enumerable.Range(0, 1000).Select(i => Fragment((uint)i, PfcFlags.FirstFragment, new byte[length])).ToArray();
        var middles = Enumerable.Range(0, 1000).Select(i => Fragment((uint)i, 0, new byte[length])).ToArray();
        var sent = 0L;
        var error = Record.Exception(() =>
        {
            for (var i = 0; sent <= Relay.MaxHeld; i++)
            {
                var pdu = (i < 1000 ? firsts : middles)[i % 1000];
                relay.FromClient(pdu);
                sent += pdu.Length;
            }
        });
        Assert.IsType<WireFormatException>(error);
        Assert.InRange(sent, Relay.MaxHeld - 70_000, Relay.MaxHeld);
    }

    /// <summary>
    /// Calls that the server never sees, or never answers, and binds without an answer: each is small, and there was no end
    /// to them.
    /// </summary>
    [Fact]
    public void WhatIsFollowedIsBounded()
    {
        foreach (var (filter, flags) in new (RpcFilter, PfcFlags)[]
        {
            (new RpcPolicy().AllowInterface(A).CreateFilter(), PfcFlags.FirstFragment),
            (new Inspector(), PfcFlags.FirstFragment),
            (new RpcFilter(), PfcFlags.SingleFragment),
        })
        {
            var relay = new Relay(filter);
            for (var i = 0u; i < Relay.MaxCalls; i++)
            {
                relay.FromClient(Fragment(i, flags, []));
            }

            // The calls in progress go on.
            relay.FromClient(Fragment(0, PfcFlags.LastFragment, []));
            relay.FromClient(Fragment(0, flags, []));
            Assert.Throws<WireFormatException>(() => relay.FromClient(Fragment(Relay.MaxCalls, flags, [])));
        }

        var bound = new Relay(new RpcFilter());
        for (var i = 0u; i < Relay.MaxOffers; i++)
        {
            bound.FromClient(new RpcPdu(i, Offer(PacketType.AlterContext, (0, A))).Encode());
        }

        Assert.Throws<WireFormatException>(
            () => bound.FromClient(new RpcPdu(Relay.MaxOffers, Offer(PacketType.AlterContext, (0, A))).Encode()));
    }

    /// <summary>A call without an answer was followed for as long as the connection.</summary>
    [Fact]
    public void ACallThatWantsNoAnswerIsForgotten()
    {
        const PfcFlags maybe = PfcFlags.Maybe;
        foreach (var filter in new[] { new RpcFilter(), new Inspector() })
        {
            var relay = new Relay(filter);
            relay.FromClient(Fragment(1, PfcFlags.FirstFragment | maybe, [1]));
            Assert.Equal(1, relay.CallCount);
            Assert.NotEmpty(relay.FromClient(Fragment(1, PfcFlags.LastFragment | maybe, [2])).ToServer);
            Assert.NotEmpty(relay.FromClient(Fragment(2, PfcFlags.SingleFragment | maybe, [3])).ToServer);
            Assert.Equal((0, 0), (relay.CallCount, relay.Held));
        }
    }

    /// <summary>
    /// A server may answer before it has the whole request, as when it refuses it: the rest of it, which the client had already
    /// sent, was of an unknown call, and ended the connection.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ACallAnsweredBeforeItsLastFragment(bool isFault)
    {
        var relay = new Relay(new RpcFilter());
        relay.FromClient(Fragment(1, PfcFlags.FirstFragment, [1]));
        Assert.True(relay.IsAwaitingServer);
        var answer = isFault
            ? new RpcPdu(1, new Fault { Status = 5 }).Encode()
            : Response(1, PfcFlags.SingleFragment, 1);
        Assert.Equal([answer], relay.FromServer(answer).ToClient);
        Assert.False(relay.IsAwaitingServer);
        foreach (var flags in new[] { PfcFlags.None, PfcFlags.LastFragment })
        {
            var rest = Fragment(1, flags, [2]);
            Assert.Equal([rest], relay.FromClient(rest).ToServer);
        }

        Assert.Equal(0, relay.CallCount);
        Assert.Throws<WireFormatException>(() => relay.FromClient(Fragment(1, PfcFlags.LastFragment, [2])));

        // A client may also leave its requests there: they do not add up.
        for (var i = 0u; i <= Relay.MaxCalls; i++)
        {
            relay.FromClient(Fragment(i, PfcFlags.FirstFragment, []));
            relay.FromServer(Response(i, PfcFlags.SingleFragment, 1));
        }
    }

    [Fact]
    public void WhatIsForwardedIsNoLongerHeld()
    {
        var relay = new Relay(new Inspector());
        var stub = new byte[60_000];
        for (var i = 0u; i < 2 * Relay.MaxHeld / 60_000; i++)
        {
            Assert.Single(relay.FromClient(Request(i, stub)).ToServer);
        }

        Assert.Equal(0, relay.Held);
    }

    /// <summary>
    /// The last leg of an exchange, at a level that leaves the stubs clear, names another security context, sealed. A server that
    /// takes it for the leg it waits for goes on at the first level: the filter must still see the stubs.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ALevelThatTheServerDoesNotApplyHidesNothing(bool isAnswerAuthenticated)
    {
        var filter = new Inspector();
        var relay = new Relay(filter);
        relay.FromClient(WithAuth(1, Offer(PacketType.Bind), AuthLevel.Packet, 0));
        relay.FromServer(WithAuth(1, new BindAck(), AuthLevel.Packet, 0));
        relay.FromClient(WithAuth(2, Offer(PacketType.AlterContext), AuthLevel.PacketPrivacy, 5));
        relay.FromServer(isAnswerAuthenticated
            ? WithAuth(2, Accepted(PacketType.AlterContextResponse, 0), AuthLevel.Packet, 0)
            : new RpcPdu(2, Accepted(PacketType.AlterContextResponse, 0)).Encode());
        relay.FromClient(SealedRequest(3));
        var (level, stub) = Assert.Single(filter.Requests);
        Assert.Equal(AuthLevel.Packet, level);
        Assert.NotNull(stub);
    }

    /// <summary>
    /// A security context of an alter_context protects the requests that name it once the server accepted it, and not before.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnAddedSecurityContextSealsItsRequests(bool isAccepted)
    {
        var filter = new Inspector();
        var relay = new Relay(filter);
        relay.FromClient(new RpcPdu(1, Offer(PacketType.Bind)).Encode());
        relay.FromClient(WithAuth(2, Offer(PacketType.AlterContext), AuthLevel.PacketPrivacy, 5));
        relay.FromServer(isAccepted
            ? WithAuth(2, Accepted(PacketType.AlterContextResponse, 0), AuthLevel.PacketPrivacy, 5)
            : new RpcPdu(2, new Fault { Status = RpcStatus.ErrorAccessDenied }).Encode());

        // The bind has no answer yet.
        Assert.Equal(1, relay.OfferCount);
        relay.FromClient(SealedRequest(3));
        relay.FromClient(Request(4, "clear"u8.ToArray()));
        Assert.Equal(2, filter.Requests.Count);
        Assert.Equal(isAccepted ? AuthLevel.PacketPrivacy : AuthLevel.None, filter.Requests[0].Level);
        Assert.Equal(isAccepted, filter.Requests[0].Stub is null);
        Assert.Equal((AuthLevel.None, "clear"), filter.Requests[1]);
    }

    /// <summary>
    /// The answer to one alter_context must not be read with the contexts of the next one, or a context of a forbidden interface
    /// passes for one of the interface that is allowed.
    /// </summary>
    [Fact]
    public void AContextCannotPassForAnotherInterface()
    {
        // The same call ID twice.
        var relay = Bound();
        relay.FromClient(Alter(5, (10, B), (11, A)));
        Refused(relay, Alter(5, (10, A)));
        Refused(relay, Request(5));

        // The same context in another call: in flight, bound, and twice in one offer.
        Refused(relay, Alter(6, (10, A)));
        Refused(Bound(), Alter(5, (0, B), (1, A)));
        Refused(Bound(), Alter(5, (1, B), (1, A)));

        // Offered again as it is, as each leg of an authentication does.
        relay = Bound();
        relay.FromClient(Alter(5, (0, A)));
        relay.FromServer(new RpcPdu(5, Accepted(PacketType.AlterContextResponse, 1)).Encode());
        relay.FromClient(Alter(5, (0, A), (1, A)));

        static Relay Bound()
        {
            var relay = new Relay(new RpcPolicy().AllowInterface(A).CreateFilter());
            relay.FromClient(new RpcPdu(1, Offer(PacketType.Bind, (0, A))).Encode());
            relay.FromServer(new RpcPdu(1, Accepted(PacketType.BindAck, 1)).Encode());
            return relay;
        }

        static void Refused(Relay relay, byte[] pdu) => Assert.Throws<WireFormatException>(() => relay.FromClient(pdu));
        static byte[] Alter(uint callId, params (ushort Id, SyntaxId Syntax)[] contexts) =>
            new RpcPdu(callId, Offer(PacketType.AlterContext, contexts)).Encode();
    }

    /// <summary>The level of a bind that was refused must not hide the stubs of the next one.</summary>
    [Fact]
    public void ARefusedBindLeavesNoAuthentication()
    {
        var filter = new Inspector { Only = A };
        var relay = new Relay(filter);
        var refused = relay.FromClient(WithAuth(1, Offer(PacketType.Bind, (0, B)), AuthLevel.PacketPrivacy, 0));
        Assert.Empty(refused.ToServer);
        Assert.IsType<BindNak>(RpcPdu.Decode(Assert.Single(refused.ToClient)).Body);
        relay.FromClient(new RpcPdu(2, Offer(PacketType.Bind, (0, A))).Encode());
        relay.FromServer(new RpcPdu(2, Accepted(PacketType.BindAck, 1)).Encode());
        relay.FromClient(Request(3, "clear"u8.ToArray()));
        Assert.Equal((AuthLevel.None, "clear"), Assert.Single(filter.Requests));
    }

    /// <summary>A cancel leaves a held call as it is, and follows it.</summary>
    [Fact]
    public void AHeldCallIsCanceled()
    {
        var filter = new Inspector();
        var relay = new Relay(filter);
        relay.FromClient(Fragment(1, PfcFlags.FirstFragment, "ab"u8.ToArray()));
        var canceled = relay.FromClient(new RpcPdu(1, new EmptyBody(PacketType.CoCancel)).Encode());
        Assert.Empty(canceled.ToServer);
        var output = relay.FromClient(Fragment(1, PfcFlags.LastFragment, "cd"u8.ToArray()));
        Assert.Equal(3, output.ToServer.Count);
        Assert.Equal((AuthLevel.None, "abcd"), Assert.Single(filter.Requests));
        Assert.Equal(0, relay.Held);
    }

    /// <summary>An orphaned call that was held is dropped, and ends a connection whose packets are numbered.</summary>
    [Theory]
    [InlineData(AuthLevel.None)]
    [InlineData(AuthLevel.PacketIntegrity)]
    public void AHeldCallIsOrphaned(AuthLevel level)
    {
        var relay = new Relay(new Inspector());
        if (level != AuthLevel.None)
        {
            relay.FromClient(WithAuth(1, Offer(PacketType.Bind), level, 0));
            relay.FromServer(WithAuth(1, new BindAck(), level, 0));
        }

        relay.FromClient(Fragment(2, PfcFlags.FirstFragment, "ab"u8.ToArray()));
        var output = relay.FromClient(new RpcPdu(2, new EmptyBody(PacketType.Orphaned)).Encode());
        Assert.Equal(level != AuthLevel.None, output.Close);
        Assert.Empty(output.ToServer);
        Assert.Equal((0, 0), (relay.Held, relay.CallCount));
    }

    /// <summary>A response that never ends is not kept whole for the filter, and still passes.</summary>
    [Fact]
    public void ResponsesKeptForTheFilterAreBounded()
    {
        var relay = new Relay(new RpcFilter(), keepsResponses: true);
        relay.FromClient(Request(1));
        relay.FromServer(Response(1, PfcFlags.FirstFragment, 60_000));
        var middle = Response(1, 0, 60_000);
        for (var i = 0; i < (Relay.MaxHeldStub / 60_000) + 2; i++)
        {
            Assert.Single(relay.FromServer(middle).ToClient);
            Assert.InRange(relay.Kept, 0, Relay.MaxHeldStub);
        }

        Assert.Equal(0, relay.Kept);
        relay.FromServer(Response(1, PfcFlags.LastFragment, 0));
        Assert.Equal(0, relay.CallCount);
    }

    /// <summary>The start of a response is not kept once its call was orphaned. What was on its way still passes.</summary>
    [Fact]
    public void AnOrphanedCallKeepsNothing()
    {
        var relay = new Relay(new RpcFilter(), keepsResponses: true);
        relay.FromClient(Request(1));
        relay.FromServer(Response(1, PfcFlags.FirstFragment, 1000));
        Assert.Equal(1000, relay.Kept);
        var orphaned = new RpcPdu(1, new EmptyBody(PacketType.Orphaned)).Encode();
        Assert.Equal([orphaned], relay.FromClient(orphaned).ToServer);
        Assert.Equal((0, 0), (relay.Kept, relay.CallCount));
        var last = Response(1, PfcFlags.LastFragment, 1000);
        Assert.Equal([last], relay.FromServer(last).ToClient);
    }

    [Fact]
    public void UnseenCallsAndUnknownContexts()
    {
        var relay = new Relay(new RpcFilter());
        Assert.Throws<WireFormatException>(() => relay.FromClient(Fragment(9, 0, "x"u8.ToArray())));

        // The context was not bound here: it has no interface, and passes unless the filter objects.
        Assert.Single(relay.FromClient(Request(10)).ToServer);
        var denied = new Relay(new RpcPolicy().AllowInterface(A).CreateFilter()).FromClient(Request(10));
        Assert.Empty(denied.ToServer);
        var fault = RpcPdu.Decode(Assert.Single(denied.ToClient));
        Assert.Equal(RpcStatus.ErrorAccessDenied, Assert.IsType<Fault>(fault.Body).Status);
        Assert.True(fault.Flags.HasFlag(PfcFlags.DidNotExecute));
        Assert.False(denied.Close);
    }

    /// <summary>What either side sends only fails as the protocol provides for.</summary>
    [Fact]
    public void HostileBytes()
    {
        byte[][] pdus =
        [
            WithAuth(1, Offer(PacketType.Bind, (0, A)), AuthLevel.Packet, 0),
            WithAuth(1, Accepted(PacketType.BindAck, 1), AuthLevel.Packet, 0),
            Fragment(2, PfcFlags.FirstFragment, [1, 2, 3, 4]),
            Fragment(2, PfcFlags.LastFragment, [1, 2, 3, 4]),
            Response(2, PfcFlags.SingleFragment, 8),
        ];
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var relay = new Relay(new Inspector(), keepsResponses: true);
            foreach (var original in pdus)
            {
                var pdu = original.ToArray();
                if (random.Next(2) == 0)
                {
                    pdu[random.Next(pdu.Length)] = (byte)random.Next(256);
                }

                try
                {
                    _ = original == pdus[1] || original == pdus[4] ? relay.FromServer(pdu) : relay.FromClient(pdu);
                }
                catch (WireFormatException)
                {
                    break;
                }
            }
        }
    }

    private static byte[] Request(uint callId, params byte[] stub) => Fragment(callId, PfcFlags.SingleFragment, stub);

    private static byte[] Fragment(uint callId, PfcFlags flags, byte[] stub) =>
        new RpcPdu(callId, new Request { Opnum = 1, StubData = stub }) { Flags = flags }.Encode();

    private static byte[] Response(uint callId, PfcFlags flags, int length) =>
        new RpcPdu(callId, new Response { StubData = new byte[length] }) { Flags = flags }.Encode();

    private static byte[] SealedRequest(uint callId) =>
        WithAuth(callId, new Request { Opnum = 1, StubData = new byte[16] }, AuthLevel.PacketPrivacy, 5);

    private static byte[] WithAuth(uint callId, PduBody body, AuthLevel level, uint contextId) => new RpcPdu(callId, body)
    {
        Auth = new AuthVerifier { AuthType = AuthType.WinNt, AuthLevel = level, ContextId = contextId, Token = new byte[16] },
    }.Encode();

    private static Bind Offer(PacketType type, params (ushort Id, SyntaxId Syntax)[] contexts) => new(type)
    {
        MaxTransmitFragment = MaxFragment,
        MaxReceiveFragment = MaxFragment,
        Contexts = [.. contexts.Select(c => new ContextElement(c.Id, c.Syntax, SyntaxId.Ndr20))],
    };

    private static BindAck Accepted(PacketType type, int count) => new(type)
    {
        MaxTransmitFragment = MaxFragment,
        MaxReceiveFragment = MaxFragment,
        AssociationGroupId = 1,
        Results = [.. Enumerable.Repeat(ContextResult.Accepted(SyntaxId.Ndr20), count)],
    };

    /// <summary>Asks for every stub, and keeps what it saw.</summary>
    private sealed class Inspector : RpcFilter
    {
        /// <summary>The one interface allowed; any if null.</summary>
        public SyntaxId? Only { get; init; }

        public List<(AuthLevel Level, string? Stub)> Requests { get; } = [];

        public override bool OnBind(BindInfo bind) => Only is not { } only || bind.Interfaces.Contains(only);

        public override bool WantsStub(RequestInfo request) => true;

        public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub)
        {
            Requests.Add((request.AuthLevel, stub is { } bytes ? Encoding.Latin1.GetString(bytes.Span) : null));
            return Verdict.Allow;
        }
    }
}
