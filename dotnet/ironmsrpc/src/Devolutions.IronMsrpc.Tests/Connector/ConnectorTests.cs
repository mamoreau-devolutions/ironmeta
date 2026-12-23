using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Connector;

/// <summary>The tests of the Rust crate <c>ironmsrpc-connector</c>.</summary>
public class ConnectorTests
{
    private const BindTimeFeatures AllFeatures =
        BindTimeFeatures.SecurityContextMultiplexing | BindTimeFeatures.KeepConnectionOnOrphan;

    private static readonly SyntaxId InterfaceA = new("12345678-1234-abcd-ef00-0123456789ab", 1, 0);
    private static readonly SyntaxId InterfaceB = new("87654321-4321-dcba-1032-547698badcfe", 2, 1);

    private static readonly ContextResult NoSyntax =
        ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported);

    private static readonly ContextResult NoInterface =
        ContextResult.Rejected(ProviderReason.AbstractSyntaxNotSupported);

    private static readonly ContextResult[] AcceptNdr64 =
        [NoSyntax, ContextResult.Accepted(SyntaxId.Ndr64), ContextResult.NegotiateAck(AllFeatures)];

    [Fact]
    public async Task BindOffersBothSyntaxesAndPrefersNdr64()
    {
        using var binder = new Binder(new BindConfig(InterfaceA, InterfaceB));
        var bind = RpcPdu.Decode(await binder.StartAsync());
        Assert.Equal(1u, bind.CallId);
        Assert.Equal(PfcFlags.SingleFragment | PfcFlags.ConcurrentMultiplexing, bind.Flags);
        Assert.Null(bind.Auth);

        // The bind holds the first interface only.
        Assert.Equal(
            [
                (0, InterfaceA, SyntaxId.Ndr20),
                (1, InterfaceA, SyntaxId.Ndr64),
                (2, InterfaceA, SyntaxId.ForBindTimeFeatures(AllFeatures)),
            ],
            ContextsOf(bind));
        var step = await binder.StepAsync(Ack(
            NoSyntax,
            ContextResult.Accepted(SyntaxId.Ndr64),
            ContextResult.NegotiateAck(BindTimeFeatures.SecurityContextMultiplexing)));

        // Then an alter_context adds the second.
        Assert.Null(step.Association);
        var alter = RpcPdu.Decode(Assert.Single(step.Pdus));
        Assert.Equal(1u, alter.CallId);
        Assert.Equal([(3, InterfaceB, SyntaxId.Ndr20), (4, InterfaceB, SyntaxId.Ndr64)], ContextsOf(alter));
        step = await binder.StepAsync(AlterAck(1, ContextResult.Accepted(SyntaxId.Ndr20), NoSyntax));
        Assert.Empty(step.Pdus);
        using var association = step.Association!;
        Assert.Equal(new PresentationContext(1, InterfaceA, NdrSyntax.Ndr64), association.Context(InterfaceA));
        Assert.Equal(new PresentationContext(3, InterfaceB, NdrSyntax.Ndr20), association.Context(InterfaceB));
        Assert.Equal(BindTimeFeatures.SecurityContextMultiplexing, association.BindTimeFeatures);
        Assert.Equal(0x1AD0u, association.AssociationGroupId);
        Assert.Equal("135", association.SecondaryAddress);
        Assert.Equal(AuthLevel.None, association.AuthLevel);
    }

    [Fact]
    public async Task RejectedAdditionalInterfaceIsLeftOut()
    {
        using var binder = new Binder(new BindConfig(InterfaceA, InterfaceB) { Ndr64 = false });
        await binder.StartAsync();
        await binder.StepAsync(Ack(ContextResult.Accepted(SyntaxId.Ndr20), ContextResult.NegotiateAck(AllFeatures)));
        var step = await binder.StepAsync(AlterAck(1, NoInterface));
        Assert.NotNull(step.Association!.Context(InterfaceA));
        Assert.Null(step.Association.Context(InterfaceB));
    }

    [Fact]
    public async Task BindWithoutNdr64OrFeatures()
    {
        var config = new BindConfig(InterfaceA) { Ndr64 = false, BindTimeFeatures = BindTimeFeatures.None };
        using var binder = new Binder(config);
        Assert.Single(ContextsOf(RpcPdu.Decode(await binder.StartAsync())));
        var step = await binder.StepAsync(Ack(ContextResult.Accepted(SyntaxId.Ndr20)));
        Assert.Equal(NdrSyntax.Ndr20, step.Association!.Contexts[0].Syntax);
        Assert.Equal(BindTimeFeatures.None, step.Association.BindTimeFeatures);
    }

    [Fact]
    public async Task BindFailures()
    {
        using var refused = await StartedAsync();
        var nak = new BindNak { RejectReason = RejectReason.AuthenticationTypeNotRecognized };
        var error = await Assert.ThrowsAsync<RpcException>(
            async () => await refused.StepAsync(new RpcPdu(1, nak).Encode()));
        Assert.Equal(RpcError.BindRejected, error.Error);
        Assert.Equal(RejectReason.AuthenticationTypeNotRecognized, error.RejectReason);

        using var unsupported = await StartedAsync();
        error = await Assert.ThrowsAsync<RpcException>(async () =>
            await unsupported.StepAsync(Ack(NoInterface, NoInterface, ContextResult.NegotiateAck(AllFeatures))));
        Assert.Equal(RpcError.InterfaceNotBound, error.Error);

        using var faulty = await StartedAsync();
        error = await Assert.ThrowsAsync<RpcException>(async () =>
            await faulty.StepAsync(new RpcPdu(1, new Fault { Status = RpcStatus.ErrorAccessDenied }).Encode()));
        Assert.Equal((RpcError.Fault, 5u), (error.Error, error.Status));

        // A result count that does not match the offer.
        using var mismatched = await StartedAsync();
        await Assert.ThrowsAsync<WireFormatException>(async () =>
            await mismatched.StepAsync(Ack(ContextResult.Accepted(SyntaxId.Ndr20))));

        // A transfer syntax that was not offered in that context.
        using var swapped = await StartedAsync();
        await Assert.ThrowsAsync<WireFormatException>(async () => await swapped.StepAsync(Ack(
            ContextResult.Accepted(SyntaxId.Ndr64), NoSyntax, ContextResult.NegotiateAck(AllFeatures))));

        Assert.Throws<ArgumentException>(() => new Binder(new BindConfig()));

        static async Task<Binder> StartedAsync()
        {
            var binder = new Binder(new BindConfig(InterfaceA));
            await binder.StartAsync();
            return binder;
        }
    }

    [Fact]
    public async Task ThreeLegAuthenticationEndsWithAuth3()
    {
        using var binder = new Binder(new BindConfig(InterfaceA), MockSecurityContext.ThreeLeg(), AuthType.WinNt);
        var bind = RpcPdu.Decode(await binder.StartAsync());
        Assert.True(bind.Flags.HasFlag(PfcFlags.SupportHeaderSign));
        Assert.Equal(AuthType.WinNt, bind.Auth!.AuthType);
        Assert.Equal(AuthLevel.PacketPrivacy, bind.Auth.AuthLevel);
        Assert.Equal("NEGOTIATE"u8.ToArray(), bind.Auth.Token);

        var step = await binder.StepAsync(Challenge(headerSigning: true));
        var auth3 = RpcPdu.Decode(Assert.Single(step.Pdus));
        Assert.Equal((1u, PacketType.Auth3), (auth3.CallId, auth3.PacketType));
        Assert.Equal("AUTHENTICATE"u8.ToArray(), auth3.Auth!.Token);
        Assert.True(step.Association!.IsHeaderSigned);
        Assert.Equal(AuthLevel.PacketPrivacy, step.Association.AuthLevel);
    }

    [Fact]
    public async Task Auth3PrecedesTheAlterContextOfAnotherInterface()
    {
        using var binder = new Binder(
            new BindConfig(InterfaceA, InterfaceB), MockSecurityContext.ThreeLeg(), AuthType.WinNt);
        await binder.StartAsync();
        var step = await binder.StepAsync(Challenge(headerSigning: false));
        Assert.Equal(2, step.Pdus.Count);
        Assert.Equal(PacketType.Auth3, RpcPdu.Decode(step.Pdus[0]).PacketType);

        // Interfaces are added without authentication: the association's security context covers them.
        var alter = RpcPdu.Decode(step.Pdus[1]);
        Assert.Null(alter.Auth);
        Assert.Equal(InterfaceB, ContextsOf(alter)[0].Interface);
        step = await binder.StepAsync(AlterAck(1, NoSyntax, ContextResult.Accepted(SyntaxId.Ndr64)));
        Assert.Empty(step.Pdus);
        Assert.Equal((ushort)4, step.Association!.Context(InterfaceB)!.Value.ContextId);
        Assert.Equal(AuthLevel.PacketPrivacy, step.Association.AuthLevel);
    }

    [Fact]
    public async Task FourLegAuthenticationUsesAlterContext()
    {
        using var binder = new Binder(
            new BindConfig(InterfaceA) { HeaderSigning = false }, MockSecurityContext.FourLeg(), AuthType.GssNegotiate);
        var bind = RpcPdu.Decode(await binder.StartAsync());
        Assert.False(bind.Flags.HasFlag(PfcFlags.SupportHeaderSign));
        Assert.Equal("AP-REQ"u8.ToArray(), bind.Auth!.Token);

        var step = await binder.StepAsync(new RpcPdu(1, BindAckOf(AcceptNdr64))
        {
            Auth = Auth(AuthType.GssNegotiate, "AP-REP"),
        }.Encode());
        var alter = RpcPdu.Decode(Assert.Single(step.Pdus));

        // Only the accepted context is presented again.
        Assert.Equal((1, InterfaceA, SyntaxId.Ndr64), Assert.Single(ContextsOf(alter)));
        Assert.Equal(0x1AD0u, ((Bind)alter.Body).AssociationGroupId);
        Assert.Equal("MIC"u8.ToArray(), alter.Auth!.Token);

        var response = BindAckOf([ContextResult.Accepted(SyntaxId.Ndr64)], PacketType.AlterContextResponse);
        step = await binder.StepAsync(
            new RpcPdu(1, response) { Auth = Auth(AuthType.GssNegotiate, "MIC-REPLY") }.Encode());

        // The bind_ack's choices stand.
        Assert.Empty(step.Pdus);
        Assert.Equal((ushort)1, step.Association!.Context(InterfaceA)!.Value.ContextId);
        Assert.False(step.Association.IsHeaderSigned);
    }

    /// <summary>
    /// The server ends the exchange while the client's side still waits, as SPNEGO does for the MIC of the mechanisms: the
    /// bind went on without that check.
    /// </summary>
    [Fact]
    public async Task AnAuthenticationCutShortIsRefused()
    {
        using var binder = new Binder(
            new BindConfig(InterfaceA), MockSecurityContext.FourLeg(), AuthType.GssNegotiate);
        await binder.StartAsync();
        var step = await binder.StepAsync(
            new RpcPdu(1, BindAckOf(AcceptNdr64)) { Auth = Auth(AuthType.GssNegotiate, "AP-REP") }.Encode());
        Assert.Null(step.Association);
        await Assert.ThrowsAsync<WireFormatException>(
            async () => await binder.StepAsync(AlterAck(1, ContextResult.Accepted(SyntaxId.Ndr64))));
    }

    /// <summary>A token that comes after the last leg is an error of the server, not of the caller.</summary>
    [Fact]
    public async Task AnAuthenticationThatGoesOnIsRefused()
    {
        var security = new MockSecurityContext([("", "AP-REQ", false), ("AP-REP", "MIC", true)]);
        using var binder = new Binder(new BindConfig(InterfaceA), security, AuthType.GssNegotiate);
        await binder.StartAsync();
        await binder.StepAsync(
            new RpcPdu(1, BindAckOf(AcceptNdr64)) { Auth = Auth(AuthType.GssNegotiate, "AP-REP") }.Encode());
        var response = BindAckOf([ContextResult.Accepted(SyntaxId.Ndr64)], PacketType.AlterContextResponse);
        await Assert.ThrowsAsync<WireFormatException>(async () => await binder.StepAsync(
            new RpcPdu(1, response) { Auth = Auth(AuthType.GssNegotiate, "MORE") }.Encode()));
    }

    /// <summary>
    /// Without header signing, NTLM signs the header all the same, also when SPNEGO chose it: Windows refuses the call
    /// otherwise.
    /// </summary>
    [Theory]
    [InlineData("NTLM", AuthLevel.PacketIntegrity, true)]
    [InlineData("NTLM", AuthLevel.PacketPrivacy, true)]
    [InlineData("Kerberos", AuthLevel.PacketIntegrity, false)]
    [InlineData("Kerberos", AuthLevel.PacketPrivacy, false)]
    public void WhatSpnegoSignsWithoutHeaderSigning(string package, AuthLevel level, bool coversHeader)
    {
        using var sender = Protection();
        using var receiver = Protection();
        var pdu = new RpcPdu(5, new Response { StubData = Pattern(32) }) { Auth = sender.CreateVerifier(0) }.Encode();
        sender.Protect(pdu, PduHeader.ResponseSize);

        // The call ID.
        pdu[12] ^= 1;
        if (coversHeader)
        {
            Assert.Throws<SecurityContextException>(() => receiver.Unprotect(pdu, PduHeader.ResponseSize));
        }
        else
        {
            receiver.Unprotect(pdu, PduHeader.ResponseSize);
        }

        PacketProtection Protection() =>
            new(new MockSecurityContext([]) { PackageName = package }, AuthType.GssNegotiate, level, signHeader: false);
    }

    [Fact]
    public async Task AnotherSecurityProviderIsRefused()
    {
        using var binder = new Binder(
            new BindConfig(InterfaceA), MockSecurityContext.FourLeg(), AuthType.GssNegotiate);
        await binder.StartAsync();
        await Assert.ThrowsAsync<WireFormatException>(
            async () => await binder.StepAsync(Challenge(headerSigning: true)));
    }

    [Fact]
    public async Task UnauthenticatedRequestsAreFragmented()
    {
        using var association = await BindLikeWindowsAsync(new BindConfig(InterfaceA) { MaxTransmitFragment = 1432 });
        Assert.Equal(1432, association.MaxTransmitFragment);
        var stub = Pattern(5000);
        var call = association.Request(1, 7, null, stub);
        Assert.Equal((2u, 4), (call.CallId, call.Fragments.Count));
        var reassembled = new List<byte>();
        for (var i = 0; i < call.Fragments.Count; i++)
        {
            Assert.True(call.Fragments[i].Length <= 1432);
            var fragment = RpcPdu.Decode(call.Fragments[i]);
            Assert.Equal(2u, fragment.CallId);
            Assert.Equal(i == 0, fragment.IsFirstFragment);
            Assert.Equal(i == 3, fragment.IsLastFragment);
            var request = Assert.IsType<Request>(fragment.Body);
            Assert.Equal((7, 1), (request.Opnum, request.ContextId));
            Assert.Equal((uint)(stub.Length - reassembled.Count), request.AllocHint);
            reassembled.AddRange(request.StubData);
        }

        Assert.Equal(stub, reassembled);

        // Call IDs increase; an object UUID sets the flag.
        call = association.Request(1, 0, new Guid("00000001-0002-0003-0404-040404040404"), []);
        Assert.Equal(3u, call.CallId);
        Assert.Equal(PfcFlags.ObjectUuid | PfcFlags.SingleFragment, RpcPdu.Decode(call.Fragments[0]).Flags);
        Assert.Throws<ArgumentException>(() => association.Request(9, 0, null, []));
    }

    [Fact]
    public async Task ResponsesAreReassembled()
    {
        using var association = await BindLikeWindowsAsync(new BindConfig(InterfaceA));
        var call = association.Request(1, 0, null, "in"u8);

        // A middle fragment before the first.
        Assert.Throws<WireFormatException>(() => association.Receive(Part(PfcFlags.None, "x")));
        Assert.IsType<Received.Fragment>(association.Receive(Part(PfcFlags.FirstFragment, "hello ")));
        Assert.IsType<Received.Fragment>(association.Receive(Part(PfcFlags.None, "fragmented ")));
        var response = Assert.IsType<Received.Response>(association.Receive(Part(PfcFlags.LastFragment, "world")));
        Assert.Equal((call.CallId, (ushort)1), (response.CallId, response.ContextId));
        Assert.Equal("hello fragmented world"u8.ToArray(), response.StubData);
        Assert.Equal(0, association.OutstandingCalls);

        // The call is over.
        Assert.Throws<WireFormatException>(() => association.Receive(Part(PfcFlags.SingleFragment, "again")));

        call = association.Request(1, 0, null, "in"u8);
        var fault = new RpcPdu(call.CallId, new Fault { Status = RpcStatus.NcaSOpRngError }).Encode();
        Assert.Equal(new Received.Fault(call.CallId, RpcStatus.NcaSOpRngError), association.Receive(fault));
        Assert.Equal(0, association.OutstandingCalls);
        Assert.IsType<Received.Shutdown>(
            association.Receive(new RpcPdu(0, new EmptyBody(PacketType.Shutdown)).Encode()));

        byte[] Part(PfcFlags flags, string stub) => new RpcPdu(
            call.CallId, new Response { ContextId = 1, StubData = Encoding.ASCII.GetBytes(stub) })
        {
            Flags = flags,
        }.Encode();
    }

    [Fact]
    public async Task StreamedRequestsAndResponses()
    {
        using var association = await BindLikeWindowsAsync(new BindConfig(InterfaceA) { MaxTransmitFragment = 1432 });
        var stub = Pattern(5000);
        var stream = association.StartRequest(1, 7, null);
        association.StreamResponse(stream.CallId);
        var fragments = new List<byte[]>();
        foreach (var piece in stub.Chunk(700))
        {
            fragments.AddRange(association.RequestPart(stream, piece));
        }

        Assert.NotEmpty(fragments);
        fragments.AddRange(association.FinishRequest(stream, []));
        var pdus = fragments.ConvertAll(f => RpcPdu.Decode(f));
        Assert.Equal(stub, pdus.SelectMany(p => p.StubData.ToArray()));
        Assert.Single(pdus, p => p.IsFirstFragment);
        Assert.True(pdus[^1].IsLastFragment);
        Assert.Single(pdus, p => p.IsLastFragment);

        var response = new RpcPdu(stream.CallId, new Response { ContextId = 1, StubData = [1, 2] });
        var part = Assert.IsType<Received.ResponsePart>(association.Receive(response.Encode()));
        Assert.Equal([1, 2], part.StubData);
        Assert.True(part.IsLast);
        Assert.Throws<ArgumentException>(() => association.StreamResponse(stream.CallId));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SealedCallsRoundTrip(bool headerSigning)
    {
        var (association, server) = await BindProtectedAsync(AuthLevel.PacketPrivacy, headerSigning, 1432);
        var stub = Pattern(3000);
        var call = association.Request(1, 3, null, stub);
        Assert.Equal(3, call.Fragments.Count);
        var received = new List<byte>();
        foreach (var fragment in call.Fragments)
        {
            Assert.True(fragment.Length <= 1432);

            // Sealed on the wire.
            var onWire = ((Request)RpcPdu.Decode(fragment).Body).StubData;
            Assert.NotEqual(stub[received.Count..(received.Count + 16)], onWire[..16]);
            var pdu = Open(server, fragment);
            Assert.Equal(AuthLevel.PacketPrivacy, pdu.Auth!.AuthLevel);
            Assert.True(pdu.IsLastFragment || pdu.Auth.PadLength == 0);
            received.AddRange(pdu.StubData.ToArray());
        }

        // The stub, then the verification trailer of the first request.
        Assert.Equal(stub, received[..stub.Length]);
        var trailer = VerificationTrailer.Find(received.ToArray(), out var offset)!;
        Assert.Equal(stub.Length, offset);
        Assert.Equal(headerSigning, trailer.Bitmask is not null);
        Assert.Equal((InterfaceA, SyntaxId.Ndr64), trailer.PresentationContext);
        Assert.Equal(!headerSigning, trailer.Header is not null);

        Assert.IsType<Received.Fragment>(
            association.Receive(Answer(server, call.CallId, PfcFlags.FirstFragment, "0123456789abcdefXYZ")));
        var response = Assert.IsType<Received.Response>(
            association.Receive(Answer(server, call.CallId, PfcFlags.LastFragment, "tail")));
        Assert.Equal("0123456789abcdefXYZtail"u8.ToArray(), response.StubData);
    }

    [Fact]
    public async Task VerificationTrailers()
    {
        // With header signing: the bitmask and the context on the first request, nothing after.
        var signed = await TrailersAsync(AuthLevel.PacketPrivacy, true, 10, 10);
        Assert.Equal(VerificationTrailer.ClientSupportHeaderSigning, signed[0]!.Bitmask);
        Assert.Equal((InterfaceA, SyntaxId.Ndr64), signed[0]!.PresentationContext);
        Assert.Null(signed[0]!.Header);
        Assert.Null(signed[1]);

        // Without header signing: the header on every request, no bitmask.
        var unsigned = await TrailersAsync(AuthLevel.PacketIntegrity, false, 10, 0);
        Assert.Null(unsigned[0]!.Bitmask);
        Assert.NotNull(unsigned[0]!.PresentationContext);
        Assert.NotNull(unsigned[0]!.Header);
        Assert.Null(unsigned[1]!.PresentationContext);
        Assert.NotNull(unsigned[1]!.Header);

        // Fragmented: a trailer that would straddle two fragments goes whole into the last one, the fragment before it
        // shorter. 2740 bytes of stub, 1376 per fragment: the trailer would start 12 bytes before the third.
        foreach (var length in new[] { 2740, 2750, 5000 })
        {
            Assert.NotNull((await TrailersAsync(AuthLevel.PacketPrivacy, true, length))[0]);
        }

        // Nothing below packet integrity, which would not protect it.
        Assert.Null((await TrailersAsync(AuthLevel.Connect, true, 10))[0]);
    }

    /// <summary>
    /// The context of an interface is replaced while a request goes out on it: the request ended with a trailer that states no
    /// interface, which the server refuses.
    /// </summary>
    [Fact]
    public async Task AContextReplacedDuringARequest()
    {
        var (association, server) = await BindProtectedAsync(AuthLevel.PacketPrivacy, true, 1432);
        using var disposing = association;
        var request = association.StartRequest(1, 5, null);
        association.AlterContext(InterfaceA, ndr64: false, out var callId);
        association.Receive(AlterAck(callId, ContextResult.Accepted(SyntaxId.Ndr20)));
        Assert.NotEqual(1, association.Context(InterfaceA)!.Value.ContextId);
        var last = Assert.Single(association.FinishRequest(request, new byte[10]));
        var trailer = VerificationTrailer.Find(Open(server, last).StubData.Span, out _)!;
        Assert.Equal((InterfaceA, SyntaxId.Ndr64), trailer.PresentationContext);
    }

    [Fact]
    public async Task VerificationTrailerDisabled()
    {
        var (association, server) = await BindProtectedAsync(
            new BindConfig(InterfaceA) { VerificationTrailer = false });
        var call = association.Request(1, 3, null, "0123456789"u8);
        Assert.Equal("0123456789"u8.ToArray(), Open(server, call.Fragments[0]).StubData.ToArray());
    }

    [Fact]
    public async Task ProtectedResponsesAreChecked()
    {
        var (association, server) = await BindProtectedAsync(AuthLevel.PacketIntegrity, true, 5840);
        var call = association.Request(1, 3, null, "request"u8);

        // Signed, not sealed.
        Assert.Equal("request"u8.ToArray(), Open(server, call.Fragments[0]).StubData[..7].ToArray());

        // A tampered response.
        var response = Answer(server, call.CallId, PfcFlags.SingleFragment, "response");
        response[24] ^= 1;
        Assert.Throws<SecurityContextException>(() => association.Receive(response));

        // An unprotected response: a downgrade.
        call = association.Request(1, 3, null, "request"u8);
        var plain = new RpcPdu(call.CallId, new Response { ContextId = 1, StubData = [1] }).Encode();
        Assert.Throws<WireFormatException>(() => association.Receive(plain));

        // An unprotected fault only tells that the call failed.
        var fault = new RpcPdu(call.CallId, new Fault { Status = 5 }).Encode();
        Assert.Equal(new Received.Fault(call.CallId, 5), association.Receive(fault));
    }

    /// <summary>
    /// Lengths that a hostile server chooses, on a protected association: every one fails as bad input.
    /// </summary>
    [Fact]
    public async Task ProtectedResponsesWithBadLengths()
    {
        for (var authLength = 1; authLength < 80; authLength++)
        {
            var (association, server) = await BindProtectedAsync(AuthLevel.PacketPrivacy, true, 5840);
            var call = association.Request(1, 3, null, "request"u8);
            var response = Answer(server, call.CallId, PfcFlags.SingleFragment, "response");
            if (authLength == MockSecurityContext.TokenSize)
            {
                continue;
            }

            response[PduHeader.AuthLengthOffset] = (byte)authLength;
            var error = Record.Exception(() => association.Receive(response));
            Assert.True(error is WireFormatException or SecurityContextException, $"{authLength}: {error}");
        }

        var (truncated, _) = await BindProtectedAsync(AuthLevel.PacketPrivacy, true, 5840);
        for (var length = 0; length < PduHeader.Size; length++)
        {
            Assert.Throws<WireFormatException>(() => truncated.Receive(new byte[] { 5, 0, 2, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0 }.AsSpan(0, length)));
        }
    }

    [Fact]
    public async Task AlterContextAddsInterfaces()
    {
        using var association = await BindLikeWindowsAsync(new BindConfig(InterfaceA));
        var alter = RpcPdu.Decode(association.AlterContext(InterfaceB, true, out var callId));
        Assert.Equal((2u, 2u), (callId, alter.CallId));

        // The bind used context IDs 0 to 2.
        Assert.Equal([3, 4], ContextsOf(alter).Select(c => c.Id));
        Assert.Throws<InvalidOperationException>(() => association.AlterContext(InterfaceB, true, out _));

        var received = association.Receive(AlterAck(2, NoSyntax, ContextResult.Accepted(SyntaxId.Ndr64)));
        Assert.Single(Assert.IsType<Received.ContextsAltered>(received).Added);
        Assert.Equal((ushort)4, association.Context(InterfaceB)!.Value.ContextId);
        Assert.Equal(2, association.Contexts.Count);

        // The next call ID follows the alter_context's.
        Assert.Equal(3u, association.Request(4, 0, null, []).CallId);
    }

    [Fact]
    public async Task AbandonedCalls()
    {
        // Sealed, with KeepConnectionOnOrphan negotiated: an orphaned PDU, and the late answer is discarded while the next
        // one goes through (unsealed in order).
        var (association, server) = await BindProtectedAsync(AuthLevel.PacketPrivacy, true, 5840);
        Assert.True(association.BindTimeFeatures.HasFlag(BindTimeFeatures.KeepConnectionOnOrphan));
        var first = association.Request(1, 3, null, "first"u8);
        var second = association.Request(1, 3, null, "second"u8);
        foreach (var fragment in first.Fragments.Concat(second.Fragments))
        {
            Open(server, fragment);
        }

        var orphaned = RpcPdu.Decode(association.Orphan(first.CallId)!);
        Assert.Equal((first.CallId, PacketType.Orphaned), (orphaned.CallId, orphaned.PacketType));
        Assert.Null(orphaned.Auth);
        Assert.Equal(1, association.OutstandingCalls);

        // Abandoning it again, or an unknown call, does nothing.
        Assert.Null(association.Orphan(first.CallId));
        Assert.Null(association.Orphan(999));

        Assert.IsType<Received.Fragment>(
            association.Receive(Answer(server, first.CallId, PfcFlags.FirstFragment, "late, first part")));
        Assert.IsType<Received.Fragment>(
            association.Receive(Answer(server, first.CallId, PfcFlags.LastFragment, "late, end")));
        var answer = Assert.IsType<Received.Response>(
            association.Receive(Answer(server, second.CallId, PfcFlags.SingleFragment, "answer")));
        Assert.Equal("answer"u8.ToArray(), answer.StubData);

        // A fault for an abandoned call is discarded too.
        var third = association.Request(1, 3, null, "third"u8);
        Assert.NotNull(association.Orphan(third.CallId));
        Assert.IsType<Received.Fragment>(
            association.Receive(new RpcPdu(third.CallId, new Fault { ContextId = 1, Status = 5 }).Encode()));
        Assert.Equal(0, association.OutstandingCalls);

        // Without the feature, no orphaned PDU: the server answers, and the answer is discarded.
        using var other = await BindLikeWindowsAsync(
            new BindConfig(InterfaceA) { BindTimeFeatures = BindTimeFeatures.SecurityContextMultiplexing });
        var call = other.Request(1, 3, null, "x"u8);
        Assert.Null(other.Orphan(call.CallId));
        var late = new RpcPdu(call.CallId, new Response { ContextId = 1, StubData = "late"u8.ToArray() });
        Assert.IsType<Received.Fragment>(other.Receive(late.Encode()));
    }

    [Fact]
    public void TowerRoundTrip()
    {
        var drsuapi = new SyntaxId("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0);
        var bytes = Tower.OverTcp(drsuapi).Encode();
        Assert.Equal(75, bytes.Length);
        Assert.Equal([5, 0, 19, 0, 0x0D], bytes[..5]);
        var tower = Tower.Decode(bytes);
        Assert.Equal(bytes, tower.Encode());
        Assert.Equal(drsuapi, tower.Interface);
        Assert.Equal((ushort)0, tower.TcpPort);
        Assert.Throws<WireFormatException>(() => Tower.Decode(bytes.AsSpan(0, 40)));

        var pipe = new Tower(
        [
            .. Tower.OverNamedPipe(drsuapi).Floors.Take(3),
            new Floor(TowerProtocol.NamedPipe, "\\PIPE\\lsass\0"u8.ToArray()),
            new Floor(TowerProtocol.NetBios, "\\\\DC\0"u8.ToArray()),
        ]);
        pipe = Tower.Decode(pipe.Encode());
        Assert.Equal(@"\PIPE\lsass", pipe.PipeName);
        Assert.Equal(@"\\DC", pipe.NetBiosName);
    }

    [Fact]
    public void EptMapRequestNdr20()
    {
        var stub = new EptMapRequest(Tower.OverTcp(Epm.Interface)).Encode(NdrSyntax.Ndr20);
        Assert.Equal(132, stub.Length);

        // Object: a full pointer to the nil UUID.
        Assert.Equal(0x0002_0000u, BitConverter.ToUInt32(stub, 0));
        Assert.Equal(new byte[16], stub[4..20]);

        // Map tower: referent, conformance, length, octets, then padding.
        Assert.Equal(0x0002_0004u, BitConverter.ToUInt32(stub, 20));
        Assert.Equal(75u, BitConverter.ToUInt32(stub, 24));
        Assert.Equal(75u, BitConverter.ToUInt32(stub, 28));
        Assert.Equal(Tower.OverTcp(Epm.Interface).Encode(), stub[32..107]);

        // Context handle, max_towers.
        Assert.Equal(new byte[20], stub[108..128]);
        Assert.Equal(4u, BitConverter.ToUInt32(stub, 128));
    }

    [Theory]
    [InlineData(NdrSyntax.Ndr20)]
    [InlineData(NdrSyntax.Ndr64)]
    public void EptMapResponses(NdrSyntax syntax)
    {
        var tower = new Tower(
        [
            .. Tower.OverTcp(Epm.Interface).Floors.Take(3),
            new Floor(TowerProtocol.Tcp, 0xC2, 0x03),
            new Floor(TowerProtocol.Ip, 192, 0, 2, 10),
        ]);
        var handle = new ContextHandle(0, new Guid("00000009-0008-0007-0606-060606060606"));
        var encoder = new NdrEncoder(syntax);
        encoder.WriteValue(ContextHandle.Ndr, handle);
        encoder.WriteValue(U32, 1u);
        encoder.WriteValue(
            ConformantVarying(Full(Tower.Ndr)),
            new ConformantVaryingArray<byte[]?>([tower.Encode()], maximumCount: 4));
        encoder.WriteValue(U32, 0u);
        var response = EptMapResponse.Decode(syntax, encoder.ToArray());
        Assert.Equal((handle, 0u), (response.EntryHandle, response.Status));
        var decoded = Assert.Single(response.Towers);
        Assert.Equal((ushort)49_667, decoded.TcpPort);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), decoded.IPv4);
    }

    internal static AuthVerifier Auth(AuthType type, string token) => new()
    {
        AuthType = type,
        AuthLevel = AuthLevel.PacketPrivacy,
        Token = Encoding.ASCII.GetBytes(token),
    };

    private static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i * 7))];

    private static BindAck BindAckOf(ContextResult[] results, PacketType type = PacketType.BindAck) => new(type)
    {
        AssociationGroupId = 0x1AD0,
        SecondaryAddress = "135",
        Results = results,
    };

    private static byte[] Ack(params ContextResult[] results) => new RpcPdu(1, BindAckOf(results)).Encode();

    private static byte[] AlterAck(uint callId, params ContextResult[] results) =>
        new RpcPdu(callId, BindAckOf(results, PacketType.AlterContextResponse)).Encode();

    private static byte[] Challenge(bool headerSigning) => new RpcPdu(1, BindAckOf(AcceptNdr64))
    {
        Flags = PfcFlags.SingleFragment | (headerSigning ? PfcFlags.SupportHeaderSign : PfcFlags.None),
        Auth = Auth(AuthType.WinNt, "CHALLENGE"),
    }.Encode();

    private static List<(int Id, SyntaxId Interface, SyntaxId Syntax)> ContextsOf(RpcPdu pdu) =>
        [.. ((Bind)pdu.Body).Contexts.Select(c => ((int)c.ContextId, c.AbstractSyntax, Assert.Single(c.TransferSyntaxes)))];

    /// <summary>Binds without authentication, the server answering as Windows does: NDR64 and both features.</summary>
    private static async Task<Association> BindLikeWindowsAsync(BindConfig config)
    {
        using var binder = new Binder(config);
        await binder.StartAsync();
        var step = await binder.StepAsync(Ack(AcceptNdr64));
        Assert.Empty(step.Pdus);
        return step.Association!;
    }

    private static Task<(Association Association, PacketProtection Server)> BindProtectedAsync(
        AuthLevel level, bool headerSigning, ushort maxTransmitFragment) =>
        BindProtectedAsync(new BindConfig(InterfaceA)
        {
            AuthLevel = level,
            HeaderSigning = headerSigning,
            MaxTransmitFragment = maxTransmitFragment,
        });

    /// <summary>
    /// Binds with the three-leg mock and returns the association with the server's half of the security context. The
    /// authentication type is not NTLM's, which covers the header in any case.
    /// </summary>
    private static async Task<(Association Association, PacketProtection Server)> BindProtectedAsync(BindConfig config)
    {
        using var binder = new Binder(config, MockSecurityContext.ThreeLeg(), AuthType.WinNt);
        await binder.StartAsync();
        var step = await binder.StepAsync(Challenge(config.HeaderSigning));
        return (
            step.Association!,
            new PacketProtection(
                MockSecurityContext.ThreeLeg(), AuthType.WinNt, config.AuthLevel, config.HeaderSigning));
    }

    /// <summary>Unprotects a request as the server would.</summary>
    private static RpcPdu Open(PacketProtection server, byte[] fragment)
    {
        byte[] copy = [.. fragment];
        server.Unprotect(copy, PduHeader.RequestSize);
        return RpcPdu.Decode(copy);
    }

    private static byte[] Answer(PacketProtection server, uint callId, PfcFlags flags, string stub)
    {
        var padLength = AuthVerifier.PadLengthFor(stub.Length);
        var bytes = new RpcPdu(
            callId,
            new Response { ContextId = 1, StubData = [.. Encoding.ASCII.GetBytes(stub), .. new byte[padLength]] })
        {
            Flags = flags,
            Auth = server.CreateVerifier(padLength),
        }.Encode();
        server.Protect(bytes, PduHeader.ResponseSize);
        return bytes;
    }

    /// <summary>The verification trailers of the requests of one association, one for each stub length.</summary>
    private static async Task<List<VerificationTrailer?>> TrailersAsync(
        AuthLevel level, bool headerSigning, params int[] lengths)
    {
        var (association, server) = await BindProtectedAsync(level, headerSigning, 1432);
        var trailers = new List<VerificationTrailer?>();
        foreach (var length in lengths)
        {
            byte[] stub = [.. Enumerable.Range(0, length).Select(i => (byte)(i % 251))];
            var call = association.Request(1, 5, null, stub);
            var received = new List<byte>();
            byte[] last = [];
            foreach (var fragment in call.Fragments)
            {
                last = (server.ProtectsPackets ? Open(server, fragment) : RpcPdu.Decode(fragment)).StubData.ToArray();
                received.AddRange(last);
                if (fragment != call.Fragments[^1])
                {
                    // Not padded: a multiple of the alignment, and no part of the trailer.
                    Assert.Equal(0, last.Length % 16);
                    Assert.Null(VerificationTrailer.Find(last, out _));
                }
            }

            Assert.Equal(stub, received[..length]);
            var trailer = VerificationTrailer.Find(received.ToArray(), out var offset);
            if (trailer is null)
            {
                Assert.Equal(length, received.Count);
            }
            else
            {
                // Whole in the last fragment.
                Assert.InRange(offset, length, length + 3);
                Assert.True(last.AsSpan().IndexOf(VerificationTrailer.Signature) >= 0);
                if (trailer.Header is { } header)
                {
                    Assert.Equal(new VerificationHeader(0, 0x10, call.CallId, 1, 5), header);
                }
            }

            trailers.Add(trailer);
        }

        return trailers;
    }
}
