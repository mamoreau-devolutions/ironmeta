using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Pdu;

/// <summary>The vectors of the Rust crate <c>ironmsrpc-pdu</c>.</summary>
public class PduTests
{
    /// <summary>The endpoint mapper interface.</summary>
    private static readonly SyntaxId Epm = new("e1af8308-5d1f-11c9-91a4-08002b14a0fa", 3, 0);

    private const BindTimeFeatures AllFeatures =
        BindTimeFeatures.SecurityContextMultiplexing | BindTimeFeatures.KeepConnectionOnOrphan;

    private static byte[] RoundTrip(RpcPdu pdu)
    {
        var bytes = pdu.Encode();
        Assert.Equal(bytes.Length, PduHeader.FrameLength(bytes));
        var decoded = RpcPdu.Decode(bytes);
        Assert.Equal(pdu.PacketType, decoded.PacketType);
        Assert.Equal(pdu.CallId, decoded.CallId);
        Assert.Equivalent(pdu.Body, decoded.Body, strict: true);
        Assert.Equivalent(pdu.Auth, decoded.Auth, strict: true);
        Assert.Equal(bytes, decoded.Encode());
        return bytes;
    }

    [Fact]
    public void BindKnownVector()
    {
        var pdu = new RpcPdu(1, new Bind
        {
            MaxTransmitFragment = 4280,
            MaxReceiveFragment = 4280,
            Contexts = [new ContextElement(0, Epm, SyntaxId.Ndr20)],
        });
        Assert.Equal(
            [
                0x05, 0x00, 0x0B, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0xB8, 0x10, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, // n_context_elem
                0x00, 0x00, 0x01, 0x00, // p_cont_id, n_transfer_syn
                0x08, 0x83, 0xAF, 0xE1, 0x1F, 0x5D, 0xC9, 0x11, 0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA,
                0x03, 0x00, 0x00, 0x00,
                0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
                0x02, 0x00, 0x00, 0x00,
            ],
            RoundTrip(pdu));
    }

    [Fact]
    public void BindAckKnownVector()
    {
        var pdu = new RpcPdu(1, new BindAck
        {
            MaxTransmitFragment = 4280,
            MaxReceiveFragment = 4280,
            AssociationGroupId = 0x53F0,
            SecondaryAddress = "135",
            Results = [ContextResult.Accepted(SyntaxId.Ndr20)],
        });
        Assert.Equal(
            [
                0x05, 0x00, 0x0C, 0x03, 0x10, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0xB8, 0x10, 0xB8, 0x10, 0xF0, 0x53, 0x00, 0x00,
                0x04, 0x00, (byte)'1', (byte)'3', (byte)'5', 0x00, // sec_addr
                0x00, 0x00, // padding to 4
                0x01, 0x00, 0x00, 0x00, // n_results
                0x00, 0x00, 0x00, 0x00, // acceptance
                0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
                0x02, 0x00, 0x00, 0x00,
            ],
            RoundTrip(pdu));

        // An alter_context_resp has an empty secondary address.
        var bytes = RoundTrip(new RpcPdu(2, new BindAck(PacketType.AlterContextResponse)
        {
            Results = [ContextResult.Rejected(ProviderReason.AbstractSyntaxNotSupported)],
        }));
        Assert.Equal([0, 0, 0, 0, 1, 0, 0, 0], bytes[24..32]);
        Assert.Equal(32 + 24, bytes.Length);
    }

    [Fact]
    public void BindTimeFeatureNegotiation()
    {
        var bind = new Bind
        {
            Contexts =
            [
                new ContextElement(0, Epm, SyntaxId.Ndr20),
                new ContextElement(1, Epm, SyntaxId.Ndr64),
                ContextElement.ForBindTimeFeatures(2, Epm, AllFeatures),
            ],
        };
        Assert.Equal(AllFeatures, bind.BindTimeFeatures);
        var syntax = SyntaxId.ForBindTimeFeatures(AllFeatures);
        Assert.Equal("6cb71c2c-9812-4540-0300-000000000000", syntax.Uuid.ToString());
        var bytes = RoundTrip(new RpcPdu(1, bind));
        Assert.Equal(
            [0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45, 0x03, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0], bytes[^20..]);
        Assert.Equal(NdrSyntax.Ndr64, SyntaxId.Ndr64.NdrSyntax);
        Assert.Null(syntax.NdrSyntax);
        Assert.Null(SyntaxId.Ndr20.BindTimeFeatures);

        var ack = new BindAck
        {
            SecondaryAddress = "49671",
            Results =
            [
                ContextResult.Accepted(SyntaxId.Ndr20),
                ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported),
                ContextResult.NegotiateAck(BindTimeFeatures.KeepConnectionOnOrphan),
            ],
        };
        Assert.Equal(BindTimeFeatures.KeepConnectionOnOrphan, ack.BindTimeFeatures);
        Assert.True(ack.Results[0].IsAccepted);

        // result negotiate_ack (3), reason = the response bitmask, nil transfer syntax.
        bytes = RoundTrip(new RpcPdu(1, ack));
        Assert.Equal([3, 0, 2, 0], bytes[^24..^20]);
        Assert.Equal(new byte[20], bytes[^20..]);
    }

    [Fact]
    public void BindNaks()
    {
        var bytes = RoundTrip(new RpcPdu(1, new BindNak
        {
            RejectReason = RejectReason.ProtocolVersionNotSupported,
            Versions = [(5, 0)],
        }));
        Assert.Equal([4, 0, 1, 5, 0], bytes[16..]);

        bytes = RoundTrip(new RpcPdu(1, new BindNak { Versions = [(5, 0)], ExtendedError = [1, 2, 3, 4] }));
        Assert.Equal([0, 0, 0], bytes[21..24]);
        Assert.Equal([0x20, 0x03, 0x74, 0x90], bytes[24..28]);

        // The signature right after the versions, without padding.
        bytes =
        [
            0x05, 0x00, 0x0D, 0x03, 0x10, 0, 0, 0, 36, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0,
            .. BindNak.ExtendedErrorSignature.ToByteArray(), 9,
        ];
        var nak = Assert.IsType<BindNak>(RpcPdu.Decode(bytes).Body);
        Assert.Equal(RejectReason.LocalLimitExceeded, nak.RejectReason);
        Assert.Equal([9], nak.ExtendedError);

        // A bind_nak that ends after the reason.
        nak = Assert.IsType<BindNak>(
            RpcPdu.Decode([0x05, 0x00, 0x0D, 0x03, 0x10, 0, 0, 0, 18, 0, 0, 0, 1, 0, 0, 0, 0, 0]).Body);
        Assert.Equal(RejectReason.NotSpecified, nak.RejectReason);
        Assert.Empty(nak.Versions);
    }

    [Fact]
    public void RequestAndResponse()
    {
        var request = new RpcPdu(7, new Request { AllocHint = 3, ContextId = 1, Opnum = 3, StubData = [1, 2, 3] });
        Assert.Equal(
            [5, 0, 0, 3, 0x10, 0, 0, 0, 27, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 1, 0, 3, 0, 1, 2, 3], RoundTrip(request));

        // An object UUID sets PFC_OBJECT_UUID.
        var ipid = Guid.NewGuid();
        var bytes = RoundTrip(new RpcPdu(8, new Request { Object = ipid, StubData = [9] }));
        Assert.Equal(0x83, bytes[3]);
        Assert.Equal(ipid.ToByteArray(), bytes[24..40]);

        var response = new RpcPdu(7, new Response { AllocHint = 4, ContextId = 1, StubData = [0, 0, 0, 0] })
        {
            Flags = PfcFlags.LastFragment,
        };
        Assert.Equal([5, 0, 2, 2], RoundTrip(response)[..4]);
        Assert.False(response.IsFirstFragment);
        Assert.True(response.IsLastFragment);
        Assert.Equal([0, 0, 0, 0], response.StubData.ToArray());
    }

    [Fact]
    public void AuthenticatedRequest()
    {
        // NTLM packet integrity: 5 bytes of stub data, 11 bytes of padding, a 16-byte signature.
        Assert.Equal(11, AuthVerifier.PadLengthFor(5));
        var auth = new AuthVerifier
        {
            AuthType = AuthType.WinNt,
            AuthLevel = AuthLevel.PacketIntegrity,
            PadLength = 11,
            Token = [.. Enumerable.Repeat((byte)0xAA, 16)],
        };
        byte[] stub = [1, 2, 3, 4, 5, .. new byte[11]];
        var pdu = new RpcPdu(2, new Request { AllocHint = 5, Opnum = 1, StubData = stub }) { Auth = auth };
        var bytes = RoundTrip(pdu);
        Assert.Equal(24 + 16 + 8 + 16, bytes.Length);
        Assert.Equal([16, 0], bytes[10..12]);
        Assert.Equal(40, RpcPdu.SecTrailerOffset(bytes.Length, 16));
        Assert.Equal([0x0A, 0x05, 11, 0, 0, 0, 0, 0], bytes[40..48]);
        Assert.Equal([1, 2, 3, 4, 5], pdu.StubData.ToArray());

        // The padding is part of the stub data of a request.
        Assert.Throws<ArgumentException>(() => new RpcPdu(2, new Request()) { Auth = auth }.Encode());
    }

    [Fact]
    public void AuthenticatedBindAndAuth3()
    {
        byte[] negotiate = [.. "NTLMSSP\0"u8, 1, 0, 0, 0];
        RpcPdu Bind(byte padding) => new(1, new Bind { Contexts = [new ContextElement(0, Epm, SyntaxId.Ndr20)] })
        {
            Flags = PfcFlags.SingleFragment | PfcFlags.SupportHeaderSign | PfcFlags.ConcurrentMultiplexing,
            Auth = new AuthVerifier
            {
                AuthType = AuthType.WinNt,
                AuthLevel = AuthLevel.PacketPrivacy,
                PadLength = padding,
                Token = negotiate,
            },
        };
        var bytes = RoundTrip(Bind(0));
        Assert.Equal(0x17, bytes[3]);
        Assert.Equal([0x0A, 0x06, 0, 0, 0, 0, 0, 0], bytes[72..80]);
        Assert.Equal(negotiate, bytes[80..]);

        // A padded bind: the padding is written as zeros and skipped.
        Assert.Equal(new byte[8], RoundTrip(Bind(8))[72..80]);

        var auth3 = new RpcPdu(3, new EmptyBody(PacketType.Auth3))
        {
            Auth = new AuthVerifier
            {
                AuthType = AuthType.WinNt,
                AuthLevel = AuthLevel.PacketPrivacy,
                Token = [0x55, 0x55, 0x55, 0x55],
            },
        };
        Assert.Equal(
            [
                5, 0, 0x10, 3, 0x10, 0, 0, 0, 32, 0, 4, 0, 3, 0, 0, 0, // header
                0, 0, 0, 0, // pad
                0x0A, 0x06, 0, 0, 0, 0, 0, 0, // sec_trailer
                0x55, 0x55, 0x55, 0x55,
            ],
            RoundTrip(auth3));
    }

    [Fact]
    public void Faults()
    {
        var pdu = new RpcPdu(2, new Fault { AllocHint = 32, Status = RpcStatus.NcaSOpRngError })
        {
            Flags = PfcFlags.SingleFragment | PfcFlags.DidNotExecute,
        };
        Assert.Equal(
            [
                5, 0, 3, 0x23, 0x10, 0, 0, 0, 32, 0, 0, 0, 2, 0, 0, 0,
                32, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0x1C, 0, 0, 0, 0,
            ],
            RoundTrip(pdu));
        Assert.Equal("nca_s_op_rng_error", RpcStatus.Name(RpcStatus.NcaSOpRngError));
        Assert.Null(RpcStatus.Name(0x1234));
        var withError = new Fault
        {
            HasExtendedError = true,
            Status = RpcStatus.ErrorAccessDenied,
            StubData = [1, 2, 3],
        };
        Assert.Equal(1, RoundTrip(new RpcPdu(2, withError))[23]);
    }

    [Fact]
    public void BodilessPdus()
    {
        foreach (var type in new[] { PacketType.Shutdown, PacketType.CoCancel, PacketType.Orphaned })
        {
            var bytes = RoundTrip(new RpcPdu(4, new EmptyBody(type)));
            Assert.Equal(16, bytes.Length);
            Assert.Equal((byte)type, bytes[2]);
        }
    }

    [Fact]
    public void StreamOfPdus()
    {
        var first = new RpcPdu(1, new EmptyBody(PacketType.Shutdown)).Encode();
        byte[] stream = [.. first, .. new RpcPdu(2, new Response()).Encode()];
        Assert.Equal(1u, RpcPdu.Decode(stream, out var consumed).CallId);
        Assert.Equal(first.Length, consumed);
        Assert.Equal(2u, RpcPdu.Decode(stream.AsSpan(consumed)).CallId);
        Assert.Throws<WireFormatException>(() => RpcPdu.Decode(stream));
    }

    [Fact]
    public void MalformedPdus()
    {
        var bytes = new RpcPdu(1, new Bind
        {
            Contexts = [new ContextElement(0, Epm, SyntaxId.Ndr20, SyntaxId.Ndr64)],
        }).Encode();
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.Throws<WireFormatException>(() => RpcPdu.Decode(bytes.AsSpan(0, length)));
        }

        Assert.Null(PduHeader.FrameLength(bytes.AsSpan(0, 9)));
        Assert.Null(PduHeader.FrameLength([]));

        // Another protocol, known from its first byte.
        Assert.Throws<WireFormatException>(() => PduHeader.FrameLength("R"u8));
        Assert.Throws<WireFormatException>(() => PduHeader.FrameLength("GET /index.html HTTP/1.1"u8));
        var tooShort = bytes.ToArray();
        tooShort[8] = 15;
        tooShort[9] = 0;
        Assert.Throws<WireFormatException>(() => PduHeader.FrameLength(tooShort));
        void Refused(int offset, byte value)
        {
            var bad = bytes.ToArray();
            bad[offset] = value;
            Assert.Throws<WireFormatException>(() => RpcPdu.Decode(bad));
        }

        Refused(4, 0x00); // big-endian
        Refused(0, 4); // version
        Refused(2, 1); // connectionless ping
        Refused(10, 0xFF); // auth_length
        Refused(8, 4); // frag_length
        Refused(24, 200); // a context count larger than the body
    }

    /// <summary>Whatever the input, decoding fails with nothing else than <see cref="WireFormatException"/>.</summary>
    [Fact]
    public void MutatedPdusOnlyFailAsMalformed()
    {
        var random = new Random(1);
        byte[][] seeds =
        [
            new RpcPdu(1, new Bind { Contexts = [ContextElement.ForBindTimeFeatures(1, Epm, AllFeatures)] }).Encode(),
            new RpcPdu(1, new BindAck { SecondaryAddress = "135", Results = [default] }).Encode(),
            new RpcPdu(1, new BindNak { Versions = [(5, 0)], ExtendedError = [1] }).Encode(),
            new RpcPdu(1, new Fault { StubData = [1, 2] }).Encode(),
            new RpcPdu(1, new Request { Object = Epm.Uuid, StubData = new byte[16] })
            {
                Auth = new AuthVerifier { PadLength = 3, Token = new byte[4] },
            }.Encode(),
            RtsPdu.ConnB2(Epm.Uuid, Epm.Uuid, 1, 2, Epm.Uuid, IPAddress.IPv6Loopback).Encode(),
            new RtsPdu(RtsFlags.None, new RtsCommand.Padding(3), new RtsCommand.Ance()).Encode(),
        ];
        for (var i = 0; i < 50_000; i++)
        {
            var bytes = seeds[random.Next(seeds.Length)].ToArray();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            try
            {
                _ = RtsPdu.IsRts(bytes) ? RtsPdu.Decode(bytes).Encode() : RpcPdu.Decode(bytes).StubData.ToArray();
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Fact]
    public void SyntaxVersions()
    {
        var syntax = new SyntaxId(Guid.Empty.ToString(), 3, 1);
        Assert.Equal(0x0001_0003u, syntax.Version);
        Assert.Equal((3, 1), (syntax.Major, syntax.Minor));
        Assert.Equal(SyntaxId.Ndr20, SyntaxId.From(NdrSyntax.Ndr20));
        Assert.Equal(1u, SyntaxId.Ndr64.Version);
    }

    [Fact]
    public void WindowsEndpointMapperBind()
    {
        // Captured from a Windows Server endpoint mapper: a bind offering NDR, NDR64 and bind time feature negotiation, and
        // its bind_ack, which rejects NDR, accepts NDR64 and acknowledges both features.
        var bind = new RpcPdu(2, new Bind
        {
            Contexts =
            [
                new ContextElement(0, Epm, SyntaxId.Ndr20),
                new ContextElement(1, Epm, SyntaxId.Ndr64),
                ContextElement.ForBindTimeFeatures(2, Epm, AllFeatures),
            ],
        });
        Assert.Equal(
            Convert.FromHexString(
                "05000b0310000000a000000002000000d016d01600000000030000000000010008"
                + "83afe11f5dc91191a408002b14a0fa03000000045d888aeb1cc9119fe808002b10"
                + "486002000000010001000883afe11f5dc91191a408002b14a0fa03000000330571"
                + "71babe37498319b5dbef9ccc3601000000020001000883afe11f5dc91191a40800"
                + "2b14a0fa030000002c1cb76c12984045030000000000000001000000"),
            RoundTrip(bind));

        var bytes = Convert.FromHexString(
            "05000c03100000006c00000002000000d016d016d01a0000040031333500000003"
            + "000000020002000000000000000000000000000000000000000000000000003305"
            + "7171babe37498319b5dbef9ccc3601000000030003000000000000000000000000"
            + "000000000000000000");
        var pdu = RpcPdu.Decode(bytes);
        var ack = Assert.IsType<BindAck>(pdu.Body);
        Assert.Equal(0x1AD0u, ack.AssociationGroupId);
        Assert.Equal("135", ack.SecondaryAddress);
        Assert.Equal(
            [
                ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported),
                ContextResult.Accepted(SyntaxId.Ndr64),
                ContextResult.NegotiateAck(AllFeatures),
            ],
            ack.Results);
        Assert.Equal(AllFeatures, ack.BindTimeFeatures);
        Assert.Equal(bytes, pdu.Encode());
    }

    private static readonly Guid Connection = new(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4);
    private static readonly Guid Channel = new(5, 6, 7, 8, 8, 8, 8, 8, 8, 8, 8);
    private static readonly Guid Successor = new(9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9);

    private static void SameRts(RtsPdu expected, byte[] bytes)
    {
        var decoded = RtsPdu.Decode(bytes);
        Assert.Equal(expected.Flags, decoded.Flags);
        Assert.Equal(expected.Commands, decoded.Commands);
    }

    [Fact]
    public void RtsPdus()
    {
        // CONN/A1 is 76 bytes: the Content-Length of an OUT channel request (MS-RPCH 2.1.2.1.2).
        var a1 = RtsPdu.ConnA1(Connection, Channel, 0x1_0000);
        var bytes = a1.Encode();
        Assert.Equal(76, bytes.Length);
        Assert.Equal([5, 0, 20, 3], bytes[..4]);
        Assert.Equal([76, 0], bytes[8..10]);
        Assert.Equal([0, 0, 4, 0], bytes[16..20]);
        Assert.Equal([6, 0, 0, 0, 1, 0, 0, 0], bytes[20..28]);
        Assert.Equal([3, 0, 0, 0], bytes[28..32]);
        Assert.Equal(Connection.ToByteArray(), bytes[32..48]);
        SameRts(a1, bytes);

        // Seven commands: 8 + 20 + 20 + 8 + 8 + 20 + 24.
        var b2 = RtsPdu.ConnB2(Connection, Channel, 0x1_0000, 120_000, Connection, IPAddress.Parse("192.0.2.1"));
        bytes = b2.Encode();
        Assert.Equal(20 + 108, bytes.Length);
        Assert.Equal((byte)RtsFlags.InChannel, bytes[16]);
        SameRts(b2, bytes);

        var ack = RtsPdu.AcknowledgeTo(RtsDestination.OutProxy, new RtsCommand.FlowControlAck(100, 200, Channel));
        bytes = ack.Encode();
        Assert.Equal(20 + 8 + 28, bytes.Length);
        SameRts(ack, bytes);
        Assert.Equal(100u, RtsPdu.Decode(bytes).Find<RtsCommand.FlowControlAck>()?.BytesReceived);
        Assert.Throws<WireFormatException>(() => RtsPdu.Decode(bytes.AsSpan(0, 30)));

        var padded = new RtsPdu(RtsFlags.None, new RtsCommand.Padding(3), new RtsCommand.Empty());
        SameRts(padded, padded.Encode());
    }

    [Fact]
    public void RecyclingPdus()
    {
        // Sizes from MS-RPCH 2.2.4: the header (20 bytes) and the commands.
        (RtsPdu Pdu, RtsFlags Flags, int Length)[] cases =
        [
            (RtsPdu.InR1A1(Connection, Channel, Successor), RtsFlags.RecycleChannel, 20 + 8 + (3 * 20)),
            (RtsPdu.InR1A4(1, 0x1_0000, 120_000), RtsFlags.None, 20 + (4 * 8)),
            (RtsPdu.InR2A4(), RtsFlags.None, 20 + 8),
            (RtsPdu.InR1A5(Successor), RtsFlags.None, 20 + 20),
            (RtsPdu.OutR1A2(), RtsFlags.RecycleChannel, 20 + 8),
            (RtsPdu.OutR1A3(Connection, Channel, Successor, 0x1_0000), RtsFlags.RecycleChannel, 20 + 8 + (3 * 20) + 8),
            (RtsPdu.OutR1A6(1, 120_000), RtsFlags.OutChannel, 20 + (3 * 8)),
            (RtsPdu.OutR1A7(Successor), RtsFlags.OutChannel, 20 + 8 + 20),
            (RtsPdu.OutR1A10(), RtsFlags.None, 20 + 4),
            (RtsPdu.OutR2A6(), RtsFlags.None, 20 + 8 + 4),
            (RtsPdu.OutR2A7(Successor), RtsFlags.OutChannel, 20 + 8 + 20 + 8),
            (RtsPdu.OutR2B3(), RtsFlags.Eof, 20 + 4),
            (RtsPdu.OutR2C1(), RtsFlags.Ping, 20 + 4),
        ];
        foreach (var (pdu, flags, length) in cases)
        {
            var bytes = pdu.Encode();
            Assert.Equal(length, bytes.Length);
            Assert.Equal([(byte)flags, 0], bytes[16..18]);
            SameRts(pdu, bytes);
        }
    }

    private static readonly VerificationTrailer FullTrailer = new()
    {
        Bitmask = VerificationTrailer.ClientSupportHeaderSigning,
        PresentationContext = (Epm, SyntaxId.Ndr64),
        Header = new VerificationHeader(0, 0x10, 7, 1, 3),
    };

    [Fact]
    public void VerificationTrailerLayout()
    {
        // Three stub bytes: one byte of padding, then the trailer at offset 4.
        var stub = FullTrailer.AppendTo([0xAA, 0xAA, 0xAA]);
        Assert.Equal([0xAA, 0xAA, 0xAA, 0], stub[..4]);
        Assert.Equal(VerificationTrailer.Signature.ToArray(), stub[4..12]);

        // rpc_sec_vt_bitmask: command 1, length 4, bits 1.
        Assert.Equal([1, 0, 4, 0, 1, 0, 0, 0], stub[12..20]);

        // rpc_sec_vt_pcontext: command 2, length 0x28, the interface then the transfer syntax.
        Assert.Equal([2, 0, 0x28, 0, 0x08, 0x83, 0xAF, 0xE1], stub[20..28]);
        Assert.Equal([3, 0, 0, 0, 0x33, 0x05, 0x71, 0x71], stub[40..48]);

        // rpc_sec_vt_header2, the last command: command 3 | END, length 0x10.
        Assert.Equal([3, 0x40, 0x10, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 7, 0, 0, 0, 1, 0, 3, 0], stub[64..84]);
        Assert.Equal(84, stub.Length);
        var found = VerificationTrailer.Find(stub, out var offset);
        Assert.Equal(4, offset);
        Assert.Equivalent(FullTrailer, found, strict: true);
    }

    [Fact]
    public void VerificationTrailerSingleCommandAndAbsence()
    {
        var only = new VerificationTrailer { PresentationContext = (Epm, SyntaxId.Ndr20) };
        var stub = only.AppendTo([1, 2, 3, 4, 5, 6, 7, 8]);
        Assert.Equal([2, 0x40], stub[16..18]);
        Assert.Equal(only.PresentationContext, VerificationTrailer.Find(stub, out var offset)?.PresentationContext);
        Assert.Equal(8, offset);

        // No command, no trailer.
        Assert.Equal([1, 2, 3], new VerificationTrailer().AppendTo([1, 2, 3]));
        Assert.Null(VerificationTrailer.Find([1, 2, 3], out _));
        Assert.Null(VerificationTrailer.Find(new byte[64], out _));

        // A signature whose commands do not end the stub is stub data.
        Assert.Null(VerificationTrailer.Find([.. only.AppendTo([]), .. new byte[8]], out _));
    }

    [Fact]
    public void VerificationTrailerUnknownCommands()
    {
        // An unknown command 0x0010 with two bytes, then an unknown mandatory one ending the trailer.
        byte[] stub = [.. VerificationTrailer.Signature, 0x10, 0, 2, 0, 0xFF, 0xFF, 0x11, 0xC0, 0, 0];
        var trailer = VerificationTrailer.Find(stub, out _);
        Assert.Equal(2, trailer?.Unknown.Count);
        Assert.True(trailer?.HasUnknownMandatoryCommand);

        // A known command with the wrong length is invalid, as is a command twice.
        Assert.Null(VerificationTrailer.Find([.. VerificationTrailer.Signature, 1, 0x40, 2, 0, 0, 0], out _));
        Assert.Null(VerificationTrailer.Find(
            [.. VerificationTrailer.Signature, 1, 0, 4, 0, 0, 0, 0, 0, 1, 0x40, 4, 0, 0, 0, 0, 0], out _));
    }

    /// <summary>
    /// Signatures whose commands each run to the end of the stub, and fail there: without a bound the search takes
    /// quadratic time.
    /// </summary>
    [Fact]
    public void TheSearchForAVerificationTrailerIsBounded()
    {
        // An unknown command whose body is the next signature.
        byte[] unit = [.. VerificationTrailer.Signature, 5, 0, 8, 0];
        var stub = Enumerable.Repeat(unit, (1 << 20) / unit.Length).SelectMany(b => b).ToArray();
        var clock = Stopwatch.StartNew();
        Assert.Null(VerificationTrailer.Find(stub, out _));
        Assert.InRange(clock.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(5));
    }
}
