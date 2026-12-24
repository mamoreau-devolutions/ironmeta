using System.Text;
using Devolutions.IronRadius.Pdu;
using Xunit;

namespace Devolutions.IronRadius.Tests.Pdu;

/// <summary>The examples of the RFCs, both ends against each other, and packets that nobody should send.</summary>
public sealed class PacketTests
{
    private const MessageAuthenticatorPolicy Optional = MessageAuthenticatorPolicy.Optional;
    private const MessageAuthenticatorPolicy Required = MessageAuthenticatorPolicy.Required;

    private static readonly Secret s_secret = "xyzzy5461";

    /// <summary>RFC 2865, sections 7.1 and 7.2.</summary>
    [Fact]
    public void ExamplesOfRfc2865()
    {
        var bytes = Hex(
            "010000380f403f9473978057bd83d5cb98f4227a01066e656d6f02120dbe708d93d413ce3196e43f782a0aee0406c0a80110050600000003");
        Assert.Equal(bytes, RadiusPacket.Decode(bytes).Encode());
        AssertRefused(
            RadiusError.MissingMessageAuthenticator, () => ReceivedRequest.Open(bytes, s_secret, Required));
        var received = ReceivedRequest.Open(bytes, s_secret, Optional);
        Assert.Equal((Secret)"arctangent", received.Request.Password);
        Assert.Equal(RadiusMethod.Password, received.Request.Method);
        var response = new RadiusResponse(RadiusCode.AccessAccept)
        {
            Attributes =
            [
                new(AttributeKind.ServiceType, 1),
                new(new AttributeKind(15), 0),
                new(new AttributeKind(14), [192, 168, 1, 3]),
            ],
        };
        Assert.Equal(
            Hex("0200002686fe220e7624ba2a1005f6bf9b55e0b20606000000010f06000000000e06c0a80103"),
            received.SealWithoutMessageAuthenticator(response, s_secret));

        bytes = Hex(
            "010100472aee86f08d0d55969ca5978e0d3367a20108666c6f707379031316e97557c316185895f293ff634407727504"
            + "06c0a80110050600000014060600000002070600000001");
        received = ReceivedRequest.Open(bytes, s_secret, Optional);
        Assert.True(Chap.Verify(received.Request.Attributes, "arctangent"));
        Assert.False(Chap.Verify(received.Request.Attributes, "another"));
        Assert.Equal(RadiusMethod.Chap, received.Request.Method);
    }

    /// <summary>RFC 5997, section 6.1.</summary>
    [Fact]
    public void ExampleOfRfc5997()
    {
        var bytes = Hex("0cda00268a54f4686fb394c52866e302185d062350125a665e2e1e8411f3e243822097c84fa3");
        var received = ReceivedRequest.Open(bytes, s_secret, Required);
        Assert.Equal(RadiusCode.StatusServer, received.Request.Code);
        Assert.Equal(
            Hex("02da0014ef0d552a4bf2d693ec2b6fe8b5411d66"),
            received.SealWithoutMessageAuthenticator(new RadiusResponse(RadiusCode.AccessAccept), s_secret));

        // It always needs a Message-Authenticator.
        var bare = RadiusPacket.Decode(bytes);
        bare.Attributes.Clear();
        AssertRefused(
            RadiusError.MissingMessageAuthenticator,
            () => ReceivedRequest.Open(bare.Encode(), s_secret, Optional));
    }

    [Fact]
    public void Passwords()
    {
        foreach (var password in (string[])
            ["", "short", "sixteen letters!", "seventeen letters", "pässword", new('x', 128)])
        {
            var request = LogIn(password).Seal(1, s_secret);
            Assert.Equal(
                AttributeKind.MessageAuthenticator, RadiusPacket.Decode(request.Bytes.Span).Attributes[0].Kind);
            var received = ReceivedRequest.Open(request.Bytes.Span, s_secret, Required).Request;
            Assert.Equal((Secret)password, received.Password);
            Assert.Equal(LogIn(password).Attributes, received.Attributes);
        }

        Assert.Throws<ArgumentException>(() => LogIn(new string('x', 129)).Seal(1, s_secret));
        Assert.Throws<ArgumentException>(() => LogIn("ends with\0").Seal(1, s_secret));
        Assert.Throws<ArgumentException>(() => LogIn("x").Seal(1, ""));
        Assert.DoesNotContain("hush", ((Secret)"hush").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Answers()
    {
        var request = LogIn("arctangent").Seal(9, s_secret);
        var received = ReceivedRequest.Open(request.Bytes.Span, s_secret, Required);
        var response = new RadiusResponse(RadiusCode.AccessAccept)
        {
            Attributes =
            [
                new(AttributeKind.ReplyMessage, "Hello "),
                new(AttributeKind.ReplyMessage, "you"),
                RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, 7, [0, 0, 0, 1]),
            ],
            Protected =
            [
                new(ProtectedKind.MppeSendKey, new Secret(Enumerable.Repeat((byte)1, 32).ToArray())),
                new(ProtectedKind.MppeRecvKey, new Secret(Enumerable.Repeat((byte)2, 32).ToArray())),
                new(ProtectedKind.TunnelPassword, "tunnel", 1),
            ],
        };
        var answer = received.Seal(response, s_secret);
        AssertSame(response, request.Open(answer, s_secret, Required));
        Assert.Equal("Hello you", request.Open(answer, s_secret, Required).ReplyMessage);

        // Every changed bit is seen, and every length.
        for (var at = 0; at < answer.Length; at++)
        {
            for (var bit = 0; bit < 8; bit++)
            {
                var changed = answer.ToArray();
                changed[at] ^= (byte)(1 << bit);
                Assert.Throws<RadiusException>(() => request.Open(changed, s_secret, Optional));
            }

            var cut = answer[..at];
            Assert.Throws<RadiusException>(() => request.Open(cut, s_secret, Optional));
        }

        AssertRefused(RadiusError.WrongAuthenticator, () => request.Open(answer, "another", Required));

        // To another request with the same number.
        var other = LogIn("arctangent").Seal(9, s_secret);
        AssertRefused(RadiusError.WrongAuthenticator, () => other.Open(answer, s_secret, Required));

        var old = received.SealWithoutMessageAuthenticator(response, s_secret);
        AssertRefused(RadiusError.MissingMessageAuthenticator, () => request.Open(old, s_secret, Required));
        AssertSame(response, request.Open(old, s_secret, Optional));

        // A Proxy-State goes back to who sent it, and is refused by who did not.
        var packet = RadiusPacket.Decode(request.Bytes.Span);
        packet.Attributes[0] = new RadiusAttribute(AttributeKind.ProxyState, "from a proxy");
        AssertRefused(
            RadiusError.MissingMessageAuthenticator,
            () => ReceivedRequest.Open(packet.Encode(), s_secret, Optional));
        response = new RadiusResponse(RadiusCode.AccessAccept)
        {
            Attributes = [new(AttributeKind.ProxyState, "forged")],
        };
        answer = received.Seal(response, s_secret);
        AssertRefused(RadiusError.UnexpectedProxyState, () => request.Open(answer, s_secret, Optional));
        answer = received.Seal(new RadiusResponse(RadiusCode.AccountingResponse), s_secret);
        AssertRefused(RadiusError.UnexpectedCode, () => request.Open(answer, s_secret, Optional));
    }

    [Fact]
    public void Accounting()
    {
        var request = new RadiusRequest(RadiusCode.AccountingRequest)
        {
            Attributes = [new(AttributeKind.AcctStatusType, 1), new(AttributeKind.AcctSessionId, "1")],
        };
        var outgoing = request.Seal(3, s_secret);
        var received = ReceivedRequest.Open(outgoing.Bytes.Span, s_secret, Required);
        Assert.Equal(request.Attributes, received.Request.Attributes);
        var answer = received.Seal(new RadiusResponse(RadiusCode.AccountingResponse), s_secret);
        Assert.Equal(20, answer.Length);
        outgoing.Open(answer, s_secret, Required);
        var changed = outgoing.Bytes.ToArray();
        changed[^1] ^= 1;
        AssertRefused(RadiusError.WrongAuthenticator, () => ReceivedRequest.Open(changed, s_secret, Required));
    }

    [Fact]
    public void Credentials()
    {
        const string Password = "clientPass";
        var eap = Enumerable.Repeat((byte)7, 600).ToArray();
        foreach (var (credential, method) in ((RadiusCredential, RadiusMethod)[])
        [
            (RadiusCredential.Password(Password), RadiusMethod.Password),
            (RadiusCredential.Chap(Password), RadiusMethod.Chap),
            (RadiusCredential.MsChap2(Password), RadiusMethod.MsChap),
            (RadiusCredential.Eap(eap), RadiusMethod.Eap),
            (RadiusCredential.None, RadiusMethod.None),
        ])
        {
            var request = new RadiusRequest(RadiusCode.AccessRequest);
            var expected = credential.AddTo(request, "User");
            var received = ReceivedRequest.Open(request.Seal(0, s_secret).Bytes.Span, s_secret, Required).Request;
            Assert.Equal(method, received.Method);
            var accept = new RadiusResponse(RadiusCode.AccessAccept);
            if (method == RadiusMethod.MsChap)
            {
                AssertRefused(
                    RadiusError.ServerNotAuthenticated, () => RadiusCredential.CheckAccept(accept, expected));
                Assert.True(MsChap.Verify(received.Attributes, "User", Password, out var success));
                accept.Attributes.Add(success!);
            }

            RadiusCredential.CheckAccept(accept, expected);
            Assert.Equal(method == RadiusMethod.Eap ? eap : null, received.Attributes.EapMessage());
        }
    }

    [Fact]
    public void HostilePackets()
    {
        Assert.Throws<RadiusException>(() => RadiusPacket.ReadLength([1, 2, 0]));
        Assert.Equal(20, RadiusPacket.ReadLength([1, 2, 0, 20]));
        foreach (var length in (ushort[])[0, 19, 4097, 0xffff])
        {
            Assert.Throws<RadiusException>(() => RadiusPacket.ReadLength([1, 2, (byte)(length >> 8), (byte)length]));
        }

        static byte[] Packet(params byte[] attributes) =>
            [1, 0, 0, (byte)(20 + attributes.Length), .. new byte[16], .. attributes];
        foreach (var attributes in (byte[][])[[1], [1, 0], [1, 1], [1, 3], [1, 255, 0], [1, 3, 0, 1]])
        {
            Assert.Throws<RadiusException>(() => RadiusPacket.Decode(Packet(attributes)));
        }

        Assert.Single(RadiusPacket.Decode(Packet(1, 2)).Attributes);

        // Padding.
        RadiusPacket.Decode([.. Packet(1, 3, 0), 0xff, 0xff, 0xff]);

        // Values of a wrong length behind right checksums.
        foreach (var (kind, length) in ((AttributeKind, int)[])
        [
            (AttributeKind.UserPassword, 15),
            (AttributeKind.UserPassword, 0),
            (AttributeKind.UserPassword, 144),
            (AttributeKind.MessageAuthenticator, 16),
        ])
        {
            var wrong = new RadiusRequest(RadiusCode.AccessRequest) { Attributes = [new(kind, new byte[length])] };
            var bytes = wrong.Seal(0, s_secret).Bytes;
            AssertRefused(RadiusError.Malformed, () => ReceivedRequest.Open(bytes.Span, s_secret, Required));
        }

        var request = LogIn("x").Seal(0, s_secret);
        var received = ReceivedRequest.Open(request.Bytes.Span, s_secret, Required);
        foreach (var value in (RadiusAttribute[])
        [
            new(AttributeKind.TunnelPassword, []),
            new(AttributeKind.TunnelPassword, [1]),
            new(AttributeKind.TunnelPassword, [1, 0x80, 0]),
            new(AttributeKind.TunnelPassword, Enumerable.Repeat((byte)1, 20).ToArray()),
            RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, MsChap.MppeRecvKey, new byte[3]),
        ])
        {
            var answer = received.Seal(
                new RadiusResponse(RadiusCode.AccessAccept) { Attributes = [value] }, s_secret);
            Assert.Throws<RadiusException>(() => request.Open(answer, s_secret, Required));
        }

        // Vendors with a form of their own stay as they are.
        foreach (var value in (byte[][])[[0, 0], [0, 0, 1, 55], [0, 0, 1, 55, 1, 1], [0, 0, 1, 55, 1, 9, 0]])
        {
            Assert.Null(new RadiusAttribute(AttributeKind.VendorSpecific, value).VendorAttributes());
        }

        // Too much for one packet.
        var large = LogIn("x");
        large.Attributes.AddRange(
            Enumerable.Repeat(new RadiusAttribute(AttributeKind.ReplyMessage, new byte[253]), 16));
        Assert.Throws<ArgumentException>(() => large.Seal(0, s_secret));
        Assert.Throws<ArgumentException>(() => new RadiusAttribute(AttributeKind.UserName, new byte[254]));
        Assert.Throws<ArgumentException>(() => RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, 1, new byte[248]));
    }

    /// <summary>Random bytes behind right checksums end in an answer or a <see cref="RadiusException"/>.</summary>
    [Fact]
    public void RandomPackets()
    {
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var bytes = new byte[random.Next(20, 80)];
            random.NextBytes(bytes);
            bytes[0] = 1;
            bytes[2] = 0;
            bytes[3] = (byte)bytes.Length;
            for (var at = 20; at + 1 < bytes.Length; at += Math.Max((byte)2, bytes[at + 1]))
            {
                bytes[at] = (byte)(random.Next(3) == 0 ? 2 : random.Next(1, 90));
                bytes[at + 1] = (byte)Math.Min(random.Next(2, 24), bytes.Length - at);
            }

            try
            {
                var received = ReceivedRequest.Open(bytes, s_secret, Optional).Request;
                _ = received.Method;
                _ = MsChap.Verify(received.Attributes, "x", "x", out _);
                _ = Chap.Verify(received.Attributes, "x");
                _ = string.Join(' ', received.Attributes);
            }
            catch (RadiusException)
            {
                // As it should.
            }
        }
    }

    [Fact]
    public void AttributesAsText()
    {
        Assert.Equal("""User-Name="a\"\u{1b}\n" """.TrimEnd(), new RadiusAttribute(AttributeKind.UserName, "a\"\u001b\n").ToString());
        Assert.Equal("User-Name=0xff", new RadiusAttribute(AttributeKind.UserName, [0xff]).ToString());
        Assert.Equal("NAS-Port=0x0000000a", new RadiusAttribute(AttributeKind.NasPort, 10).ToString());
        Assert.Equal("Attribute-250=0x", new RadiusAttribute(new AttributeKind(250), []).ToString());
        Assert.True(AttributeKind.TryParse("nas-port", out var kind));
        Assert.Equal(AttributeKind.NasPort, kind);
        Assert.True(AttributeKind.TryParse("250", out kind));
        Assert.False(AttributeKind.TryParse("256", out _));
        Assert.False(AttributeKind.TryParse("x", out _));
    }

    [Fact]
    public void Waits()
    {
        var retransmitter = new Retransmitter(new RetryPolicy());
        var waits = new List<int>();
        while (retransmitter.NextWait(128) is { } wait)
        {
            waits.Add((int)wait.TotalSeconds);
        }

        Assert.Equal([2, 4, 8, 16], waits);
        Assert.Equal(TimeSpan.FromSeconds(1.8), new Retransmitter(new RetryPolicy()).NextWait(0));
        Assert.Equal(TimeSpan.FromSeconds(2.2), new Retransmitter(new RetryPolicy()).NextWait(255));
        Assert.Null(new Retransmitter(new RetryPolicy { MaxTransmissions = 1 }).NextWait(0));
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text);

    private static RadiusRequest LogIn(string password) => new(RadiusCode.AccessRequest)
    {
        Attributes = [new(AttributeKind.UserName, "nemo")],
        Password = password,
    };

    private static void AssertRefused(RadiusError error, Action action) =>
        Assert.Equal(error, Assert.Throws<RadiusException>(action).Error);

    private static void AssertSame(RadiusResponse expected, RadiusResponse actual)
    {
        Assert.Equal(expected.Code, actual.Code);
        Assert.Equal(expected.Attributes, actual.Attributes);
        Assert.Equal(expected.Protected, actual.Protected);
    }
}
