using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Pdu;

public class MessageTests
{
    private const string UserauthPrefix = "32 00000001 75 0000000e 7373682d636f6e6e656374696f6e";

    private delegate Message Decoder(ReadOnlySpan<byte> payload);

    /// <summary>
    /// Checks the encoding, and that decoding gives the same message. Records compare arrays by reference, so the decoded
    /// one is compared field by field.
    /// </summary>
    private static T RoundTrip<T>(T message, string? expected = null, Func<byte[], T>? decode = null)
        where T : Message
    {
        var bytes = message.ToArray();
        if (expected is not null)
        {
            Assert.Equal(Convert.ToHexString(Hex.Bytes(expected)), Convert.ToHexString(bytes));
        }

        var decoded = decode is null ? Assert.IsType<T>(Message.Decode(bytes)) : decode(bytes);
        Assert.Equivalent(message, decoded, strict: true);
        Assert.Equal(bytes, decoded.ToArray());

        // A truncated message is an error, or a message that says exactly what was received: its last field has no length,
        // or it is a malformed request.
        for (var length = 0; length < bytes.Length; length++)
        {
            try
            {
                var truncated = decode is null ? Message.Decode(bytes.AsSpan(0, length)) : decode(bytes[..length]);
                Assert.Equal(bytes[..length], truncated.ToArray());
            }
            catch (WireFormatException)
            {
            }
        }

        return decoded;
    }

    [Fact]
    public void Disconnect() => RoundTrip(
        new Disconnect(DisconnectReason.ByApplication, "bye"),
        "01 0000000b 00000003 627965 00000000");

    [Fact]
    public void SmallTransportMessages()
    {
        RoundTrip(new ServiceRequest(ServiceName.Userauth), "05 0000000c 7373682d7573657261757468");
        RoundTrip(new ServiceAccept(ServiceName.Userauth), "06 0000000c 7373682d7573657261757468");
        RoundTrip(new Ignore([1, 2, 3]), "02 00000003 010203");
        RoundTrip(new Unimplemented(7), "03 00000007");
        RoundTrip(new DebugMessage(true, "hi", "en"), "04 01 00000002 6869 00000002 656e");
        Assert.Throws<WireFormatException>(() => Message.Decode([5, 0, 0, 0, 0, 0]));
    }

    [Theory]
    [InlineData(21)]
    [InlineData(52)]
    [InlineData(82)]
    [InlineData(8)]
    public void MessagesWithoutFields(byte number)
    {
        var message = Message.Decode([number]);
        Assert.Equal(number, message.Number);
        Assert.Equal([number], message.ToArray());
        Assert.IsNotType<RawMessage>(message);
        Assert.Throws<WireFormatException>(() => Message.Decode([number, 0]));
    }

    [Fact]
    public void UnknownMessage()
    {
        var message = Assert.IsType<RawMessage>(Message.Decode([192, 1, 2]));
        Assert.Equal(192, message.Number);
        Assert.Equal([1, 2], message.Data);
        Assert.False(message.IsKexMethod || message.IsUserauthMethod);
        Assert.Equal([192, 1, 2], message.ToArray());
        Assert.Throws<WireFormatException>(() => Message.Decode([]));
    }

    [Fact]
    public void KexInitLayout()
    {
        var message = new KexInit
        {
            Cookie = [.. Enumerable.Range(0, 16).Select(i => (byte)i)],
            KexAlgorithms = ["curve25519-sha256", KexPseudoAlgorithm.ExtInfoClient, KexPseudoAlgorithm.StrictClient],
            ServerHostKeyAlgorithms = ["ssh-ed25519"],
            EncryptionClientToServer = ["chacha20-poly1305@openssh.com"],
            EncryptionServerToClient = ["aes128-ctr"],
            MacClientToServer = ["hmac-sha2-256"],
            MacServerToClient = ["hmac-sha2-512"],
            CompressionClientToServer = ["none"],
            CompressionServerToClient = ["zlib"],
        };
        var expected = new WireWriter();
        expected.WriteByte(20);
        expected.WriteBytes(message.Cookie);
        foreach (var list in (string[])
        [
            "curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com", "ssh-ed25519", "chacha20-poly1305@openssh.com",
            "aes128-ctr", "hmac-sha2-256", "hmac-sha2-512", "none", "zlib", "", "",
        ])
        {
            expected.WriteSshString(list);
        }

        expected.WriteZeros(5);
        RoundTrip(message, Convert.ToHexString(expected.WrittenSpan));
        RoundTrip(message with { FirstKexPacketFollows = true });

        var bad = new WireWriter();
        bad.WriteByte(20);
        bad.WriteZeros(16);
        bad.WriteSshString("a,,b");
        Assert.Throws<WireFormatException>(() => Message.Decode(bad.WrittenSpan));
    }

    [Fact]
    public void KexMethodMessages()
    {
        RoundTrip(
            new KexDhInit(Mpint.FromUnsigned([0x80, 0x01])),
            "1e 00000003 008001",
            b => KexDhInit.Decode(b));
        RoundTrip(
            new KexDhReply([0xaa], Mpint.FromUnsigned([0x7f]), [0xbb, 0xcc]),
            "1f 00000001 aa 00000001 7f 00000002 bbcc",
            b => KexDhReply.Decode(b));
        RoundTrip(new KexEcdhInit([9, 9]), "1e 00000002 0909", b => KexEcdhInit.Decode(b));
        var reply = RoundTrip(
            new KexEcdhReply([1], [2, 3], []),
            "1f 00000001 01 00000002 0203 00000000",
            b => KexEcdhReply.Decode(b));

        // The number does not say which method: the caller picks the type.
        var raw = Assert.IsType<RawMessage>(Message.Decode(reply.ToArray()));
        Assert.True(raw.IsKexMethod);
        Assert.Equal([2, 3], KexEcdhReply.Decode(raw.ToArray()).ServerPublicKey);
        Assert.Throws<WireFormatException>(() => KexEcdhInit.Decode(raw.ToArray()));
    }

    [Fact]
    public void ServerSigAlgs()
    {
        NameList algorithms = ["ssh-ed25519", "rsa-sha2-256"];
        var message = new ExtInfo(
            [Extension.WithNameList(Extension.ServerSigAlgs, algorithms), new Extension(Extension.Ping, [0x30])]);
        var expected = "\x7\0\0\0\x2\0\0\0\xfserver-sig-algs\0\0\0\x18ssh-ed25519,rsa-sha2-256"
            + "\0\0\0\x10ping@openssh.com\0\0\0\x1";
        RoundTrip(message, Convert.ToHexString(Encoding.Latin1.GetBytes(expected + "0")));
        Assert.Equal(algorithms, message.ServerSigAlgs);
        Assert.Null(message.Get(Extension.DelayCompression));
        Assert.Null(new ExtInfo([new Extension(Extension.ServerSigAlgs, ",,"u8.ToArray())]).ServerSigAlgs);
        Assert.Throws<WireFormatException>(() => Message.Decode([7, 0xff, 0xff, 0xff, 0xff]));
    }

    [Fact]
    public void Password()
    {
        RoundTrip(Request(new AuthMethod.None()), $"{UserauthPrefix} 00000004 6e6f6e65");
        RoundTrip(
            Request(new AuthMethod.Password("pw")),
            $"{UserauthPrefix} 00000008 70617373776f7264 00 00000002 7077");
        var change = RoundTrip(
            Request(new AuthMethod.Password("pw", "new")),
            $"{UserauthPrefix} 00000008 70617373776f7264 01 00000002 7077 00000003 6e6577");
        Assert.DoesNotContain("pw", change.ToString());
        Assert.DoesNotContain("new", change.ToString());
    }

    [Fact]
    public void PublicKey()
    {
        var key = new AuthMethod.PublicKey("ssh-ed25519", [0xaa, 0xbb]);
        var query = Request(key);
        RoundTrip(
            query,
            $"{UserauthPrefix} 00000009 7075626c69636b6579 00 0000000b 7373682d65643235353139 00000002 aabb");
        var signed = $"{UserauthPrefix} 00000009 7075626c69636b6579 01 0000000b 7373682d65643235353139 00000002 aabb";
        Assert.Equal(Hex.Bytes("00000003 010203" + signed), query.SignedData([1, 2, 3]));

        var request = RoundTrip(Request(key with { Signature = [0xcc] }), signed + "00000001 cc");
        Assert.Equal(query.SignedData([1, 2, 3]), request.SignedData([1, 2, 3]));
        Assert.Throws<InvalidOperationException>(() => Request(new AuthMethod.None()).SignedData([]));
    }

    [Fact]
    public void OtherAuthenticationMethods()
    {
        RoundTrip(Request(new AuthMethod.KeyboardInteractive()));
        RoundTrip(Request(new AuthMethod.HostBased("ssh-ed25519", [1], "h", "u", [2])));
        RoundTrip(
            Request(new AuthMethod.GssapiWithMic([AuthMethod.Krb5MechanismOid.ToArray()])),
            $"{UserauthPrefix} 0000000f 6773736170692d776974682d6d6963 00000001 0000000b 06092a864886f712010202");
        var other = RoundTrip(Request(new AuthMethod.Other("gssapi-keyex", Hex.Bytes("00000001 00000002 0605"))));
        Assert.Equal("gssapi-keyex", other.Method.Name);
    }

    [Fact]
    public void AuthenticationReplies()
    {
        RoundTrip(
            new UserauthFailure(["publickey", "password"]),
            "33 00000012 7075626c69636b65792c70617373776f7264 00");
        RoundTrip(new UserauthBanner("hello\r\n"));
        RoundTrip(new UserauthPkOk("ssh-ed25519", [1, 2]), decode: b => UserauthPkOk.Decode(b));
        RoundTrip(new UserauthPasswdChangereq("expired"), decode: b => UserauthPasswdChangereq.Decode(b));
        RoundTrip(new UserauthGssapiToken([0x60, 1, 2]), "3d 00000003 600102", b => UserauthGssapiToken.Decode(b));
        RoundTrip(new UserauthGssapiError(0xd0000, 5, "no"), decode: b => UserauthGssapiError.Decode(b));
        RoundTrip(
            new UserauthGssapiResponse(AuthMethod.Krb5MechanismOid.ToArray()),
            decode: b => UserauthGssapiResponse.Decode(b));
        RoundTrip(new UserauthGssapiErrtok([9]), decode: b => UserauthGssapiErrtok.Decode(b));
        RoundTrip(new UserauthGssapiMic([4, 4]), "42 00000002 0404", b => UserauthGssapiMic.Decode(b));
        Assert.Equal(
            Hex.Bytes("00000001 aa 32 00000001 75 00000001 73 0000000f 6773736170692d776974682d6d6963"),
            UserauthGssapiMic.DataToSign([0xaa], "u", "s"));
    }

    [Fact]
    public void KeyboardInteractive()
    {
        RoundTrip(
            new UserauthInfoRequest("", "", [new Prompt("Password: ", false)]),
            "3c 00000000 00000000 00000000 00000001 0000000a 50617373776f72643a20 00",
            b => UserauthInfoRequest.Decode(b));
        var response = RoundTrip(
            new UserauthInfoResponse(["secret"]),
            "3d 00000001 00000006 736563726574",
            b => UserauthInfoResponse.Decode(b));
        Assert.DoesNotContain("secret", response.ToString());
        Assert.Throws<WireFormatException>(() => UserauthInfoResponse.Decode([61, 0xff, 0xff, 0xff, 0xff]));
    }

    /// <summary>Text for people may be Latin-1: a banner must not end the connection.</summary>
    [Fact]
    public void ABannerThatIsNotUtf8()
    {
        var banner = Assert.IsType<UserauthBanner>(Message.Decode(Hex.Bytes("35 00000004 636166e9 00000000")));
        Assert.Equal("caf\ufffd", banner.Text);
    }

    [Fact]
    public void GlobalRequests()
    {
        RoundTrip(
            new GlobalRequest(true, new GlobalRequestKind.TcpipForward("0.0.0.0", 8080)),
            "50 0000000d 74637069702d666f7277617264 01 00000007 302e302e302e30 00001f90");
        RoundTrip(new GlobalRequest(false, new GlobalRequestKind.CancelTcpipForward("", 1)));
        RoundTrip(new GlobalRequest(true, new GlobalRequestKind.StreamlocalForward("/tmp/s")));
        RoundTrip(new GlobalRequest(true, new GlobalRequestKind.CancelStreamlocalForward("/tmp/s")));
        var keepalive = RoundTrip(new GlobalRequest(true, new GlobalRequestKind.Other("keepalive@openssh.com", [])));
        Assert.False(keepalive.Request.IsMalformed);

        Assert.Equal(40000u, RequestSuccess.WithBoundPort(40000).ReadBoundPort());
        Assert.Equal(Hex.Bytes("51 00009c40"), RequestSuccess.WithBoundPort(40000).ToArray());
        Assert.Equal([0x51], Message.Decode([0x51]).ToArray());
    }

    [Fact]
    public void OpenChannels()
    {
        RoundTrip(
            new ChannelOpen(new ChannelType.Session(), 0, 0x200000, 0x8000),
            "5a 00000007 73657373696f6e 00000000 00200000 00008000");
        RoundTrip(
            new ChannelOpen(new ChannelType.DirectTcpip("db", 5432, "127.0.0.1", 50000), 3, 1, 2),
            "5a 0000000c 6469726563742d7463706970 00000003 00000001 00000002 "
            + "00000002 6462 00001538 00000009 3132372e302e302e31 0000c350");
        foreach (var type in (ChannelType[])
        [
            new ChannelType.ForwardedTcpip("0.0.0.0", 80, "10.0.0.1", 1234),
            new ChannelType.X11("::1", 6000),
            new ChannelType.Other("auth-agent@openssh.com", []),
        ])
        {
            RoundTrip(new ChannelOpen(type, 1, 2, 3));
        }

        // Shorter ones decode too: the reserved fields are skipped, whatever they hold.
        foreach (var type in (ChannelType[])
        [
            new ChannelType.DirectStreamlocal("/var/run/docker.sock"),
            new ChannelType.ForwardedStreamlocal("/tmp/s"),
        ])
        {
            var open = Assert.IsType<ChannelOpen>(Message.Decode(new ChannelOpen(type, 1, 2, 3).ToArray()));
            Assert.Equal(new ChannelOpen(type, 1, 2, 3), open);
        }
    }

    [Fact]
    public void ChannelMessages()
    {
        RoundTrip(new ChannelOpenConfirmation(0, 7, 0x200000, 0x8000, []), "5b 00000000 00000007 00200000 00008000");
        RoundTrip(
            new ChannelOpenFailure(0, ChannelOpenFailureReason.ConnectFailed, "refused"),
            "5c 00000000 00000002 00000007 72656675736564 00000000");
        RoundTrip(new ChannelWindowAdjust(1, 0x1000), "5d 00000001 00001000");
        RoundTrip(new ChannelEof(2), "60 00000002");
        RoundTrip(new ChannelClose(2), "61 00000002");
        RoundTrip(new ChannelSuccess(2), "63 00000002");
        RoundTrip(new ChannelFailure(2), "64 00000002");

        var data = Assert.IsType<ChannelData>(Message.Decode(Hex.Bytes("5e 00000001 00000003 6c730a")));
        Assert.Equal(1u, data.RecipientChannel);
        Assert.Equal("ls\n"u8.ToArray(), data.Data.ToArray());
        Assert.Equal(Hex.Bytes("5e 00000001 00000003 6c730a"), data.ToArray());
        var error = Assert.IsType<ChannelExtendedData>(
            Message.Decode(Hex.Bytes("5f 00000001 00000001 00000003 657272")));
        Assert.Equal(ChannelExtendedData.Stderr, error.DataTypeCode);
        Assert.Equal("err"u8.ToArray(), error.Data.ToArray());
        Assert.Equal(Hex.Bytes("5f 00000001 00000001 00000003 657272"), error.ToArray());
    }

    [Fact]
    public void ChannelRequests()
    {
        RoundTrip(
            new ChannelRequest(0, true, new ChannelRequestKind.Exec("uname -a")),
            "62 00000000 00000004 65786563 01 00000008 756e616d65202d61");
        RoundTrip(
            new ChannelRequest(
                0,
                true,
                new ChannelRequestKind.Pty(
                    "xterm",
                    80,
                    24,
                    0,
                    0,
                    new TerminalModes([(TerminalMode.Echo, 1), (TerminalMode.InputSpeed, 38400)]))),
            "62 00000000 00000007 7074792d726571 01 00000005 787465726d 00000050 00000018 00000000 00000000"
            + "0000000b 35 00000001 80 00009600 00");
        RoundTrip(
            new ChannelRequest(0, false, new ChannelRequestKind.ExitStatus(2)),
            "62 00000000 0000000b 657869742d737461747573 00 00000002");
        foreach (var kind in (ChannelRequestKind[])
        [
            new ChannelRequestKind.X11(false, "MIT-MAGIC-COOKIE-1", "00ff", 0),
            new ChannelRequestKind.Env("LANG", "C.UTF-8"),
            new ChannelRequestKind.Shell(),
            new ChannelRequestKind.Subsystem("sftp"),
            new ChannelRequestKind.WindowChange(120, 40),
            new ChannelRequestKind.XonXoff(true),
            new ChannelRequestKind.Signal("INT"),
            new ChannelRequestKind.ExitSignal("KILL", false, ""),
            new ChannelRequestKind.Other(ChannelRequestKind.AuthAgentName, []),
        ])
        {
            Assert.False(RoundTrip(new ChannelRequest(0, false, kind)).Request.IsMalformed);
        }
    }

    /// <summary>
    /// Rust round 3: a command that is not UTF-8 failed the whole message, and with it the connection. It is a malformed
    /// request, to refuse; the same goes for channel types and global requests.
    /// </summary>
    [Fact]
    public void MalformedKnownRequestsAreKeptApart()
    {
        var exec = Hex.Bytes("62 00000005 00000004 65786563 01 00000004 636166e9");
        var request = Assert.IsType<ChannelRequest>(Message.Decode(exec));
        Assert.Equal((5u, true), (request.RecipientChannel, request.WantReply));
        Assert.Equal("exec", request.Request.Name);
        Assert.True(request.Request.IsMalformed);
        Assert.Equal(exec, request.ToArray());

        // Trailing bytes are as wrong as missing ones.
        var shell = Assert.IsType<ChannelRequest>(Message.Decode(Hex.Bytes("62 00000005 00000005 7368656c6c 01 00")));
        Assert.True(shell.Request.IsMalformed);

        var open = Assert.IsType<ChannelOpen>(
            Message.Decode(Hex.Bytes("5a 00000003 783131 00000001 00000002 00000003 ff")));
        Assert.True(open.Type.IsMalformed);
        Assert.Equal(1u, open.SenderChannel);

        var name = Convert.ToHexString("streamlocal-forward@openssh.com"u8);
        var global = Assert.IsType<GlobalRequest>(Message.Decode(Hex.Bytes($"50 0000001f {name} 01 00000001 ff")));
        Assert.True(global.Request.IsMalformed);

        Assert.False(new ChannelRequestKind.Other("keepalive@openssh.com", [0xe9]).IsMalformed);
        Assert.False(new ChannelType.Other("x@y", [1]).IsMalformed);
    }

    [Fact]
    public void TerminalModesParsing()
    {
        Assert.Empty(TerminalModes.Parse([]).Modes);

        // An undefined opcode stops the parsing, whatever follows.
        Assert.Equal([(TerminalMode.Echo, 1u)], TerminalModes.Parse(Hex.Bytes("35 00000001 a0 ffff")).Modes);
        Assert.Throws<WireFormatException>(() => TerminalModes.Parse(Hex.Bytes("35 0000")));
    }

    /// <summary>Random and altered messages decode or fail with the documented exception, and nothing else.</summary>
    [Fact]
    public void HostileMessagesFailCleanly()
    {
        var random = new Random(1);
        var samples = new List<byte[]>
        {
            new KexInit { KexAlgorithms = ["a", "b"] }.ToArray(),
            new ExtInfo([new Extension("a", [1, 2])]).ToArray(),
            Request(new AuthMethod.GssapiWithMic([[1], [2]])).ToArray(),
            Request(new AuthMethod.PublicKey("a", [1], [2])).ToArray(),
            new UserauthInfoRequest("n", "i", [new Prompt("p", true)]).ToArray(),
            new UserauthInfoResponse(["r"]).ToArray(),
            new ChannelOpen(new ChannelType.DirectTcpip("h", 1, "o", 2), 1, 2, 3).ToArray(),
            new ChannelRequest(1, true, new ChannelRequestKind.Pty("x", 1, 2, 3, 4, new([(1, 2)]))).ToArray(),
            new GlobalRequest(true, new GlobalRequestKind.TcpipForward("a", 1)).ToArray(),
        };
        Decoder[] decoders =
        [
            Message.Decode, KexDhReply.Decode, KexEcdhReply.Decode, UserauthInfoRequest.Decode,
            UserauthInfoResponse.Decode, UserauthGssapiError.Decode,
        ];
        for (var i = 0; i < 100_000; i++)
        {
            var bytes = (byte[])samples[i % samples.Count].Clone();
            for (var change = random.Next(4); change >= 0; change--)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            foreach (var decoder in decoders)
            {
                try
                {
                    var message = decoder(bytes.AsSpan(0, random.Next(bytes.Length + 1)));
                    decoder(message.ToArray());
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    private static UserauthRequest Request(AuthMethod method) => new("u", ServiceName.Connection, method);
}
