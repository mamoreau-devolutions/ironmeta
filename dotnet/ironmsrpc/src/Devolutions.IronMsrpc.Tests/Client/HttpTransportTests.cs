using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.Connector;

namespace Devolutions.IronMsrpc.Tests.Client;

public class HttpTransportTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task TheSenderWaitsForRoom()
    {
        var cookie = Guid.NewGuid();
        var window = new SendWindow(cookie, 100);
        await window.ReserveAsync(60, default);
        await window.ReserveAsync(40, default);

        // Full: the next PDU waits for an acknowledgment, and that of another channel changes nothing.
        var waiting = window.ReserveAsync(30, default).AsTask();
        Assert.True(window.Acknowledge(RtsPdu.Acknowledge(new(100, 100, Guid.NewGuid()))));
        await Task.Delay(50);
        Assert.False(waiting.IsCompleted);
        Assert.True(window.Acknowledge(RtsPdu.Acknowledge(new(60, 100, cookie))));
        await waiting.WaitAsync(Limit);

        // 130 sent, 60 acknowledged with a window of 100: 30 left.
        Assert.Equal(30, window.State.Available);

        // A PDU larger than the window goes once nothing is unacknowledged.
        window.Reset(cookie, 10);
        await window.ReserveAsync(50, default);
        Assert.Equal((-40, 50u), window.State);
        Assert.False(window.Acknowledge(new RtsPdu(RtsFlags.Ping)));
    }

    [Fact]
    public async Task AClosedWindowFailsItsSenders()
    {
        var window = new SendWindow(Guid.NewGuid(), 100);
        await window.ReserveAsync(100, default);
        var waiting = window.ReserveAsync(30, default).AsTask();
        await Task.Delay(50);
        Assert.False(waiting.IsCompleted);
        window.Close();
        await Assert.ThrowsAsync<IOException>(() => waiting.WaitAsync(Limit));
        await Assert.ThrowsAsync<IOException>(() => window.ReserveAsync(1, default).AsTask());
    }

    /// <summary>A peer that never acknowledges only slows the sender down.</summary>
    [Fact]
    public async Task ASenderWithoutAcknowledgmentSendsAnyway()
    {
        var window = new SendWindow(Guid.NewGuid(), 100) { AcknowledgmentTimeout = TimeSpan.FromMilliseconds(50) };
        await window.ReserveAsync(100, default);
        await window.ReserveAsync(30, default).AsTask().WaitAsync(Limit);
        Assert.Equal((70, 130u), window.State);
    }

    [Fact]
    public void TheRecipientAcknowledgesHalfWindows()
    {
        var cookie = Guid.NewGuid();
        var window = new ReceiveWindow(cookie, 100);
        Assert.Null(window.Consume(30));
        Assert.Equal(new RtsCommand.FlowControlAck(60, 100, cookie), window.Consume(30));
        Assert.Null(window.Consume(49));
    }

    [Fact]
    public async Task VirtualConnectionThroughAProxy()
    {
        var connector = new ProxyConnector();
        var options = connector.Options with
        {
            Proxy = new Uri("https://proxy.example.com"),
            Credential = new NetworkCredential("user", "pass"),
            Authentication = HttpProxyAuthentication.Basic,
        };
        var connecting = HttpTransport.ConnectProxyAsync(options);
        var (inProxy, outProxy, outCookie) = await connector.AcceptAsync(async (outHead, inHead) =>
        {
            Assert.Equal("RPC_OUT_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1", outHead.FirstLine);
            Assert.Equal(76, outHead.ContentLength());
            Assert.Equal("Basic dXNlcjpwYXNz", Assert.Single(outHead.Values("authorization")));
            Assert.Equal("proxy.example.com", Assert.Single(outHead.Values("Host")));
            Assert.Equal("RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1", inHead.FirstLine);
            Assert.Equal(0x4000_0000, inHead.ContentLength());
            await Task.CompletedTask;
        });
        await using var transport = await connecting.WaitAsync(Limit);

        // A request on the IN channel, then a ping and data past half of the receive window.
        await transport.SendAsync(DataPdu(24));
        Assert.Equal(DataPdu(24), await ReadAsync(inProxy));
        await outProxy.WriteAsync(new RtsPdu(RtsFlags.Ping).Encode());
        for (var i = 0; i < 40; i++)
        {
            await outProxy.WriteAsync(DataPdu(1000));
            Assert.Equal(DataPdu(1000), await transport.ReceiveAsync());
        }

        var ack = RtsPdu.Decode(await ReadAsync(inProxy));
        Assert.Equal(new RtsCommand.Destination(RtsDestination.OutProxy), ack.Commands[0]);
        Assert.Equal(new RtsCommand.FlowControlAck(33_000, 0x1_0000, outCookie), ack.Commands[1]);
    }

    [Fact]
    public async Task ADisposedClientClosesItsChannels()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options);
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        var transport = await connecting.WaitAsync(Limit);
        await transport.DisposeAsync();
        await transport.DisposeAsync();
        foreach (var channel in new[] { inProxy, outProxy })
        {
            Assert.Equal(0, await channel.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
        }
    }

    /// <summary>
    /// The proxy closes both channels after the last answers. The client could no longer acknowledge them, and lost those that
    /// it had not read yet.
    /// </summary>
    [Fact]
    public async Task TheLastAnswersBeforeTheEnd()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options);
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        for (var i = 0; i < 50; i++)
        {
            await outProxy.WriteAsync(DataPdu(1000));
        }

        await inProxy.DisposeAsync();
        await outProxy.DisposeAsync();
        for (var i = 0; i < 50; i++)
        {
            Assert.Equal(DataPdu(1000), await transport.ReceiveAsync().AsTask().WaitAsync(Limit));
        }

        Assert.Null(await transport.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>Without acknowledgments, a proxy that still has more to send stops: the client does not wait for it for ever.</summary>
    [Fact]
    public async Task AnswersThatCannotBeAcknowledged()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(
            connector.Options with { RecycleTimeout = TimeSpan.FromMilliseconds(200) });
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        await inProxy.DisposeAsync();
        for (var i = 0; i < 40; i++)
        {
            await outProxy.WriteAsync(DataPdu(1000));
            Assert.Equal(DataPdu(1000), await transport.ReceiveAsync().AsTask().WaitAsync(Limit));
        }

        await Assert.ThrowsAnyAsync<IOException>(() => transport.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>The proxy gives up the OUT channel: the reader ends, and a sender does not wait for acknowledgments.</summary>
    [Fact]
    public async Task TheEndOfTheOutChannelFailsSenders()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options);
        var (_, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        await outProxy.DisposeAsync();
        Assert.Null(await transport.ReceiveAsync().AsTask().WaitAsync(Limit));
        await Assert.ThrowsAsync<IOException>(() => transport.SendAsync(DataPdu(24)).AsTask().WaitAsync(Limit));
    }

    /// <summary>IN_R1: the client opens a new IN channel before a PDU that would not fit in the old one.</summary>
    [Fact]
    public async Task TheInChannelIsRecycled()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options with { ChannelLifetime = 128 * 1024 });
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        var receiving = transport.ReceiveAsync().AsTask();
        var sent = 0;
        while (transport.Recycled.In == 0)
        {
            var sending = transport.SendAsync(DataPdu(5000)).AsTask();
            if (sent + 5000 + 4096 > (128 * 1024) - 104)
            {
                var successor = await connector.NextAsync();
                Assert.Equal(128 * 1024, (await HttpHead.ReadAsync(successor, default))!.ContentLength());
                var a1 = RtsPdu.Decode(await ReadAsync(successor));
                var cookie = ((RtsCommand.Cookie)a1.Commands[3]).Value;
                await outProxy.WriteAsync(RtsPdu.InR1A4(1, 0x1_0000, 120_000).Encode());
                await sending.WaitAsync(Limit);
                Assert.Equal(RtsPdu.InR1A5(cookie).Encode(), await ReadAsync(inProxy));
                Assert.Equal(DataPdu(5000), await ReadAsync(successor));
            }
            else
            {
                await sending.WaitAsync(Limit);
                Assert.Equal(DataPdu(5000), await ReadAsync(inProxy));
                sent += 5000;
                await outProxy.WriteAsync(
                    RtsPdu.Acknowledge(new((uint)sent, 0x1_0000, connector.InCookie)).Encode());
            }
        }

        await outProxy.WriteAsync(DataPdu(100));
        Assert.Equal(DataPdu(100), await receiving.WaitAsync(Limit));
    }

    /// <summary>OUT_R1: the proxy asks for a new OUT channel, and closes the old one.</summary>
    [Fact]
    public async Task TheOutChannelIsRecycled()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options);
        var (inProxy, outProxy, outCookie) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        var receiving = transport.ReceiveAsync().AsTask();
        await outProxy.WriteAsync(RtsPdu.OutR1A2().Encode());
        var successor = await connector.NextAsync();
        await HttpHead.ReadAsync(successor, default);
        var a3 = RtsPdu.Decode(await ReadAsync(successor));
        Assert.Equal(outCookie, ((RtsCommand.Cookie)a3.Commands[2]).Value);
        var cookie = ((RtsCommand.Cookie)a3.Commands[3]).Value;
        await outProxy.WriteAsync(RtsPdu.OutR1A6(1, 120_000).Encode());
        Assert.Equal(RtsPdu.OutR1A7(cookie).Encode(), await ReadAsync(inProxy));
        await outProxy.WriteAsync(RtsPdu.OutR1A10().Encode());
        Assert.Equal(RtsPdu.OutR1A10().Encode(), await ReadAsync(successor));
        await successor.WriteAsync("HTTP/1.1 200 Success\r\nContent-Length: 1073741824\r\n\r\n"u8.ToArray());
        await successor.WriteAsync(DataPdu(100));
        Assert.Equal(DataPdu(100), await receiving.WaitAsync(Limit));
        Assert.Equal((0, 1), transport.Recycled);
        Assert.Equal(0, await outProxy.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
    }

    /// <summary>A proxy that stops in the middle of a recycling does not hang the client.</summary>
    [Fact]
    public async Task ARecyclingThatStopsFails()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(
            connector.Options with { RecycleTimeout = TimeSpan.FromMilliseconds(100) });
        var (_, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        await outProxy.WriteAsync(RtsPdu.OutR1A2().Encode());
        await Assert.ThrowsAsync<TimeoutException>(() => transport.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>
    /// The acknowledgments use the IN channel up while nothing is sent, and the proxy does not take its successor: the
    /// receiver, who alone waits, learns it.
    /// </summary>
    [Fact]
    public async Task ARecyclingThatNobodyWaitsForFailsTheReceiver()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(
            connector.Options with { ChannelLifetime = 128 * 1024, RecycleTimeout = TimeSpan.FromMilliseconds(100) });
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);

        // Leaves a little more than the reserve of the IN channel.
        var receiving = transport.ReceiveAsync().AsTask();
        var sent = 0;
        foreach (var length in (int[])[.. Enumerable.Repeat(5000, 25), 1800])
        {
            await transport.SendAsync(DataPdu(length)).AsTask().WaitAsync(Limit);
            await ReadAsync(inProxy);
            sent += length;
            await outProxy.WriteAsync(RtsPdu.Acknowledge(new((uint)sent, 0x1_0000, connector.InCookie)).Encode());
        }

        // Half a window at a time, each acknowledged until the IN channel is used up. Then nothing more comes.
        var successor = connector.NextAsync();
        while (true)
        {
            for (var i = 0; i < 7; i++)
            {
                await outProxy.WriteAsync(DataPdu(5000));
                await receiving.WaitAsync(Limit);
                receiving = transport.ReceiveAsync().AsTask();
            }

            var acknowledgment = ReadAsync(inProxy);
            if (await Task.WhenAny(acknowledgment, successor) == successor)
            {
                break;
            }

            await acknowledgment;
        }

        await successor;
        var failure = await Assert.ThrowsAsync<IOException>(() => receiving.WaitAsync(Limit));
        Assert.IsType<TimeoutException>(failure.InnerException);
        await Assert.ThrowsAsync<IOException>(() => transport.SendAsync(DataPdu(100)).AsTask().WaitAsync(Limit));
    }

    /// <summary>
    /// The acknowledgments use the IN channel up while a sender waits for room in the window of the proxy, which takes nothing
    /// before the client acknowledged the response: the recycling does not wait for the sender.
    /// </summary>
    [Fact]
    public async Task ASenderThatWaitsForRoomLetsTheInChannelRecycle()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options with { ChannelLifetime = 128 * 1024 });
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        await using var transport = await connecting.WaitAsync(Limit);
        var receiving = transport.ReceiveAsync().AsTask();
        for (var i = 1; i <= 25; i++)
        {
            await transport.SendAsync(DataPdu(5000)).AsTask().WaitAsync(Limit);
            await ReadAsync(inProxy);
            if (i == 12)
            {
                await outProxy.WriteAsync(RtsPdu.Acknowledge(new(60_000, 0x1_0000, connector.InCookie)).Encode());
            }
        }

        // The window has room for 536 bytes, and the channel for this PDU and its reserve.
        var sending = transport.SendAsync(DataPdu(1000)).AsTask();
        var successor = connector.NextAsync();
        while (!successor.IsCompleted)
        {
            for (var i = 0; i < 7; i++)
            {
                await outProxy.WriteAsync(DataPdu(5000));
                await receiving.WaitAsync(Limit);
                receiving = transport.ReceiveAsync().AsTask();
            }

            var acknowledgment = ReadAsync(inProxy);
            await await Task.WhenAny(acknowledgment, successor);
        }

        Assert.False(sending.IsCompleted);
        await TakeInSuccessorAsync(await successor, outProxy);
        Assert.True(IsAcknowledgment(await ReadAsync(await successor)));
        Assert.Equal(DataPdu(1000), await ReadAsync(await successor));
        await sending.WaitAsync(Limit);
    }

    /// <summary>
    /// A caller that takes its time with a response stops receiving, also while the IN channel recycles: the answer of the
    /// proxy waits for it, not the other way around.
    /// </summary>
    [Fact]
    public async Task ARecyclingWaitsForACallerThatDoesNotReceive()
    {
        var connector = new ProxyConnector();
        var limit = TimeSpan.FromMilliseconds(200);
        var (transport, inProxy, outProxy) = await NearlyUsedUpAsync(connector, limit);
        await using var _ = transport;

        var successor = connector.NextAsync();
        while (!successor.IsCompleted)
        {
            for (var i = 0; i < 7; i++)
            {
                await outProxy.WriteAsync(DataPdu(5000));
                await transport.ReceiveAsync().AsTask().WaitAsync(Limit);
            }

            var acknowledgment = ReadAsync(inProxy);
            await await Task.WhenAny(acknowledgment, successor);
        }

        await TakeInSuccessorAsync(await successor, outProxy);
        await outProxy.WriteAsync(DataPdu(100));
        await Task.Delay(3 * limit);
        Assert.Equal(DataPdu(100), await transport.ReceiveAsync().AsTask().WaitAsync(Limit));
        Assert.True(IsAcknowledgment(await ReadAsync(await successor)));
        await transport.SendAsync(DataPdu(24)).AsTask().WaitAsync(Limit);
        Assert.Equal(DataPdu(24), await ReadAsync(await successor));
    }

    /// <summary>Nobody will take the answer of the proxy once the transport is disposed of.</summary>
    [Fact]
    public async Task ARecyclingEndsWithTheTransport()
    {
        var connector = new ProxyConnector();
        var limit = TimeSpan.FromMilliseconds(200);
        var (transport, _, _) = await NearlyUsedUpAsync(connector, limit);
        var successor = connector.NextAsync();
        var sending = transport.SendAsync(DataPdu(5000)).AsTask();
        await successor.WaitAsync(Limit);
        await Task.Delay(3 * limit);
        Assert.False(sending.IsCompleted);
        await transport.DisposeAsync();
        await Assert.ThrowsAnyAsync<IOException>(() => sending.WaitAsync(Limit));
    }

    /// <summary>A virtual connection whose IN channel, of 128 KiB, has carried 125,000 bytes, all acknowledged.</summary>
    private static async Task<(HttpTransport Transport, Stream InProxy, Stream OutProxy)> NearlyUsedUpAsync(
        ProxyConnector connector, TimeSpan recycleTimeout)
    {
        var connecting = HttpTransport.ConnectProxyAsync(
            connector.Options with { ChannelLifetime = 128 * 1024, RecycleTimeout = recycleTimeout });
        var (inProxy, outProxy, _) = await connector.AcceptAsync();
        var transport = await connecting.WaitAsync(Limit);
        for (var i = 0; i < 25; i++)
        {
            await transport.SendAsync(DataPdu(5000)).AsTask().WaitAsync(Limit);
            await ReadAsync(inProxy);
            await outProxy.WriteAsync(RtsPdu.Acknowledge(new((uint)(i + 1) * 5000, 0x1_0000, connector.InCookie)).Encode());
            await outProxy.WriteAsync(DataPdu(24));
            await transport.ReceiveAsync().AsTask().WaitAsync(Limit);
        }

        return (transport, inProxy, outProxy);
    }

    [Fact]
    public async Task RefusalsOfTheProxy()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options);
        var outProxy = await connector.NextAsync();
        await outProxy.WriteAsync("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => connecting.WaitAsync(Limit));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, error.StatusCode);

        // It never answers.
        await Assert.ThrowsAsync<TimeoutException>(() => HttpTransport
            .ConnectProxyAsync(connector.Options with { Timeout = TimeSpan.FromMilliseconds(100) }).WaitAsync(Limit));

        // A password in the clear.
        await Assert.ThrowsAsync<InvalidOperationException>(() => HttpTransport.ConnectProxyAsync(connector.Options with
        {
            Credential = new NetworkCredential("user", "pass"),
            Authentication = HttpProxyAuthentication.Basic,
        }).WaitAsync(Limit));

        foreach (var server in new[] { "", "server HTTP/1.1\r\nX: y", "a?b" })
        {
            await Assert.ThrowsAsync<ArgumentException>(
                () => HttpTransport.ConnectProxyAsync(connector.Options with { Server = server }));
        }
    }

    [Theory]
    [InlineData("HTTP/1.1 abc\r\n\r\n")]
    [InlineData("HTTP/1.1\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n")]
    [InlineData("HTTP/1.1 401 No\r\nWWW-Authenticate: NTLM a*b\r\n\r\n")]
    public async Task MalformedHeads(string text)
    {
        await Assert.ThrowsAsync<WireFormatException>(async () =>
        {
            var head = await HttpHead.ReadAsync(new MemoryStream(Encoding.ASCII.GetBytes(text)), default);
            head!.ContentLength();
            head.Challenge("NTLM");
        });
    }

    [Fact]
    public async Task Heads()
    {
        var text = "HTTP/1.1 401 No\r\nWWW-Authenticate: Negotiate\r\nwww-authenticate: ntlm Zm9v\r\n\r\nrest";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var head = (await HttpHead.ReadAsync(stream, default))!;
        Assert.Equal(401, head.Status);
        Assert.Equal("foo"u8.ToArray(), head.Challenge("NTLM")!);
        Assert.Null(head.Challenge("Negotiate"));
        Assert.Equal(4, stream.Length - stream.Position);

        var endless = new MemoryStream(Encoding.ASCII.GetBytes(new string('a', 20_000)));
        await Assert.ThrowsAsync<WireFormatException>(async () => await HttpHead.ReadAsync(endless, default));
    }

    /// <summary>
    /// NTLM over TLS: the tokens go in echo requests, before the request for the channel on the same connection, and the
    /// authentication is bound to the certificate.
    /// </summary>
    [Fact]
    public async Task AuthenticationOverTls()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=proxy.example.com", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Schannel takes no ephemeral key.
        using var certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
        var connector = new ProxyConnector { IsTlsTerminated = false };
        var factory = new Factory();
        var options = connector.Options with
        {
            Proxy = new Uri("https://proxy.example.com"),
            Credential = new NetworkCredential("user", "pass"),
            Authentication = HttpProxyAuthentication.Ntlm,
            Backend = SecurityBackend.System,
            SecurityContextFactory = factory,
            CertificateValidationCallback = (_, presented, _, _) =>
                presented!.GetRawCertData().AsSpan().SequenceEqual(certificate.RawData),
        };
        var connecting = HttpTransport.ConnectProxyAsync(options);
        var channels = new List<Stream>();
        foreach (var method in new[] { "RPC_OUT_DATA", "RPC_IN_DATA" })
        {
            var tls = new TlsStream(await connector.NextAsync());
            await tls.AuthenticateAsServerAsync(certificate).WaitAsync(Limit);
            channels.Add(tls);
            foreach (var (token, answer) in new[] { ("NEGOTIATE", "CHALLENGE"), ("AUTHENTICATE", null) })
            {
                var head = (await HttpHead.ReadAsync(tls, default).AsTask().WaitAsync(Limit))!;
                Assert.StartsWith(method, head.FirstLine, StringComparison.Ordinal);
                Assert.Equal(("NTLM", token), (head.Authorization()!.Value.Scheme, Text(head.Authorization()!.Value.Token)));
                Assert.Equal(4, head.ContentLength());
                await head.SkipBodyAsync(tls, default);
                await tls.WriteAsync(Encoding.ASCII.GetBytes(answer is null
                    ? "HTTP/1.1 200 Success\r\nContent-Length: 20\r\n\r\n12345678901234567890"
                    : $"HTTP/1.1 401 No\r\nWWW-Authenticate: NTLM {Convert.ToBase64String(Encoding.ASCII.GetBytes(answer))}"
                        + "\r\nContent-Length: 3\r\n\r\nno!"));
            }
        }

        await connector.OpenAsync(channels[1], channels[0]);
        await using var transport = await connecting.WaitAsync(Limit);
        byte[] binding = [.. "tls-server-end-point:"u8, .. SHA384.HashData(certificate.RawData)];
        Assert.Equal(2, factory.Options.Count);
        Assert.All(factory.Options, o => Assert.Equal(SecurityBackend.System, o.Backend));
        Assert.All(factory.Options, o => Assert.Equal(("HTTP/proxy.example.com", false), (o.TargetName, o.DceStyle)));
        Assert.All(factory.Options, o => Assert.Equal(binding, o.ChannelBinding!));

        // A certificate that is not trusted.
        connecting = HttpTransport.ConnectProxyAsync(options with { CertificateValidationCallback = null });
        var untrusted = new TlsStream(await connector.NextAsync());
        var accepting = untrusted.AuthenticateAsServerAsync(certificate);
        await Assert.ThrowsAsync<AuthenticationException>(() => connecting.WaitAsync(Limit));
        await untrusted.DisposeAsync();
        await Record.ExceptionAsync(() => accepting.WaitAsync(Limit));

        static string Text(byte[] token) => Encoding.ASCII.GetString(token);
    }

    [Fact]
    public async Task ARefusedAuthentication()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectProxyAsync(connector.Options with
        {
            Credential = new NetworkCredential("user", "pass"),
            SecurityContextFactory = new Factory(),
        });
        var proxy = await connector.NextAsync();
        await proxy.WriteAsync("HTTP/1.1 401 No\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => connecting.WaitAsync(Limit));
        Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
    }

    /// <summary>A proxy that lets the client in before it proved who it is, as one that cannot would.</summary>
    [Fact]
    public async Task AProxyThatDoesNotCompleteTheAuthentication()
    {
        var factory = new Factory();
        var connector = new ProxyConnector();
        var options = connector.Options with
        {
            Credential = new NetworkCredential("user", "pass"),
            SecurityContextFactory = factory,
            KdcCertificateAuthorities = [],
        };
        var connecting = HttpTransport.ConnectProxyAsync(options);
        var proxy = await connector.NextAsync();
        await proxy.WriteAsync("HTTP/1.1 200 Success\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
        await Assert.ThrowsAsync<HttpRequestException>(() => connecting.WaitAsync(Limit));
        Assert.Same(options.KdcCertificateAuthorities, factory.Options[0].KdcCertificateAuthorities);
    }

    [Fact]
    public async Task DirectVirtualConnection()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectDirectAsync("server", 593, connector);
        var (outServer, inServer) = (await connector.NextAsync(), await connector.NextAsync());
        await outServer.WriteAsync("ncacn_http/1.0"u8.ToArray());
        await inServer.WriteAsync("ncacn_http/1.0"u8.ToArray());
        var a2 = RtsPdu.Decode(await ReadAsync(outServer));
        var b2 = RtsPdu.Decode(await ReadAsync(inServer));
        Assert.Equal(a2.Commands[1], b2.Commands[1]);
        await outServer.WriteAsync(new RtsPdu(
            RtsFlags.None,
            new RtsCommand.Version(1),
            new RtsCommand.ReceiveWindowSize(0x1_0000),
            new RtsCommand.ConnectionTimeout(120_000)).Encode());
        await inServer.WriteAsync(new RtsPdu(
            RtsFlags.None, new RtsCommand.ReceiveWindowSize(100), new RtsCommand.Version(1)).Encode());
        await using var transport = await connecting.WaitAsync(Limit);

        // The window of the server is full after the first PDU, until it acknowledges on the IN connection.
        await transport.SendAsync(DataPdu(100));
        var waiting = transport.SendAsync(DataPdu(50)).AsTask();
        Assert.Equal(DataPdu(100), await ReadAsync(inServer));
        await Task.Delay(50);
        Assert.False(waiting.IsCompleted);
        var inCookie = ((RtsCommand.Cookie)b2.Commands[2]).Value;
        await inServer.WriteAsync(RtsPdu.Acknowledge(new(100, 100, inCookie)).Encode());
        await waiting.WaitAsync(Limit);

        await outServer.WriteAsync(DataPdu(40_000));
        Assert.Equal(DataPdu(40_000), await transport.ReceiveAsync());
        var outCookie = ((RtsCommand.Cookie)a2.Commands[2]).Value;
        Assert.Equal(RtsPdu.Acknowledge(new(40_000, 0x1_0000, outCookie)).Encode(), await ReadAsync(outServer));
    }

    [Fact]
    public async Task Version1()
    {
        var connector = new ProxyConnector();
        var connecting = HttpTransport.ConnectV1Async("server", 593, connector);
        var server = await connector.NextAsync();
        await server.WriteAsync("ncacn_http/1.0"u8.ToArray());
        await using var transport = await connecting.WaitAsync(Limit);
        await transport.SendAsync(DataPdu(24));
        Assert.Equal(DataPdu(24), await ReadAsync(server));

        connecting = HttpTransport.ConnectV1Async("server", 593, connector);
        await (await connector.NextAsync()).WriteAsync("HTTP/1.1 400 Bad"u8.ToArray());
        await Assert.ThrowsAsync<WireFormatException>(() => connecting.WaitAsync(Limit));
    }

    private static byte[] DataPdu(int length)
    {
        var pdu = new byte[length];
        new byte[] { 5, 0, 2, 3, 0x10 }.CopyTo(pdu, 0);
        BitConverter.GetBytes((ushort)length).CopyTo(pdu, 8);
        return pdu;
    }

    private static bool IsAcknowledgment(byte[] pdu) =>
        RtsPdu.IsRts(pdu) && RtsPdu.Decode(pdu).Find<RtsCommand.FlowControlAck>() is not null;

    /// <summary>Takes a channel that replaces the IN channel: IN_R1/A1 on it, then IN_R1/A4 on the OUT channel.</summary>
    private static async Task TakeInSuccessorAsync(Stream successor, Stream outProxy)
    {
        await HttpHead.ReadAsync(successor, default).AsTask().WaitAsync(Limit);
        Assert.Equal(RtsFlags.RecycleChannel, RtsPdu.Decode(await ReadAsync(successor)).Flags & RtsFlags.RecycleChannel);
        await outProxy.WriteAsync(RtsPdu.InR1A4(1, 0x1_0000, 120_000).Encode());
    }

    private static async Task<byte[]> ReadAsync(Stream stream) =>
        (await StreamTransport.ReadPduAsync(stream, default).AsTask().WaitAsync(Limit))!;

    /// <summary>Connections in memory to a proxy or a server that the test plays.</summary>
    private sealed class ProxyConnector : IStreamConnector
    {
        private readonly System.Threading.Channels.Channel<Stream> _accepted =
            System.Threading.Channels.Channel.CreateUnbounded<Stream>();

        public HttpProxyOptions Options =>
            new() { Proxy = new Uri("http://proxy.example.com"), Server = "server", Connector = this };

        public bool IsTlsTerminated { get; init; } = true;

        public Guid InCookie { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, server) = DuplexStream.Create();
            _accepted.Writer.TryWrite(server);
            return new(new ConnectedStream(client, IsTlsTerminated));
        }

        public Task<Stream> NextAsync() => _accepted.Reader.ReadAsync().AsTask().WaitAsync(Limit);

        /// <summary>Plays the proxy until the virtual connection is open.</summary>
        public async Task<(Stream In, Stream Out, Guid OutCookie)> AcceptAsync(Func<HttpHead, HttpHead, Task>? check = null)
        {
            var outChannel = await NextAsync();
            var inChannel = await NextAsync();
            return (inChannel, outChannel, await OpenAsync(inChannel, outChannel, check));
        }

        /// <summary>Takes the requests for the channels; returns the cookie of the OUT channel.</summary>
        public async Task<Guid> OpenAsync(Stream inChannel, Stream outChannel, Func<HttpHead, HttpHead, Task>? check = null)
        {
            var outHead = await HttpHead.ReadAsync(outChannel, default);
            var a1 = RtsPdu.Decode(await ReadAsync(outChannel));
            var inHead = await HttpHead.ReadAsync(inChannel, default);
            var b1 = RtsPdu.Decode(await ReadAsync(inChannel));
            Assert.Equal((4, 6), (a1.Commands.Count, b1.Commands.Count));
            if (check is not null)
            {
                await check(outHead!, inHead!);
            }

            InCookie = ((RtsCommand.Cookie)b1.Commands[2]).Value;
            await outChannel.WriteAsync("HTTP/1.1 200 Success\r\nContent-Length: 1073741824\r\n\r\n"u8.ToArray());
            var timeout = new RtsCommand.ConnectionTimeout(120_000);
            await outChannel.WriteAsync(new RtsPdu(RtsFlags.None, timeout).Encode());
            await outChannel.WriteAsync(new RtsPdu(
                RtsFlags.None, new RtsCommand.Version(1), new RtsCommand.ReceiveWindowSize(0x1_0000), timeout).Encode());
            return ((RtsCommand.Cookie)a1.Commands[2]).Value;
        }
    }

    /// <summary>Contexts that exchange three scripted tokens.</summary>
    private sealed class Factory : ISecurityContextFactory
    {
        public List<ClientSecurityOptions> Options { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Options.Add(options);
            return MockSecurityContext.ThreeLeg();
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
