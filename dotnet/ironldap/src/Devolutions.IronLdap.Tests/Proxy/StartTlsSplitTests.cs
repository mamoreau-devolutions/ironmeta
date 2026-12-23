using System.Buffers.Binary;
using System.Net.Security;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>
/// The switch to TLS in the client, the proxy and the server, with the bytes around it cut at every place, and in every
/// order.
/// </summary>
public class StartTlsSplitTests
{
    /// <summary>What the client sends in clear.</summary>
    private static readonly int RequestLength = new LdapMessage(1, ExtendedRequest.StartTls()).Encode().Length;

    /// <summary>Which bytes wait for others.</summary>
    public enum Order
    {
        /// <summary>None.</summary>
        Any,

        /// <summary>The proxy's handshake with the server waits for the first bytes of the client's.</summary>
        ClientFirst,

        /// <summary>The rest of the client's first bytes waits for the end of the proxy's handshake.</summary>
        ServerFirst,
    }

    /// <summary>The proxy forwards StartTLS to the server.</summary>
    [Theory]
    [InlineData(Order.Any)]
    [InlineData(Order.ClientFirst)]
    [InlineData(Order.ServerFirst)]
    public async Task Forwarded(Order order)
    {
        using var certificates = new Certificates();
        await using var pair = new Pair(certificates);
        await pair.CheckEveryCutAsync(order, LdapTlsMode.None, (proxy, client, server) =>
            proxy.RelayAsync(client, new ConnectedStream(server)));
    }

    /// <summary>The proxy answers StartTLS: its own connection to the server uses TLS already.</summary>
    [Fact]
    public async Task Answered()
    {
        using var certificates = new Certificates();
        await using var pair = new Pair(certificates);
        await pair.CheckEveryCutAsync(Order.Any, LdapTlsMode.StartTls, (proxy, client, server) =>
            proxy.RelayAsync(client, new ConnectedStream(server)));
    }

    /// <summary>The proxy ends the client's connection.</summary>
    [Fact]
    public async Task Terminated()
    {
        using var certificates = new Certificates();
        await using var pair = new Pair(certificates);
        await pair.CheckEveryCutAsync(Order.Any, LdapTlsMode.None, (proxy, client, server) =>
            proxy.TerminateAsync(client, new ConnectedStream(server), new Authenticator()));
    }

    /// <summary>The server's answers to StartTLS, and to a request before it, arrive together.</summary>
    [Fact]
    public async Task AnswerBehindAnother()
    {
        using var certificates = new Certificates();
        using var certificate = certificates.Issue("localhost", "localhost");
        var proxy = new LdapProxy(new LdapProxyOptions
        {
            Upstream = Upstream(LdapTlsMode.None),
            Certificate = certificates.IssueServer(),
        });
        var length = int.MaxValue;
        for (var cut = 1; cut <= length + 1; cut++)
        {
            var (client, clientEnd) = Duplex.Create();
            var (serverEnd, server) = Duplex.Create();
            var serving = proxy.RelayAsync(clientEnd, new ConnectedStream(new SplitStream(serverEnd, cut)));
            var (asking, answering) = (new ScriptedServer(client), new ScriptedServer(server));
            await client.WriteAsync((byte[])
            [
                .. asking.Encode(1, ExtendedRequest.WhoAmI()),
                .. asking.Encode(2, ExtendedRequest.StartTls()),
            ]);
            await answering.ReceiveAsync<ExtendedRequest>();
            await answering.ReceiveAsync<ExtendedRequest>();
            byte[] answers =
            [
                .. answering.Encode(1, new ExtendedResponse(LdapResult.Success)),
                .. answering.Encode(2, new ExtendedResponse(LdapResult.Success, ExtendedOids.StartTls)),
            ];
            length = answers.Length;
            await server.WriteAsync(answers);
            var secured = answering.StartTlsAsync(certificate);
            Assert.Equal(1, await asking.ReceiveAsync<ExtendedResponse>());
            Assert.Equal(2, await asking.ReceiveAsync<ExtendedResponse>());
            await using var tls = new SslStream(client);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            }).WaitAsync(ScriptedServer.Patience);
            await secured.WaitAsync(ScriptedServer.Patience);
            await new ScriptedServer(tls).SendAsync(3, ExtendedRequest.WhoAmI());
            Assert.Equal(3, await answering.ReceiveAsync<ExtendedRequest>());
            await tls.DisposeAsync();
            await serving.WaitAsync(ScriptedServer.Patience);
        }
    }

    private static LdapClientOptions Upstream(LdapTlsMode tls) => new()
    {
        ServerName = "localhost",
        Tls = tls,
        TlsOptions = new LdapTlsOptions { TrustServerCertificate = true },
    };

    /// <summary>A server and the certificate of a proxy, for many connections.</summary>
    private sealed class Pair(Certificates certificates) : IAsyncDisposable
    {
        private readonly TestServer _server = TestServer.Start(
            new LdapServerOptions { Certificate = certificates.IssueServer() });

        private readonly SslStreamCertificateContext _certificate = certificates.IssueServer();

        public ValueTask DisposeAsync() => _server.DisposeAsync();

        /// <summary>
        /// Cuts each direction of each connection after every byte; then after its first one only, its second one... to
        /// a little behind the header of the client's first TLS record, and at the end of that record.
        /// </summary>
        public async Task CheckEveryCutAsync(Order order, LdapTlsMode upstream, Func<LdapProxy, Stream, Stream, Task> serve)
        {
            var end = await CheckAsync(order, upstream, serve, null);
            for (var cut = order == Order.Any ? 1 : RequestLength + 1; cut <= end; cut++)
            {
                if (cut <= RequestLength + 12 || cut >= end - 1)
                {
                    await CheckAsync(order, upstream, serve, cut);
                }
            }
        }

        /// <summary>Returns the length of what the client sent up to the end of its first TLS record.</summary>
        private async Task<int> CheckAsync(
            Order order,
            LdapTlsMode upstream,
            Func<LdapProxy, Stream, Stream, Task> serve,
            int? cut)
        {
            var (client, clientEnd) = Duplex.Create();
            var (serverEnd, server) = Duplex.Create();
            var (fromClient, fromProxy) = (new SplitStream(clientEnd, cut), new SplitStream(server, cut));
            switch (order)
            {
                case Order.ClientFirst:
                    (fromProxy.GatedFrom, fromProxy.Gate) = (RequestLength, fromClient.TlsStarted);
                    break;
                case Order.ServerFirst:
                    (fromClient.GatedFrom, fromClient.Gate) = (cut ?? RequestLength + 1, fromProxy.FirstRecordEnded);
                    break;
            }

            var proxy = new LdapProxy(new LdapProxyOptions
            {
                Upstream = Upstream(upstream),
                Certificate = _certificate,
            });
            var answering = _server.Server.ServeAsync(fromProxy);
            var serving = serve(proxy, fromClient, new SplitStream(serverEnd, cut));
            try
            {
                await using (var ldap = await LdapClient.ConnectAsync(
                    new ConnectedStream(new SplitStream(client, cut)),
                    Upstream(LdapTlsMode.StartTls)))
                {
                    Assert.True(ldap.IsTls);
                    await ldap.ReadRootDseAsync().WaitAsync(ScriptedServer.Patience);
                }

                await serving.WaitAsync(ScriptedServer.Patience);
                await answering.WaitAsync(ScriptedServer.Patience);
            }
            catch (Exception e)
            {
                throw new InvalidOperationException($"cut after {cut?.ToString() ?? "every byte"}: {e.Message}", e);
            }

            return fromClient.FirstRecordEnd;
        }
    }

    /// <summary>What it reads never spans a place, or is a byte at a time.</summary>
    private sealed class SplitStream(Stream inner, int? cut) : Stream
    {
        private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The request in clear, and the header of a TLS record.</summary>
        private readonly byte[] _start = new byte[RequestLength + 5];
        private int _position;

        /// <summary>The bytes from <see cref="GatedFrom"/> on arrive once this has ended.</summary>
        public Task Gate { get; set; } = Task.CompletedTask;

        public int GatedFrom { get; set; } = int.MaxValue;

        /// <summary>Done once a byte behind the request was read.</summary>
        public Task TlsStarted => _started.Task;

        /// <summary>Done once a byte behind the first TLS record was read: the peer has seen the answer to it.</summary>
        public Task FirstRecordEnded => _ended.Task;

        /// <summary>Where the first TLS record ends.</summary>
        public int FirstRecordEnd => _position < _start.Length
            ? int.MaxValue
            : _start.Length + BinaryPrimitives.ReadUInt16BigEndian(_start.AsSpan(^2));

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (_position == cut || cut is null)
            {
                // It arrives later.
                await Task.Yield();
            }

            var limit = cut is null ? 1 : _position < cut ? cut.Value - _position : int.MaxValue;
            if (_position >= GatedFrom)
            {
                await Gate.WaitAsync(cancellationToken);
            }
            else
            {
                limit = Math.Min(limit, GatedFrom - _position);
            }

            var count = await inner.ReadAsync(buffer[..Math.Min(limit, buffer.Length)], cancellationToken);
            if (_position < _start.Length)
            {
                buffer.Span[..Math.Min(count, _start.Length - _position)].CopyTo(_start.AsSpan(_position));
            }

            _position += count;
            if (_position > RequestLength)
            {
                _started.TrySetResult();
            }

            if (_position > FirstRecordEnd)
            {
                _ended.TrySetResult();
            }

            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
