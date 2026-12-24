using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and drops what
/// is still on its way to the other side. So the client and the proxy wait for the peer to close too.
/// </summary>
public class SocketEndingTests
{
    /// <summary>Less than a window, and more than goes out at once.</summary>
    private const int Length = 900_000;

    private static readonly X509Certificate2 s_certificate = CreateCertificate();

    /// <summary>What SSH runs over.</summary>
    public enum Below
    {
        Socket,
        Tls,
        Tls12,

        /// <summary>A mere <see cref="SslStream"/> of the caller, which may not end its writing while it is read.</summary>
        SslStream,
    }

    [Theory]
    [InlineData(false, Below.Socket)]
    [InlineData(true, Below.Socket)]
    [InlineData(false, Below.Tls)]
    [InlineData(true, Below.Tls)]
    [InlineData(false, Below.Tls12)]
    [InlineData(true, Below.Tls12)]
    [InlineData(false, Below.SslStream)]
    [InlineData(true, Below.SslStream)]
    public Task TheLastDataGetsToAServerThatAnswers(bool isProxy, Below below) => OverSocketsAsync(below, async (near, far) =>
    {
        var received = 0;
        var serving = ScriptedServer.ServeAsync(far, async (server, happened) =>
        {
            if (happened is ServerEvent.ChannelData data)
            {
                received += data.Data.Length;
                server.SendData(data.Channel, data.Data.Span[..10]);
                await Task.Delay(5);
            }

            return true;
        });
        var client = isProxy
            ? await SshClient.ConnectAsync(new ProxyFixture { Upstream = () => ProxyFixture.Inject(near) }.Serve(), ProxyFixture.Alice())
            : await SshClient.ConnectAsync(near, ClientFixture.Options());
        var channel = await client.StartAsync("sink");
        await channel.StandardInput.WriteAsync(new byte[Length]);
        await client.DisconnectAsync();
        await serving.WaitAsync(ClientFixture.Limit);
        Assert.False(near is WatchedSslStream { IsShutDown: true });
        return received;
    });

    [Theory]
    [InlineData(Below.Socket)]
    [InlineData(Below.Tls)]
    [InlineData(Below.Tls12)]
    [InlineData(Below.SslStream)]
    public Task TheLastDataGetsToAClientThatAnswers(Below below) => OverSocketsAsync(below, async (far, near) =>
    {
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start((server, happened) =>
            {
                if (happened is ServerEvent.ChannelRequest command)
                {
                    server.SendData(command.Channel, new byte[Length]);
                    return Task.FromResult(false);
                }

                return Task.FromResult(true);
            }).Client),
        };
        _ = proxy.Serve(_ => far);
        await using var client = await SshClient.ConnectAsync(new SlowReads(near), ProxyFixture.Alice());
        var channel = await client.OpenSessionAsync();
        _ = channel.ExecuteAsync("print").ContinueWith(task => task.Exception, TaskScheduler.Default);
        var received = 0;
        var buffer = new byte[8192];
        try
        {
            while (await channel.StandardOutput.ReadAsync(buffer) is var count and not 0)
            {
                received += count;
                await channel.StandardInput.WriteAsync(new byte[10]);
            }
        }
        catch (SshException)
        {
            // The connection is over.
        }

        // A client closes the connection once it is told that nothing more comes, or by itself.
        await client.DisposeAsync();
        await proxy.Ended.WaitAsync(ClientFixture.Limit);
        Assert.False(far is WatchedSslStream { IsShutDown: true });
        return received;
    }, isServer: true);

    /// <summary>
    /// What still comes is read after this side ended its writing. The proxy says nothing in SSH before it closes a connection, so
    /// that a server over a mere <see cref="SslStream"/> is not told.
    /// </summary>
    [Theory]
    [InlineData(false, Below.Socket)]
    [InlineData(true, Below.Socket)]
    [InlineData(false, Below.Tls)]
    [InlineData(true, Below.Tls)]
    [InlineData(false, Below.Tls12)]
    [InlineData(true, Below.Tls12)]
    [InlineData(false, Below.SslStream)]
    public Task AServerThatGoesOnIsWaitedFor(bool isProxy, Below below) => OverSocketsAsync(below, async (near, far) =>
    {
        var server = new LastWords(far);
        _ = ScriptedServer.ServeAsync(server, (_, _) => Task.FromResult(true));
        var client = isProxy
            ? await SshClient.ConnectAsync(new ProxyFixture { Upstream = () => ProxyFixture.Inject(near) }.Serve(), ProxyFixture.Alice())
            : await SshClient.ConnectAsync(near, ClientFixture.Options());
        await client.DisconnectAsync();
        await server.Ended.WaitAsync(ClientFixture.Limit);
        return Length;
    });

    /// <summary>
    /// The first stream is the one under test, which <paramref name="isServer"/> tells the role of in TLS. Again when the machine
    /// itself drops a connection, which some do now and then.
    /// </summary>
    private static async Task OverSocketsAsync(
        Below below, Func<Stream, Stream, Task<int>> run, bool isServer = false)
    {
        var received = 0;
        for (var attempt = 0; attempt < 4 && received != Length; attempt++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var near = new TcpClient();
            await near.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            var far = await listener.AcceptTcpClientAsync().WaitAsync(ClientFixture.Limit);
            try
            {
                var (tested, other) = await SecureAsync(below, near.GetStream(), far.GetStream(), isServer);
                received = await run(tested, other);
            }
            catch (Exception e) when (e is IOException or SshException)
            {
            }
        }

        Assert.Equal(Length, received);
    }

    private static async Task<(Stream Tested, Stream Other)> SecureAsync(
        Below below, Stream near, Stream far, bool isServer)
    {
        if (below == Below.Socket)
        {
            return (near, far);
        }

        SslStream tested = below == Below.SslStream ? new WatchedSslStream(near) : new TlsStream(near);
        SslStream other = new TlsStream(far);
        var (client, server) = isServer ? (other, tested) : (tested, other);
        await Task.WhenAll(
            client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = below == Below.Tls12 ? SslProtocols.Tls12 : SslProtocols.None,
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            }),
            server.AuthenticateAsServerAsync(s_certificate)).WaitAsync(ClientFixture.Limit);
        return (tested, other);
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        using var created = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        // Windows only takes keys that it has a file of, which goes away with the certificate.
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null);
    }

    private sealed class WatchedSslStream(Stream transport) : SslStream(transport)
    {
        public bool IsShutDown { get; private set; }

        public override Task ShutdownAsync()
        {
            IsShutDown = true;
            return base.ShutdownAsync();
        }
    }
}
