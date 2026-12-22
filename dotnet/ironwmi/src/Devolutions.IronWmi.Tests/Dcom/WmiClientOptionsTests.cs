using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

public class WmiClientOptionsTests
{
    private static readonly WmiClientOptions Valid = new()
    {
        ServerName = "testserver",
        Host = "127.0.0.1",
        Credential = new NetworkCredential("alice", "s3cret!", "TEST"),
    };

    private sealed class Connector(Func<string, int, ValueTask<ConnectedStream>> connect) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) => connect(host, port);
    }

    [Fact]
    public void Defaults()
    {
        Assert.Equal(AuthLevel.PacketPrivacy, Valid.AuthenticationLevel);
        Assert.Equal("root\\cimv2", Valid.Namespace);
        Assert.Equal((30, 60), (Valid.ConnectTimeout.TotalSeconds, Valid.RequestTimeout.TotalSeconds));
    }

    [Fact]
    public async Task InvalidOptions()
    {
        WmiClientOptions[] invalid =
        [
            Valid with { ServerName = "" },
            Valid with { Namespace = "" },
            Valid with { BatchSize = 0 },
            Valid with { RequestTimeout = TimeSpan.Zero },
            Valid with { ConnectTimeout = TimeSpan.FromDays(100) },
            Valid with { AuthenticationLevel = 0 },

            // The current user is never what a missing credential means.
            Valid with { Credential = null },
            Valid with { Credential = new NetworkCredential("", "s3cret!") },
            Valid with { UseCurrentUser = true },
        ];
        foreach (var options in invalid)
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(() => WmiClient.ConnectAsync(options));
        }
    }

    [Fact]
    public void SecretsAreNotShown()
    {
        var text = (Valid with { KdcUrl = new Uri("https://gateway/jet/KdcProxy/token") }).ToString();
        Assert.Contains("testserver", text);
        Assert.DoesNotContain("s3cret!", text);
        Assert.DoesNotContain("token", text);
    }

    /// <summary>A connector gives the credential with the stream, or the connection fails.</summary>
    [Fact]
    public async Task ConnectorWithoutCredential()
    {
        var stream = new MemoryStream();
        (string, int)? dialed = null;
        var options = Valid with
        {
            Credential = null,
            Connector = new Connector((host, port) =>
            {
                dialed = (host, port);
                return new(new ConnectedStream(stream));
            }),
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() => WmiClient.ConnectAsync(options));
        Assert.Equal(("127.0.0.1", 135), dialed);
        Assert.False(stream.CanRead);
    }

    [Fact]
    public async Task Unreachable()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        await Assert.ThrowsAnyAsync<SocketException>(() => WmiClient.ConnectAsync(Valid with { ResolverPort = port }));
    }

    [Fact]
    public async Task ConnectTimeout()
    {
        // It accepts connections and does not answer.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var options = Valid with
        {
            ResolverPort = ((IPEndPoint)listener.LocalEndpoint).Port,
            ConnectTimeout = TimeSpan.FromMilliseconds(300),
        };
        await Assert.ThrowsAsync<TimeoutException>(() => WmiClient.ConnectAsync(options));
        using var source = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => WmiClient.ConnectAsync(options with { ConnectTimeout = TimeSpan.FromSeconds(30) }, source.Token));
    }
}
