using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

public class KdcProxyTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ForwardsToTheKdc(bool isHttps)
    {
        using var stop = new CancellationTokenSource();
        using var kdc = new TcpListener(IPAddress.Loopback, 0);
        kdc.Start();
        var serving = ServeKdcAsync();
        using var certificates = new Certificates();
        var proxy = new KdcProxy(
            "127.0.0.1",
            ((IPEndPoint)kdc.LocalEndpoint).Port,
            isHttps ? certificates.IssueServer() : null);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var listening = proxy.ListenAsync(listener, stop.Token);
        using var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
        using var http = new HttpClient(handler) { Timeout = ScriptedServer.Patience };
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var url = new Uri($"{(isHttps ? "https" : "http")}://127.0.0.1:{port}/KdcProxy");

        using var response = await http.PostAsync(
            url,
            new ByteArrayContent(KdcProxy.Encode([0, 0, 0, 4, .. "ping"u8])));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([0, 0, 0, 4, .. "pong"u8], KdcProxy.Decode(await response.Content.ReadAsByteArrayAsync()));
        Assert.Equal(1, proxy.Requests);

        // Not a KDC-PROXY-MESSAGE; then the KDC is gone.
        using var bad = await http.PostAsync(url, new ByteArrayContent([4, 1, (byte)'x']));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        await serving;
        kdc.Stop();
        using var gone = await http.PostAsync(url, new ByteArrayContent(KdcProxy.Encode([0, 0, 0, 0])));
        Assert.Equal(HttpStatusCode.BadGateway, gone.StatusCode);
        Assert.Equal(1, proxy.Requests);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listening);

        async Task ServeKdcAsync()
        {
            using var client = await kdc.AcceptTcpClientAsync();
            var request = new byte[8];
            await client.GetStream().ReadExactlyAsync(request);
            Assert.Equal([0, 0, 0, 4, .. "ping"u8], request);
            await client.GetStream().WriteAsync((byte[])[0, 0, 0, 4, .. "pong"u8]);
        }
    }

    /// <summary>The domain and flags that a client may add are accepted.</summary>
    [Fact]
    public void OptionalFields()
    {
        var message = Convert.FromHexString("3014A006040400000000A1051B03464F4FA203020100");
        Assert.Equal(new byte[4], KdcProxy.Decode(message));
    }

    [Theory]
    [InlineData("18446744073709551615")]
    [InlineData("2147483647")]
    [InlineData("-1")]
    [InlineData("99999999999999999999999")]
    public async Task HugeContentLength(string length)
    {
        var request = $"POST /KdcProxy HTTP/1.1\r\nContent-Length: {length}\r\n\r\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(request));
        await Assert.ThrowsAsync<InvalidDataException>(() => KdcProxy.ReadRequestAsync(stream, default));
    }
}
