using System.Net;
using System.Net.Sockets;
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheLastDataGetsToAServerThatAnswers(bool isProxy) => OverSocketsAsync(async (near, far) =>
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
        return received;
    });

    [Fact]
    public Task TheLastDataGetsToAClientThatAnswers() => OverSocketsAsync(async (near, far) =>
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

        await proxy.Ended.WaitAsync(ClientFixture.Limit);
        return received;
    });

    /// <summary>Again when the machine itself drops a connection, which some do now and then.</summary>
    private static async Task OverSocketsAsync(Func<Stream, Stream, Task<int>> run)
    {
        var received = 0;
        for (var attempt = 0; attempt < 4 && received != Length; attempt++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var near = new TcpClient();
            await near.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            var far = await listener.AcceptTcpClientAsync();
            try
            {
                received = await run(near.GetStream(), far.GetStream());
            }
            catch (Exception e) when (e is IOException or SshException)
            {
            }
        }

        Assert.Equal(Length, received);
    }
}
