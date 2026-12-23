using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>A KDC in memory, over TCP on this machine, for the clients of others.</summary>
internal sealed class KdcListener : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stopping = new();
    private readonly Func<ReadOnlyMemory<byte>, ValueTask<ReadOnlyMemory<byte>>> _answer;
    private readonly Task _serving;

    internal KdcListener(Func<ReadOnlyMemory<byte>, ValueTask<ReadOnlyMemory<byte>>> answer)
    {
        _answer = answer;
        _listener.Start();
        _serving = ServeAsync();
    }

    internal KdcListener(TestKdc kdc)
        : this(message => kdc.SendAsync(TestKdc.Realm, true, message, CancellationToken.None))
    {
    }

    internal Uri Url => new($"tcp://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");

    public async ValueTask DisposeAsync()
    {
        await _stopping.CancelAsync();
        _listener.Stop();
        await _serving.WaitAsync(TimeSpan.FromSeconds(60));
        _stopping.Dispose();
    }

    private async Task ServeAsync()
    {
        try
        {
            while (true)
            {
                using var client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                try
                {
                    await AnswerAsync(client.GetStream());
                }
                catch (IOException)
                {
                    // The client left.
                }
            }
        }
        catch (Exception) when (_stopping.IsCancellationRequested)
        {
        }
    }

    private async Task AnswerAsync(NetworkStream stream)
    {
        var length = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(length, _stopping.Token);
        var request = new byte[BinaryPrimitives.ReadInt32BigEndian(length)];
        await stream.ReadExactlyAsync(request, _stopping.Token);
        var reply = await _answer(request);
        BinaryPrimitives.WriteInt32BigEndian(length, reply.Length);
        await stream.WriteAsync((byte[])[.. length, .. reply.Span], _stopping.Token);
    }
}
