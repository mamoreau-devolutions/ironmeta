using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>A KDC in memory, on this machine, for the clients of others.</summary>
/// <remarks>
/// It is UDP, as TCP to 127.0.0.1 may stall for seconds on Windows, where datagrams go through: sspi-rs gives up after
/// five seconds, and goes on with NTLM. TCP is only for those who take nothing else, where it does not stall.
/// </remarks>
internal sealed class KdcListener : IAsyncDisposable
{
    private const string Variable = $"SSPI_KDC_URL_{TestKdc.Realm}";

    // For the variable, which the whole process has.
    private static readonly SemaphoreSlim s_variable = new(1);

    private readonly Func<ReadOnlyMemory<byte>, byte[]> _answer;
    private readonly Socket _datagrams = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    private readonly List<Task> _serving = [];
    private TcpListener? _connections;
    private bool _hasVariable;
    private volatile bool _isStopping;

    internal KdcListener(Func<ReadOnlyMemory<byte>, byte[]> answer)
    {
        _answer = answer;
        _datagrams.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Url = new Uri($"udp://{_datagrams.LocalEndPoint}");
        Start(ServeDatagrams);
    }

    internal KdcListener(TestKdc kdc)
        : this(message => kdc.Answer(TestKdc.Realm, true, message))
    {
    }

    internal Uri Url { get; }

    /// <summary>
    /// The URL for the shared library, which takes no <c>udp://</c>. On Windows it is null: sspi-rs finds the KDC in its
    /// variable, until this is disposed of. Elsewhere .NET keeps variables to itself, so that it is one of TCP.
    /// </summary>
    internal Uri? GetSharedUrl()
    {
        if (!OperatingSystem.IsWindows())
        {
            if (_connections is null)
            {
                _connections = new TcpListener(IPAddress.Loopback, 0);
                _connections.Start();
                Start(ServeConnections);
            }

            return new Uri($"tcp://{_connections.LocalEndpoint}");
        }

        if (!_hasVariable)
        {
            Assert.True(s_variable.Wait(TimeSpan.FromSeconds(60)), "another test keeps the variable");
            _hasVariable = true;
            Environment.SetEnvironmentVariable(Variable, Url.OriginalString);
        }

        return null;
    }

    /// <summary>Throws what went wrong in the KDC.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_hasVariable)
        {
            Environment.SetEnvironmentVariable(Variable, null);
            s_variable.Release();
        }

        _isStopping = true;
        _datagrams.Dispose();
        _connections?.Stop();
        await Task.WhenAll(_serving).WaitAsync(TimeSpan.FromSeconds(60));
    }

    // Not on the threads of the pool, which may all be busy for longer than the client waits.
    private void Start(Action serve) =>
        _serving.Add(Task.Factory.StartNew(
            () =>
            {
                try
                {
                    serve();
                }
                catch (Exception e) when (_isStopping && e is (SocketException or InvalidOperationException))
                {
                    // It was closed, or even before it listened again.
                }
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default));

    private void ServeDatagrams()
    {
        var buffer = new byte[ushort.MaxValue];
        while (true)
        {
            EndPoint client = new IPEndPoint(IPAddress.Any, 0);
            int length;
            try
            {
                length = _datagrams.ReceiveFrom(buffer, ref client);
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
            {
                // Windows tells that a client did not wait for its answer.
                continue;
            }

            _datagrams.SendTo(_answer(buffer[..length]), client);
        }
    }

    private void ServeConnections()
    {
        while (true)
        {
            using var client = _connections!.AcceptTcpClient();
            try
            {
                using var stream = client.GetStream();
                var length = new byte[sizeof(int)];
                stream.ReadExactly(length);
                var request = new byte[BinaryPrimitives.ReadInt32BigEndian(length)];
                stream.ReadExactly(request);
                var reply = _answer(request);
                BinaryPrimitives.WriteInt32BigEndian(length, reply.Length);
                stream.Write([.. length, .. reply]);
            }
            catch (IOException)
            {
                // The client left.
            }
        }
    }
}
