using System.Collections.Concurrent;
using System.Diagnostics.Tracing;
using System.Net;
using System.Net.Sockets;

namespace Devolutions.IronSspi.Tests.Kdc;

/// <summary>
/// Tells the connections that Windows loses on its way to itself, as it does now and then, from those that the library
/// does not make or lets hang.
/// </summary>
/// <remarks>
/// .NET tells of each connection that is started, and of each peer that a socket of UDP is given. One that was, and that
/// the test never got, was lost. So was one that the system gives up on, as it only does when the other end, here its
/// own, does not take what is sent. Only then is there another try: not when the test got all of them, when there was
/// none, or when the library waits for too long.
/// </remarks>
internal sealed class LoopbackConnections : EventListener
{
    private const int MaxAttempts = 4;

    // Before the instance: the base class calls back while that is made.
    private static readonly ConcurrentDictionary<string, int> s_started = new();

    private static readonly LoopbackConnections s_instance = new();

    private LoopbackConnections()
    {
    }

    /// <summary>Runs all of <paramref name="run"/> again if a connection to the port was lost, whatever came of it.</summary>
    /// <param name="port">Where the test listens on 127.0.0.1.</param>
    /// <param name="countReceived">How many connections, and first datagrams, the test got so far.</param>
    internal static async Task RepeatIfLostAsync(int port, Func<int> countReceived, Func<Task> run)
    {
        _ = s_instance;

        // HttpClient has sockets for both families.
        var addresses = new[] { IPAddress.Loopback, IPAddress.Loopback.MapToIPv6() }
            .Select(address => new IPEndPoint(address, port).Serialize().ToString()).ToArray();
        for (var attempt = 1; ; attempt++)
        {
            var lost = CountLost();
            try
            {
                await run();
                if (attempt == MaxAttempts || CountLost() <= lost)
                {
                    return;
                }
            }
            catch (Exception e) when (attempt < MaxAttempts && !IsGivenUp(e))
            {
                // The listener may be about to take it.
                await Task.Delay(100);
                if (CountLost() <= lost)
                {
                    throw;
                }
            }
            catch (Exception) when (attempt < MaxAttempts)
            {
                // The system gave the connection up.
            }
        }

        int CountLost() =>
            addresses.Sum(static address => s_started.GetValueOrDefault(address)) - countReceived();
    }

    private static bool IsGivenUp(Exception? error) =>
        error is SocketException { SocketErrorCode: SocketError.TimedOut } || (error is not null && IsGivenUp(error.InnerException));

    protected override void OnEventSourceCreated(EventSource eventSource)
    {
        if (eventSource.Name == "System.Net.Sockets")
        {
            EnableEvents(eventSource, EventLevel.Informational);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs eventData)
    {
        if (eventData.EventName == "ConnectStart" && eventData.Payload?[0] is string address)
        {
            _ = s_started.AddOrUpdate(address, 1, static (_, count) => count + 1);
        }
    }
}
