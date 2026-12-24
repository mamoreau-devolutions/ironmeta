using System.Diagnostics;
using System.Text;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius.Proxy;

/// <summary>
/// The handler of a proxy, for a <see cref="RadiusListener"/>. It ends the protection of its clients and makes a new one to
/// the server.
/// </summary>
/// <remarks>
/// Each side has a shared secret of its own, and neither learns the other's. The proxy reads the password of a request, checks
/// the request with a filter, and sends a new one with its own random numbers. <c>Proxy-State</c> stays here, so nothing that a
/// client chooses gets into the place that the attack of CVE-2024-3596 needs. The keys in an answer are hidden again with the
/// client's secret.
/// </remarks>
/// <param name="client">The way to the servers. The caller disposes it.</param>
/// <param name="filter">Null forwards everything as it is.</param>
public sealed class RadiusProxy(RadiusClient client, IRadiusFilter? filter = null) : IRadiusHandler
{
    /// <summary>Logins that wait for the user's answer.</summary>
    private const int MaxLogins = 10_000;

    private static readonly TimeSpan s_loginTime = TimeSpan.FromMinutes(10);

    /// <summary>By <c>State</c>, which server asked: only that one knows it.</summary>
    private readonly Dictionary<RadiusAttribute, int> _logins = [];

    private readonly Queue<(long Time, RadiusAttribute State)> _order = new();

    /// <summary>Gets a line for each request, with the name of the user.</summary>
    public Action<string>? Log { get; init; }

    public async Task<RadiusResponse?> HandleAsync(
        RadiusPeer peer,
        RadiusRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(request);
        var user = request.Attributes.Find(AttributeKind.UserName);
        var (verdict, message) = filter?.OnRequest(peer, request) ?? (RadiusVerdict.Forward, null);
        if (verdict == RadiusVerdict.Reject && request.Code == RadiusCode.AccessRequest)
        {
            Log?.Invoke($"{peer.Name}: RADIUS login refused by the proxy, {user}");
            var refusal = new RadiusResponse(RadiusCode.AccessReject);
            refusal.Attributes.AddRange(Encoding.UTF8.GetBytes(message ?? "")
                .Chunk(253)
                .Select(part => new RadiusAttribute(AttributeKind.ReplyMessage, part)));
            return refusal;
        }

        if (verdict != RadiusVerdict.Forward)
        {
            Log?.Invoke($"{peer.Name}: {request.Code.GetName()} dropped by the proxy, {user}");
            return null;
        }

        int server;
        RadiusResponse response;
        try
        {
            (server, response) = await client.ForwardAsync(request, ServerOf(request), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RadiusNoAnswerException e)
        {
            Log?.Invoke($"{peer.Name}: {request.Code.GetName()}, {user}: {e.Message}");
            return null;
        }

        Log?.Invoke($"{peer.Name}: {request.Code.GetName()}, {user}: {response.Code.GetName()}");
        filter?.OnResponse(peer, request, response);
        if (response is { Code: RadiusCode.AccessChallenge, State: { } state })
        {
            Remember(state, server);
        }

        return response;
    }

    private int? ServerOf(RadiusRequest request)
    {
        if (request.Attributes.Find(AttributeKind.State) is not { } state)
        {
            return null;
        }

        lock (_logins)
        {
            return _logins.TryGetValue(state, out var server) ? server : null;
        }
    }

    private void Remember(RadiusAttribute state, int server)
    {
        lock (_logins)
        {
            while (_order.TryPeek(out var first)
                && (Stopwatch.GetElapsedTime(first.Time) >= s_loginTime || _order.Count >= MaxLogins))
            {
                _order.Dequeue();
                _logins.Remove(first.State);
            }

            if (_logins.TryAdd(state, server))
            {
                _order.Enqueue((Stopwatch.GetTimestamp(), state));
            }
            else
            {
                _logins[state] = server;
            }
        }
    }
}
