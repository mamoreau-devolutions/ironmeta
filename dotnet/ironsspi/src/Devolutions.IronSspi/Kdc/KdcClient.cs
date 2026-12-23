using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kdc;

/// <summary>Finds the KDCs of each realm, and goes from one that does not answer to the next.</summary>
/// <remarks>
/// The one that answers for a realm is kept, since the others may not know yet what it has just done. Any reply is an
/// answer, a refusal too.
/// </remarks>
/// <param name="url">
/// The only KDC, or KDC proxy, of the user's own realm; null to find it as for the other realms.
/// </param>
internal sealed class KdcClient(Uri? url, IKdcLocator locator, IKdcTransport transport) : IKdcClient
{
    private readonly Route _home = new();
    private readonly Dictionary<string, Route> _others = new(WindowsCapitals.NameComparer);

    public string GetRealm(string domain) => locator.GetRealm(domain);

    public async ValueTask<ReadOnlyMemory<byte>> SendAsync(
        string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        var route = isHome ? _home : GetOther(realm);
        var tried = new HashSet<Uri>();
        Exception? failure = null;
        if (route.Current is { } current)
        {
            if (await TryAsync(current).ConfigureAwait(false) is { } reply)
            {
                return reply;
            }

            route.Current = null;
        }

        if (isHome && url is not null)
        {
            return tried.Count == 0 && await TryAsync(url).ConfigureAwait(false) is { } reply ? reply : throw Fail();
        }

        if (await TryNextAsync().ConfigureAwait(false) is { } first)
        {
            return first;
        }

        // Once, whatever the answer: it is not to keep the client busy for ever.
        foreach (var found in await locator.FindAsync(realm, cancellationToken).ConfigureAwait(false))
        {
            route.Next.Enqueue(found);
        }

        return await TryNextAsync().ConfigureAwait(false) ?? throw Fail();

        async ValueTask<ReadOnlyMemory<byte>?> TryNextAsync()
        {
            while (route.Next.TryDequeue(out var next))
            {
                if (!tried.Contains(next) && await TryAsync(next).ConfigureAwait(false) is { } reply)
                {
                    return reply;
                }
            }

            return null;
        }

        async ValueTask<ReadOnlyMemory<byte>?> TryAsync(Uri kdc)
        {
            _ = tried.Add(kdc);
            try
            {
                var reply = await transport.SendAsync(kdc, realm, message, cancellationToken).ConfigureAwait(false);
                route.Current = kdc;
                return reply;
            }
            catch (KdcUnreachableException e)
            {
                failure = e.InnerException ?? e;
                return null;
            }
        }

        SecurityContextException Fail() => tried.Count == 0
            ? SspiError.NoAuthority("no KDC was found for the realm of the user or of the server")
            : SspiError.NoAuthority("no KDC of the realm of the user or of the server answered", failure);
    }

    public void Dispose() => transport.Dispose();

    private Route GetOther(string realm)
    {
        if (!_others.TryGetValue(realm, out var route))
        {
            route = new Route();
            _others.Add(realm, route);
        }

        return route;
    }

    private sealed class Route
    {
        /// <summary>The KDC that answered last.</summary>
        internal Uri? Current { get; set; }

        /// <summary>Those that were not tried yet.</summary>
        internal Queue<Uri> Next { get; } = [];
    }
}

/// <summary>Finds what the machine and the network tell about realms.</summary>
internal interface IKdcLocator
{
    string GetRealm(string domain);

    /// <summary>The KDCs of the realm, in the order to try them.</summary>
    ValueTask<IReadOnlyList<Uri>> FindAsync(string realm, CancellationToken cancellationToken);
}

/// <summary>One exchange with one KDC.</summary>
internal interface IKdcTransport : IDisposable
{
    /// <exception cref="KdcUnreachableException">There is no reply.</exception>
    ValueTask<ReadOnlyMemory<byte>> SendAsync(
        Uri kdc, string realm, ReadOnlyMemory<byte> message, CancellationToken cancellationToken);
}

/// <summary>A KDC does not answer, so that another one is to be tried.</summary>
internal sealed class KdcUnreachableException(string message, Exception? innerException = null)
    : Exception(message, innerException);
