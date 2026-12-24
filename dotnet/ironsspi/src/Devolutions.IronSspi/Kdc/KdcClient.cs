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

    public async ValueTask<byte[]> SendAsync(
        string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        var route = isHome ? _home : GetOther(realm);
        var only = isHome ? url : null;
        var tried = new HashSet<Uri>();
        var isLocated = only is not null;
        Exception? failure = null;
        while (true)
        {
            var kdc = route.Current ?? (tried.Count == 0 ? only : null);
            if (kdc is null && !route.Next.TryDequeue(out kdc))
            {
                if (isLocated)
                {
                    throw tried.Count == 0
                        ? SspiError.NoAuthority("no KDC was found for the realm of the user or of the server")
                        : SspiError.NoAuthority("no KDC of the realm of the user or of the server answered", failure);
                }

                // Once, whatever the answer: it is not to keep the client busy for ever.
                isLocated = true;
                foreach (var found in await locator.FindAsync(realm, cancellationToken).ConfigureAwait(false))
                {
                    route.Next.Enqueue(found);
                }

                continue;
            }

            if (!tried.Add(kdc))
            {
                continue;
            }

            try
            {
                var reply = await transport.SendAsync(kdc, realm, message, cancellationToken).ConfigureAwait(false);
                route.Current = kdc;
                return reply;
            }
            catch (KdcUnreachableException e)
            {
                route.Current = null;
                failure = e.InnerException ?? e;
            }
        }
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
    ValueTask<byte[]> SendAsync(
        Uri kdc, string realm, ReadOnlyMemory<byte> message, CancellationToken cancellationToken);
}

/// <summary>A KDC does not answer, so that another one is to be tried.</summary>
internal sealed class KdcUnreachableException(string message, Exception? innerException = null)
    : Exception(message, innerException);
