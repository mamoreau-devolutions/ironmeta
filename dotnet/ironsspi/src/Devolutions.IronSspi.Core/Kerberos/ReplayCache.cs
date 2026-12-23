using System.Buffers.Binary;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The authenticators that were accepted, each of which is good only once (RFC 4120 3.2.3). They are forgotten once
/// their time is too far off to be accepted again.
/// </summary>
/// <remarks>
/// An authenticator is known by the end of its MAC. Nobody can alter it without the session key, so the same
/// authenticator is found whatever has changed around it, such as the name of the service, which nothing protects.
/// </remarks>
internal sealed class ReplayCache
{
    /// <summary>The bytes of the shortest MAC.</summary>
    private const int TagLength = 12;

    private readonly HashSet<UInt128> _tags = [];
    private readonly PriorityQueue<UInt128, long> _byTime = new();
    private TimeSpan _maxSkew;

    /// <summary>That of all servers of the process, as several may have the same key.</summary>
    internal static ReplayCache Shared { get; } = new();

    internal int Count
    {
        get
        {
            lock (_tags)
            {
                return _tags.Count;
            }
        }
    }

    /// <summary>Remembers an authenticator, unless it is known or its time is too far off.</summary>
    /// <param name="cipher">The authenticator, encrypted, which its key has decrypted.</param>
    /// <param name="time">The time in it.</param>
    /// <param name="maxSkew">How far that time may be off.</param>
    /// <param name="clock">What tells the time.</param>
    /// <exception cref="Devolutions.IronMeta.Security.SecurityContextException">
    /// It is known, or too far off.
    /// </exception>
    internal void Add(ReadOnlySpan<byte> cipher, DateTimeOffset time, TimeSpan maxSkew, TimeProvider clock)
    {
        Span<byte> padded = stackalloc byte[16];
        padded.Clear();
        cipher[^TagLength..].CopyTo(padded);
        var tag = BinaryPrimitives.ReadUInt128BigEndian(padded);
        lock (_tags)
        {
            // In the lock: who waited for it may have been overtaken by one that has forgotten this authenticator
            // since.
            var now = clock.GetUtcNow();
            if ((now - time).Duration() > maxSkew)
            {
                throw SspiError.OfKerberos(KerberosErrorCode.TimeSkew);
            }

            _maxSkew = maxSkew > _maxSkew ? maxSkew : _maxSkew;
            while (_byTime.TryPeek(out var oldest, out var ticks) && now.UtcTicks - ticks > _maxSkew.Ticks)
            {
                _ = _byTime.Dequeue();
                _ = _tags.Remove(oldest);
            }

            if (!_tags.Add(tag))
            {
                throw SspiError.InvalidToken("the client's Kerberos token was already used");
            }

            _byTime.Enqueue(tag, time.UtcTicks);
        }
    }
}
