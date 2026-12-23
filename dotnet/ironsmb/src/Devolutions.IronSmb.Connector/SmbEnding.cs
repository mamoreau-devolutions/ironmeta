using System.Diagnostics;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// How long the end of a connection may take (see <see cref="SmbTransport.EndWritingAsync"/>): as long as the peer goes on,
/// so that one that is only slow loses nothing, though not for ever. The times are those of <see cref="LastWrites"/>.
/// </summary>
public sealed class SmbEnding : IDisposable
{
    private readonly CancellationTokenSource _source;
    private readonly object _lock = new();
    private long? _start;
    private bool _isDisposed;

    /// <summary>One that has not begun.</summary>
    /// <param name="cancellationToken">Ends it at once.</param>
    public SmbEnding(CancellationToken cancellationToken = default)
    {
        _source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Token = _source.Token;
    }

    /// <summary>Canceled when the time is over.</summary>
    public CancellationToken Token { get; }

    /// <summary>The connection ends: the time runs from now on.</summary>
    public void Begin()
    {
        lock (_lock)
        {
            _start ??= Stopwatch.GetTimestamp();
        }

        Progress();
    }

    /// <summary>The peer sent something, or took something.</summary>
    public void Progress()
    {
        lock (_lock)
        {
            if (_start is not { } start || _isDisposed)
            {
                return;
            }

            var left = LastWrites.Longest - Stopwatch.GetElapsedTime(start);
            _source.CancelAfter(
                left < LastWrites.Patience ? TimeSpan.FromTicks(Math.Max(left.Ticks, 0)) : LastWrites.Patience);
        }
    }

    /// <summary>Nothing is left to wait for.</summary>
    public Task CancelAsync() => _source.CancelAsync();

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_lock)
        {
            _isDisposed = true;
        }

        _source.Dispose();
    }
}
