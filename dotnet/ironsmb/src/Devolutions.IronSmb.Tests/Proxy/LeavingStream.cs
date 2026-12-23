using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>What the proxy first sees of a peer that leaves.</summary>
public enum Departure
{
    /// <summary>A read ends.</summary>
    End,

    /// <summary>A read ends in the middle of a frame.</summary>
    Middle,

    /// <summary>A read fails: the connection was reset.</summary>
    Reset,

    /// <summary>A write fails, and reads see nothing.</summary>
    Write,
}

/// <summary>The proxy's end of a connection whose peer leaves when the test says, and how.</summary>
internal sealed class LeavingStream(Stream inner) : TestStream
{
    private readonly CancellationTokenSource _left = new();
    private volatile bool _refusesWrites;
    private Departure _departure;
    private bool _isHeaderRead;

    public void Leave(Departure departure)
    {
        _departure = departure;
        if (departure == Departure.Write)
        {
            _refusesWrites = true;
        }
        else
        {
            _left.Cancel();
        }
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var either = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _left.Token);
        try
        {
            return await inner.ReadAsync(buffer, either.Token);
        }
        catch (OperationCanceledException) when (_left.IsCancellationRequested)
        {
            switch (_departure)
            {
                case Departure.Reset:
                    throw new IOException("the connection was reset");
                case Departure.Middle when !_isHeaderRead:
                    // Of a frame of 100 bytes, which do not come.
                    _isHeaderRead = true;
                    new byte[] { 0, 0, 0, 100 }.CopyTo(buffer);
                    return 4;
                default:
                    return 0;
            }
        }
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        _refusesWrites
            ? ValueTask.FromException(new IOException("the other end is closed"))
            : inner.WriteAsync(buffer, cancellationToken);

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    protected override void Dispose(bool disposing)
    {
        inner.Dispose();
        base.Dispose(disposing);
    }
}
