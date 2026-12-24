using System.Diagnostics;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>Holds what is written until a flush, which takes a while.</summary>
internal sealed class BufferedDuplex(Stream inner) : StubbornStream(inner)
{
    private readonly MemoryStream _held = new();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _held.Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(1, cancellationToken);
        var held = _held.ToArray();
        _held.SetLength(0);
        await base.WriteAsync(held, cancellationToken);
    }
}

/// <summary>A stream that takes no notice of a cancellation, as that of Devolutions Gateway.</summary>
internal class StubbornStream(Stream inner) : Stream
{
    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.ReadAsync(buffer, CancellationToken.None);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.WriteAsync(buffer, CancellationToken.None);

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        inner.Dispose();
        base.Dispose(disposing);
    }
}

/// <summary>Writes, and reports a failure a while later once the peer <paramref name="isGone"/>, as a socket does.</summary>
internal sealed class LateFailureStream(Stream inner, Func<bool> isGone) : StubbornStream(inner)
{
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await base.WriteAsync(buffer, cancellationToken);
        await Task.Delay(100, cancellationToken);
        if (isGone())
        {
            throw new IOException("the peer is gone");
        }
    }
}

/// <summary>Reads little at a time, and not at once.</summary>
internal sealed class SlowReads(Stream inner) : StubbornStream(inner)
{
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Task.Delay(10, cancellationToken);
        return await base.ReadAsync(buffer[..Math.Min(buffer.Length, 8192)], cancellationToken);
    }
}

/// <summary>
/// Goes on for a while before it closes, though the peer said that nothing more comes, and says how that <see cref="Ended"/>: well,
/// unless the peer closed the connection without waiting.
/// </summary>
internal sealed class LastWords(Stream inner) : StubbornStream(inner)
{
    private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task Ended => _ended.Task;

    public override async ValueTask DisposeAsync()
    {
        try
        {
            for (var i = 0; i < 20; i++)
            {
                await WriteAsync(new byte[1000]);
                await Task.Delay(20);
            }

            _ended.TrySetResult();
        }
        catch (Exception e)
        {
            _ended.TrySetException(e);
        }

        await base.DisposeAsync();
    }
}

/// <summary>Reports the end of what the peer sent.</summary>
internal sealed class EndReport(Stream inner, TaskCompletionSource end) : StubbornStream(inner)
{
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var count = await base.ReadAsync(buffer, cancellationToken);
        if (count == 0)
        {
            end.TrySetResult();
        }

        return count;
    }
}

/// <summary>
/// Reads freely at first, and then nothing until <paramref name="end"/>, after which each read takes <paramref name="time"/> of
/// <paramref name="clock"/>.
/// </summary>
internal sealed class SlowReadsAfter(Stream inner, Task end, ManualClock clock, TimeSpan time) : StubbornStream(inner)
{
    private const int Free = 60_000;
    private int _length;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_length >= Free)
        {
            await end;
            // Whoever measures the time has begun to.
            await clock.WaitForTimerAsync();
            await clock.AdvanceSlowlyAsync(time);
        }

        var count = await base.ReadAsync(buffer, cancellationToken);
        _length += count;
        return count;
    }
}

/// <summary>A slow link: it takes a little, then nothing for a while of <paramref name="clock"/>.</summary>
internal sealed class SlowWrites(Stream inner, ManualClock clock, int milliseconds = 20) : StubbornStream(inner)
{
    private volatile Task _start = Task.CompletedTask;

    /// <summary>Nothing goes out before this.</summary>
    public Task Start
    {
        get => _start;
        set => _start = value;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Start;
        for (; buffer.Length > 0; buffer = buffer[Math.Min(buffer.Length, 4096)..])
        {
            await base.WriteAsync(buffer[..Math.Min(buffer.Length, 4096)], cancellationToken);
            await clock.AdvanceSlowlyAsync(TimeSpan.FromMilliseconds(milliseconds));
            await Task.Yield();
        }
    }
}

/// <summary>Counts the reads, and drops what the peer sends once it <see cref="IsCut"/>, as if the peer did not answer any more.</summary>
internal sealed class CutStream(Stream inner) : StubbornStream(inner)
{
    private int _reads;
    private int _writes;
    private volatile bool _isCut;

    public bool IsCut
    {
        get => _isCut;
        set => _isCut = value;
    }

    /// <summary>Has the keepalive timer of <paramref name="clock"/> run, again and again, each time until there is an answer.</summary>
    public async Task KeepAliveAsync(ManualClock clock, int count)
    {
        for (var i = 0; i < count; i++)
        {
            // Whoever reads again is done with the last answer.
            var (before, written) = (Volatile.Read(ref _reads), Volatile.Read(ref _writes));
            await clock.AdvanceToNextAsync();
            var time = Stopwatch.StartNew();
            var step = Stopwatch.StartNew();
            while (Volatile.Read(ref _reads) == before)
            {
                Assert.True(time.Elapsed < ClientFixture.Limit, "no answer to a keepalive");
                if (step.Elapsed > TimeSpan.FromSeconds(1) && Volatile.Read(ref _writes) == written)
                {
                    // It asked nothing, as its last write was not over yet, and waits for the next time.
                    await clock.AdvanceToNextAsync();
                    step.Restart();
                }

                await Task.Delay(1);
            }
        }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _reads);
        int count;
        do
        {
            count = await base.ReadAsync(buffer, cancellationToken);
        }
        while (count != 0 && IsCut);

        return count;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _writes);
        return base.WriteAsync(buffer, cancellationToken);
    }
}
