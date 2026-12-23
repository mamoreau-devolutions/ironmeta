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

/// <summary>A slow link: it takes a little, then nothing for a while.</summary>
internal sealed class SlowWrites(Stream inner) : StubbornStream(inner)
{
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        for (; buffer.Length > 0; buffer = buffer[Math.Min(buffer.Length, 4096)..])
        {
            await base.WriteAsync(buffer[..Math.Min(buffer.Length, 4096)], cancellationToken);
            await Task.Delay(20, cancellationToken);
        }
    }
}
