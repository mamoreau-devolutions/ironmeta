using Devolutions.IronMeta.Security;

namespace Devolutions.IronPosh;

/// <summary>
/// The writing end of a pipe of this process. Windows refuses to write to one, although it is open, when the thread
/// impersonates a user whom it may only identify.
/// </summary>
internal sealed class ProcessUserStream(Stream inner) : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count)
    {
        using var process = ProcessUser.Enter();
        inner.Write(buffer, offset, count);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        new(ProcessUser.RunAsync(() => inner.WriteAsync(buffer, cancellationToken).AsTask()));

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush()
    {
        using var process = ProcessUser.Enter();
        inner.Flush();
    }

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        ProcessUser.RunAsync(() => inner.FlushAsync(cancellationToken));

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            using var process = ProcessUser.Enter();
            inner.Dispose();
        }

        base.Dispose(disposing);
    }
}
