using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// An open file, or a named pipe, as a .NET stream. It has no buffer: each read or write is at least one request, so
/// callers with small ones put a <see cref="BufferedStream"/> in front. Only asynchronous reads and writes are
/// supported.
/// </summary>
public sealed class SmbFileStream : Stream
{
    private readonly FileAccess _access;
    private readonly bool _canSeek;
    private long _position;
    private long _length;
    private bool _disposed;

    internal SmbFileStream(SmbFile file, FileAccess access, bool canSeek)
    {
        File = file;
        _access = access;
        _canSeek = canSeek;
        _length = (long)Math.Min(file.OpenMetadata.Length, long.MaxValue);
    }

    /// <summary>The open file.</summary>
    public SmbFile File { get; }

    public override bool CanRead => !_disposed && (_access & FileAccess.Read) != 0;

    public override bool CanWrite => !_disposed && (_access & FileAccess.Write) != 0;

    public override bool CanSeek => !_disposed && _canSeek;

    /// <summary>
    /// The length when the file was opened, and what this stream did to it since. Others may have changed it:
    /// <see cref="SmbFile.GetMetadataAsync"/> asks the server.
    /// </summary>
    public override long Length
    {
        get
        {
            ThrowIfNotSeekable();
            return _length;
        }
    }

    public override long Position
    {
        get
        {
            ThrowIfNotSeekable();
            return _position;
        }

        set
        {
            ThrowIfNotSeekable();
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfNot(FileAccess.Read);
        int read;
        try
        {
            read = await File.ReadAsync(Offset, buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (SmbStatusException e) when (!_canSeek && e.Status is NtStatus.PipeBroken
            or NtStatus.PipeDisconnected
            or NtStatus.PipeClosing)
        {
            // The other end of the pipe closed it.
            return 0;
        }

        Advance(read);
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfNot(FileAccess.Write);
        if (buffer.IsEmpty)
        {
            return;
        }

        await File.WriteAsync(Offset, buffer, cancellationToken).ConfigureAwait(false);
        Advance(buffer.Length);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Copies the rest of the file, with several requests in flight.</summary>
    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ThrowIfNot(FileAccess.Read);
        if (!_canSeek)
        {
            await base.CopyToAsync(destination, bufferSize, cancellationToken).ConfigureAwait(false);
            return;
        }

        var start = _position;
        await File.CopyToAsync(
            destination, (ulong)start, new Progress(this, start), cancellationToken).ConfigureAwait(false);
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        var start = origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => Position,
            SeekOrigin.End => Length,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };
        var position = checked(start + offset);
        if (position < 0)
        {
            throw new IOException("cannot seek before the beginning of the file");
        }

        Position = position;
        return position;
    }

    /// <summary>Truncates or extends the file.</summary>
    public async Task SetLengthAsync(long value, CancellationToken cancellationToken = default)
    {
        ThrowIfNotSeekable();
        ThrowIfNot(FileAccess.Write);
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        await File.SetLengthAsync((ulong)value, cancellationToken).ConfigureAwait(false);
        _length = value;
        _position = Math.Min(_position, value);
    }

    /// <summary>
    /// Does nothing: what was written is on the server. <see cref="FlushAsync"/> also makes it reach the disk.
    /// </summary>
    public override void Flush()
    {
    }

    /// <summary>Makes the server write its cached data to stable storage.</summary>
    public override Task FlushAsync(CancellationToken cancellationToken) =>
        CanWrite && _canSeek ? File.FlushAsync(cancellationToken) : Task.CompletedTask;

    /// <summary>Not supported: use <see cref="SetLengthAsync"/>.</summary>
    public override void SetLength(long value) => throw Synchronous();

    /// <summary>Not supported: use <see cref="ReadAsync(Memory{byte}, CancellationToken)"/>.</summary>
    public override int Read(byte[] buffer, int offset, int count) => throw Synchronous();

    /// <summary>Not supported: use <see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)"/>.</summary>
    public override void Write(byte[] buffer, int offset, int count) => throw Synchronous();

    /// <summary>Closes the file, and fails when the server could not.</summary>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        _disposed = true;
        await File.CloseAsync(cancellationToken).ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    public override async ValueTask DisposeAsync()
    {
        _disposed = true;
        await File.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    /// <summary>Closes the file in the background: <see cref="DisposeAsync"/> waits for it.</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _ = File.DisposeAsync().AsTask().Observed();
        }

        base.Dispose(disposing);
    }

    private static NotSupportedException Synchronous() =>
        new("an SMB file only has asynchronous operations");

    /// <summary>Reads and writes of a pipe have no offset.</summary>
    private ulong Offset => _canSeek ? (ulong)_position : 0;

    private void Advance(int count)
    {
        if (_canSeek)
        {
            _position += count;
            _length = Math.Max(_length, _position);
        }
    }

    private void ThrowIfNotSeekable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_canSeek)
        {
            throw new NotSupportedException("a named pipe has no position");
        }
    }

    private void ThrowIfNot(FileAccess access)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if ((_access & access) == 0)
        {
            throw new NotSupportedException($"the file is not open for {access}");
        }
    }

    /// <summary>Follows a copy, for the position to be right even when it fails.</summary>
    private sealed class Progress(SmbFileStream stream, long start) : IProgress<long>
    {
        public void Report(long value)
        {
            stream._position = start + value;
            stream._length = Math.Max(stream._length, stream._position);
        }
    }
}
