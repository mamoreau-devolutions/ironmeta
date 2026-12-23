using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh;

/// <summary>
/// A file open on the server. Disposing of it closes it, without waiting for the answer: <see cref="CloseAsync"/> reports the
/// errors that some servers keep for the end.
/// </summary>
public sealed class SftpClientFile : IDisposable
{
    private readonly SftpClient _client;
    private readonly byte[] _handle;
    private int _isClosed;

    internal SftpClientFile(SftpClient client, byte[] handle) => (_client, _handle) = (client, handle);

    internal byte[] Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isClosed != 0, this);
            return _handle;
        }
    }

    /// <summary>
    /// Reads what is at an offset, at most the length of the buffer; 0 at the end of the file. The server may give less than
    /// there is.
    /// </summary>
    public async Task<int> ReadAsync(long offset, Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var data = await ReadAsync(offset, buffer.Length, cancellationToken).ConfigureAwait(false);
        data.CopyTo(buffer);
        return data.Length;
    }

    /// <summary>Writes at an offset, with several requests for a long buffer.</summary>
    public async Task WriteAsync(long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var position = 0;
        await WriteAllAsync(
            offset,
            () =>
            {
                var chunk = data.Slice(position, Math.Min(SftpClient.WriteLength, data.Length - position)).ToArray();
                position += chunk.Length;
                return ValueTask.FromResult(chunk);
            },
            null,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies the whole file into a stream, with several requests at once.</summary>
    /// <param name="destination">Where the contents go.</param>
    /// <param name="progress">Gets the number of bytes copied so far.</param>
    /// <param name="cancellationToken">Stops the copy; what was written stays.</param>
    public async Task CopyToAsync(
        Stream destination, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var reads = new Queue<(long Offset, Task<byte[]> Data)>();
        var next = 0L;
        try
        {
            while (true)
            {
                while (reads.Count < SftpClient.Pipeline)
                {
                    reads.Enqueue((next, ReadAsync(next, SftpProtocol.DefaultReadLength, stopping.Token)));
                    next += SftpProtocol.DefaultReadLength;
                }

                var (offset, reading) = reads.Dequeue();
                var data = await reading.ConfigureAwait(false);
                for (var got = 0; data.Length != 0;)
                {
                    await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                    got += data.Length;
                    progress?.Report(offset + got);
                    if (got == SftpProtocol.DefaultReadLength)
                    {
                        break;
                    }

                    // The rest of a short answer comes before the next one. At the end of the file, there is none.
                    data = await ReadAsync(offset + got, SftpProtocol.DefaultReadLength - got, cancellationToken)
                        .ConfigureAwait(false);
                }

                if (data.Length == 0)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException e) when (cancellationToken.IsCancellationRequested)
        {
            // The caller knows its own token, not the one of the reads.
            throw new OperationCanceledException(e.Message, e, cancellationToken);
        }
        finally
        {
            // The reads left are past the end, or not needed any more.
            await stopping.CancelAsync().ConfigureAwait(false);
            foreach (var (_, reading) in reads)
            {
                Observe(reading);
            }
        }
    }

    /// <summary>Writes the rest of a stream into the file, with several requests at once.</summary>
    /// <param name="source">Where the contents come from.</param>
    /// <param name="offset">Where they go in the file.</param>
    /// <param name="progress">Gets the number of bytes that the server has.</param>
    /// <param name="cancellationToken">Stops the copy; the file then stays incomplete.</param>
    public Task CopyFromAsync(
        Stream source, long offset = 0, IProgress<long>? progress = null, CancellationToken cancellationToken = default) =>
        WriteAllAsync(
            offset,
            async () =>
            {
                var buffer = new byte[SftpClient.WriteLength];
                var count = await source.ReadAtLeastAsync(buffer, buffer.Length, false, cancellationToken).ConfigureAwait(false);
                return count == buffer.Length ? buffer : buffer[..count];
            },
            progress,
            cancellationToken);

    public Task<SftpAttributes> GetAttributesAsync(CancellationToken cancellationToken = default) =>
        _client.GetAttributesAsync(new SftpRequest.Fstat(Handle), cancellationToken);

    /// <summary>Changes the attributes that are not null; the size cuts the file, or fills it with zeros.</summary>
    public Task SetAttributesAsync(SftpAttributes attributes, CancellationToken cancellationToken = default) =>
        _client.DoAsync(new SftpRequest.Fsetstat(Handle, attributes), cancellationToken);

    /// <summary>Has the server write the file to its disk (<see cref="SftpExtensions.Fsync"/>).</summary>
    public Task FlushAsync(CancellationToken cancellationToken = default) =>
        _client.DoAsync(new SftpExtendedRequest.Fsync(Handle), cancellationToken);

    /// <summary>The space of the file system that holds the file (<see cref="SftpExtensions.Fstatvfs"/>).</summary>
    public async Task<SftpStatVfs> GetStatisticsAsync(CancellationToken cancellationToken = default) => SftpClient.Decode(
        await _client.GetReplyAsync(new SftpExtendedRequest.Fstatvfs(Handle), cancellationToken).ConfigureAwait(false),
        SftpStatVfs.Decode);

    /// <summary>Closes the file, and waits for the answer of the server. Again, it does nothing.</summary>
    /// <param name="cancellationToken">Ends the wait; the file is closed all the same.</param>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _isClosed, 1) != 0)
        {
            return;
        }

        var closing = _client.DoAsync(new SftpRequest.Close(_handle), CancellationToken.None);
        try
        {
            await closing.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Observe(closing);
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            _client.Abandon(_handle);
        }
    }

    /// <summary>One request to read: nothing at the end of the file.</summary>
    private async Task<byte[]> ReadAsync(long offset, int length, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (length == 0)
        {
            return [];
        }

        var request = new SftpRequest.Read(Handle, (ulong)offset, (uint)length);
        return await _client.SendAsync(request, cancellationToken).ConfigureAwait(false) switch
        {
            SftpResponse.Data { Bytes: var data } when data.Length != 0 && data.Length <= length => data,
            SftpResponse.Status { Code: SftpStatus.Eof } => [],
            SftpResponse.Data { Bytes.Length: 0 } => throw SftpClient.Broken("a read gave neither data nor the end of the file"),
            SftpResponse.Data => throw SftpClient.Broken("a read gave more than asked for"),
            var other => throw SftpClient.Unexpected(other),
        };
    }

    /// <summary>Writes chunks until an empty one. After a failure, such as a full disk, the rest is not sent.</summary>
    private async Task WriteAllAsync(
        long offset, Func<ValueTask<byte[]>> read, IProgress<long>? progress, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        var writes = new Queue<(long End, Task Written)>();
        var position = offset;
        try
        {
            while (true)
            {
                var chunk = await read().ConfigureAwait(false);
                if (chunk.Length != 0)
                {
                    var request = new SftpRequest.Write(Handle, (ulong)position, chunk);
                    position = checked(position + chunk.Length);
                    writes.Enqueue((position, _client.DoAsync(request, cancellationToken)));
                }

                while (writes.Count >= (chunk.Length == 0 ? 1 : SftpClient.Pipeline))
                {
                    var (end, written) = writes.Dequeue();
                    await written.ConfigureAwait(false);
                    progress?.Report(end - offset);
                }

                if (chunk.Length == 0)
                {
                    return;
                }
            }
        }
        finally
        {
            foreach (var (_, written) in writes)
            {
                Observe(written);
            }
        }
    }

    /// <summary>For a task that no one waits for: its failure is known already.</summary>
    private static void Observe(Task task) => _ = task.ContinueWith(
        static failed => _ = failed.Exception,
        CancellationToken.None,
        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
        TaskScheduler.Default);
}
