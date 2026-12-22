using System.Diagnostics;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronMsrpc.NamedPipes;

/// <summary>
/// <c>ncacn_np</c>: an SMB named pipe, such as <c>lsarpc</c> or <c>srvsvc</c> on the share <c>IPC$</c>.
/// </summary>
public sealed class PipeTransport : IRpcTransport
{
    /// <summary>How long <see cref="OpenAsync"/> waits for a free instance of the pipe, as <c>WaitNamedPipe</c> does.</summary>
    public static readonly TimeSpan InstanceWait = TimeSpan.FromSeconds(10);

    /// <summary>The size of one read: larger than any fragment.</summary>
    private const uint ReadSize = 0x1_0000;

    private readonly SmbFile _pipe;
    private readonly IAsyncDisposable? _owned;
    private ReadOnlyMemory<byte> _received;

    /// <param name="pipe">The pipe, opened to read and write. The transport owns it.</param>
    public PipeTransport(SmbFile pipe)
        : this(pipe, null)
    {
    }

    /// <param name="pipe">The pipe.</param>
    /// <param name="owned">What to dispose of after the pipe: its SMB connection.</param>
    internal PipeTransport(SmbFile pipe, IAsyncDisposable? owned)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        _pipe = pipe;
        _owned = owned;
    }

    /// <summary>
    /// Opens <paramref name="pipe"/>, such as <c>lsarpc</c>, without <c>\PIPE\</c>. While the server has no free instance of
    /// it, because another client is opening it or its service is starting, it tries again for up to
    /// <see cref="InstanceWait"/>.
    /// </summary>
    /// <param name="ipc">A connection to the share <c>IPC$</c>, which stays the caller's.</param>
    /// <param name="pipe">The name of the pipe.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task<PipeTransport> OpenAsync(
        SmbTree ipc, string pipe, CancellationToken cancellationToken = default) =>
        new(await OpenFileAsync(ipc, pipe, cancellationToken).ConfigureAwait(false));

    /// <inheritdoc/>
    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            if (PduHeader.FrameLength(_received.Span) is { } length)
            {
                if (length < PduHeader.Size)
                {
                    throw new WireFormatException($"frag_length {length} is shorter than the header of an RPC PDU");
                }

                if (_received.Length >= length)
                {
                    var pdu = _received[..length].ToArray();
                    _received = _received[length..];
                    return pdu;
                }
            }

            ReadOnlyMemory<byte> more;
            try
            {
                more = await _pipe.ReadBlockAsync(0, ReadSize, cancellationToken).ConfigureAwait(false);
            }
            catch (SmbStatusException e) when (e.Status is NtStatus.PipeBroken or NtStatus.PipeDisconnected
                or NtStatus.PipeClosing)
            {
                more = default;
            }

            if (more.IsEmpty)
            {
                return _received.IsEmpty
                    ? null
                    : throw new EndOfStreamException("the pipe ended in the middle of an RPC PDU");
            }

            _received = _received.IsEmpty ? more : (byte[])[.. _received.Span, .. more.Span];
        }
    }

    /// <inheritdoc/>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default) =>
        await _pipe.WriteAsync(0, pdu, cancellationToken).ConfigureAwait(false);

    /// <inheritdoc/>
    public byte[]? GetSessionKey() => _pipe.Tree.Session.GetApplicationKey();

    public async ValueTask DisposeAsync()
    {
        try
        {
            await _pipe.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            if (_owned is not null)
            {
                await _owned.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    internal static async Task<SmbFile> OpenFileAsync(SmbTree ipc, string pipe, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ipc);
        ArgumentException.ThrowIfNullOrEmpty(pipe);
        var start = Stopwatch.GetTimestamp();
        var delay = TimeSpan.FromMilliseconds(50);
        while (true)
        {
            try
            {
                return await ipc.OpenAsync(pipe, SmbOpenOptions.Pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (SmbStatusException e) when (e.Status == NtStatus.PipeNotAvailable
                && Stopwatch.GetElapsedTime(start) + delay < InstanceWait)
            {
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                delay = delay < TimeSpan.FromMilliseconds(500) ? 2 * delay : TimeSpan.FromSeconds(1);
            }
        }
    }
}
