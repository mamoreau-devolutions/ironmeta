using System.Threading.Channels;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>Where the responses to a request go, until they are read.</summary>
internal sealed class Route(int messageId, UnreadLimit unread)
{
    private readonly Channel<(LdapMessage Message, int Size)> _messages =
        Channel.CreateUnbounded<(LdapMessage, int)>();

    private readonly object _gate = new();
    private bool _isDropped;

    public int MessageId { get; } = messageId;

    public void Add(LdapMessage message, int size)
    {
        lock (_gate)
        {
            if (_isDropped)
            {
                return;
            }

            unread.Hold(size);
            if (!_messages.Writer.TryWrite((message, size)))
            {
                unread.Release(size);
            }
        }
    }

    /// <summary>No response follows: reads fail with this error once those received are read.</summary>
    public void Close(Exception error) => _messages.Writer.TryComplete(error);

    /// <summary>Nobody reads the responses any more.</summary>
    public void Drop()
    {
        lock (_gate)
        {
            _isDropped = true;
            _messages.Writer.TryComplete();
            while (_messages.Reader.TryRead(out var received))
            {
                unread.Release(received.Size);
            }
        }
    }

    /// <summary>
    /// Waits for the next response, and gives its encoded size too. Nothing is lost on <see cref="TimeoutException"/> or cancellation.
    /// </summary>
    public async ValueTask<(LdapMessage Message, int Size)> ReadAsync(TimeSpan? timeout, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!_messages.Reader.TryRead(out var received))
        {
            using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (timeout is { } limit)
            {
                source.CancelAfter(limit);
            }

            try
            {
                received = await _messages.Reader.ReadAsync(source.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("the LDAP server did not answer in time");
            }
            catch (ChannelClosedException e) when (e.InnerException is LdapConnectionClosedException closed)
            {
                throw new LdapConnectionClosedException(closed);
            }
            catch (ChannelClosedException e) when (e.InnerException is ArgumentException refused)
            {
                throw new ArgumentException(refused.Message, refused);
            }
            catch (ChannelClosedException e) when (e.InnerException is LdapFormatException unreadable)
            {
                throw new LdapFormatException(unreadable.Message);
            }
            catch (ChannelClosedException)
            {
                throw new InvalidOperationException("the request was given up");
            }
        }

        unread.Release(received.Size);
        return received;
    }
}

/// <summary>Counts the bytes of the responses not read yet (<see cref="LdapClientOptions.MaxUnreadBytes"/>).</summary>
internal sealed class UnreadLimit(long limit)
{
    private readonly object _gate = new();
    private long _bytes;
    private TaskCompletionSource? _freed;

    public void Hold(int size)
    {
        lock (_gate)
        {
            _bytes += size;
        }
    }

    public void Release(int size)
    {
        TaskCompletionSource? freed;
        lock (_gate)
        {
            _bytes -= size;
            if (_bytes >= limit)
            {
                return;
            }

            (freed, _freed) = (_freed, null);
        }

        freed?.SetResult();
    }

    /// <summary>Waits until there is room for more.</summary>
    public async ValueTask WaitAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task freed;
            lock (_gate)
            {
                if (_bytes < limit)
                {
                    return;
                }

                _freed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                freed = _freed.Task;
            }

            await freed.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
