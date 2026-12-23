using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// Puts the messages of a client together, for a server. A client can begin a message on each stream of each pipeline and
/// never end it: there is a limit for all of them together.
/// </summary>
internal sealed class IncomingMessages
{
    /// <summary>The largest message of a client. What is sent as input may be large, but a piece of it is not.</summary>
    public const int MaxMessageSize = 64 << 20;

    /// <summary>The most elements and attributes in one.</summary>
    public const int MaxElements = 1_000_000;

    /// <summary>What the incomplete messages of a session may take.</summary>
    private const long MaxIncomplete = 2L * MaxMessageSize;

    private long _incomplete;

    public Stream AddStream() => new(this);

    /// <summary>One stream of a pipeline, or of the session.</summary>
    internal sealed class Stream(IncomingMessages all)
    {
        private readonly Defragmenter _messages = new(MaxMessageSize);
        private bool _isClosed;

        /// <summary>
        /// Takes a block, and returns the messages it completes. A client should not send the blocks of a stream at the same
        /// time, but it can.
        /// </summary>
        /// <exception cref="PsrpException">As of <see cref="Defragmenter.Add"/>, or the client holds too much back.</exception>
        public IReadOnlyList<PsrpMessage> Add(ReadOnlyMemory<byte> block)
        {
            lock (_messages)
            {
                if (_isClosed)
                {
                    return [];
                }

                var before = _messages.PendingSize;
                IReadOnlyList<PsrpMessage> result;
                long incomplete;
                try
                {
                    result = _messages.Add(block);
                }
                finally
                {
                    incomplete = Interlocked.Add(ref all._incomplete, _messages.PendingSize - before);
                }

                return incomplete <= MaxIncomplete
                    ? result
                    : throw new PsrpException($"the incomplete messages are larger than {MaxIncomplete} bytes");
            }
        }

        /// <summary>Nothing more comes: what is incomplete is forgotten.</summary>
        public void Close()
        {
            lock (_messages)
            {
                if (!_isClosed)
                {
                    _isClosed = true;
                    Interlocked.Add(ref all._incomplete, -_messages.PendingSize);
                }
            }
        }
    }
}
