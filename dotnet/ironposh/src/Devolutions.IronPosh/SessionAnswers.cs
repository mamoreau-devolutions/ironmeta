using System.Buffers.Binary;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// Tells a transport when the client waits for an answer of the session itself: see
/// <see cref="IPsrpTransport.ExpectsSessionData"/>. Whoever only passes messages on does not know otherwise.
/// </summary>
internal sealed class SessionAnswers(IPsrpTransport shell)
{
    private readonly object _gate = new();
    private readonly MessageTypes _sent = new(), _received = new();
    private int _expected;

    /// <summary>Whether something was not understood: an answer may come at any time then.</summary>
    private bool _isLost;

    /// <summary>The client sends this to the session. Called before it is passed on, in order.</summary>
    public void Sending(ReadOnlyMemory<byte> block) => Count(_sent, block, type => type switch
    {
        PsrpMessageType.InitRunspacePool or PsrpMessageType.PublicKey or PsrpMessageType.SetMaxRunspaces
            or PsrpMessageType.SetMinRunspaces or PsrpMessageType.GetAvailableRunspaces
            or PsrpMessageType.ResetRunspaceState => 1,
        _ => 0,
    });

    /// <summary>The session sent this.</summary>
    public void Received(ReadOnlyMemory<byte> block) => Count(_received, block, type => type switch
    {
        PsrpMessageType.RunspacePoolState or PsrpMessageType.EncryptedSessionKey
            or PsrpMessageType.RunspaceAvailability => -1,
        _ => 0,
    });

    private void Count(MessageTypes messages, ReadOnlyMemory<byte> block, Func<PsrpMessageType, int> change)
    {
        lock (_gate)
        {
            if (_isLost)
            {
                return;
            }

            if (messages.Add(block.Span) is { } types)
            {
                foreach (var type in types)
                {
                    _expected = Math.Max(0, _expected + change(type));
                }
            }
            else
            {
                // Whom it is for refuses it, or knows better.
                _isLost = true;
            }

            shell.ExpectsSessionData = _isLost || _expected > 0;
        }
    }

    /// <summary>
    /// Finds the types of messages that are complete. It keeps nothing else of them: whom they are for has them as well.
    /// </summary>
    private sealed class MessageTypes
    {
        /// <summary>As many messages as may be incomplete at once, as for a <see cref="Defragmenter"/>.</summary>
        private const int MaxPending = 64;

        /// <summary>Where the type is in a message.</summary>
        private const int TypeOffset = 4;

        private readonly Dictionary<long, PsrpMessageType> _pending = [];

        /// <returns>Null when it is not known what is in the block.</returns>
        public List<PsrpMessageType>? Add(ReadOnlySpan<byte> block)
        {
            var result = new List<PsrpMessageType>();
            while (!block.IsEmpty)
            {
                if (block.Length < Fragmenter.HeaderSize)
                {
                    return null;
                }

                var id = BinaryPrimitives.ReadInt64BigEndian(block);
                var (isStart, isEnd) = ((block[16] & 1) != 0, (block[16] & 2) != 0);
                var length = BinaryPrimitives.ReadUInt32BigEndian(block[17..]);
                block = block[Fragmenter.HeaderSize..];
                if (length > block.Length)
                {
                    return null;
                }

                if (isStart)
                {
                    if (length < TypeOffset + 4 || _pending.Count == MaxPending
                        || !_pending.TryAdd(id, (PsrpMessageType)BinaryPrimitives.ReadUInt32LittleEndian(block[TypeOffset..])))
                    {
                        return null;
                    }
                }

                block = block[(int)length..];
                if (isEnd)
                {
                    if (!_pending.Remove(id, out var type))
                    {
                        return null;
                    }

                    result.Add(type);
                }
            }

            return result;
        }
    }
}
