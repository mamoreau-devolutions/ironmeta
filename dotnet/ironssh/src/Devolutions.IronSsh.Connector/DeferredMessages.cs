namespace Devolutions.IronSsh.Connector;

/// <summary>The messages that wait for the end of a key exchange.</summary>
internal sealed class DeferredMessages
{
    /// <summary>
    /// The most they may take, each with an allowance for its own overhead. A peer that keeps to the protocol gets nowhere
    /// near: the data of the channels waits elsewhere.
    /// </summary>
    private const int MaxSize = 1 << 20;
    private const int Overhead = 64;

    private readonly List<byte[]> _payloads = [];
    private int _size;

    public int Count => _payloads.Count;

    /// <summary>
    /// Fails when there are too many: a peer that goes on asking and never ends the key exchange would fill the memory with the
    /// answers.
    /// </summary>
    public void Add(byte[] payload)
    {
        _size += payload.Length + Overhead;
        if (_size > MaxSize)
        {
            throw SshConnectionException.Protocol("too many messages wait for the key exchange");
        }

        _payloads.Add(payload);
    }

    public byte[][] TakeAll()
    {
        var payloads = _payloads.ToArray();
        _payloads.Clear();
        _size = 0;
        return payloads;
    }
}
