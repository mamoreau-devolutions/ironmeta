using System.Diagnostics.CodeAnalysis;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>Turns received bytes into messages, through the SASL security layer once there is one.</summary>
internal sealed class Framer
{
    public const int MaxMessageLength = RelayOptions.DefaultMaxMessageLength;

    private const int ReadSize = 32 * 1024;

    /// <summary>Received bytes the security layer has not unwrapped yet.</summary>
    private readonly ReceiveBuffer _raw = new();

    /// <summary>LDAP bytes not decoded yet.</summary>
    private readonly ReceiveBuffer _plain = new();

    private SaslLayer? _layer;

    public bool IsEmpty => _raw.IsEmpty && _plain.IsEmpty;

    private ReceiveBuffer Incoming => _layer is null ? _plain : _raw;

    /// <summary>Where the next bytes from the transport go. Call <see cref="Advance"/> after.</summary>
    public Memory<byte> GetMemory() => Incoming.GetMemory(ReadSize);

    public void Advance(int count) => Incoming.Advance(count);

    /// <summary>
    /// Replaces the security layer after a bind. The bytes received and not decoded yet came after the bind response:
    /// they belong to the new layer. Taken as clear LDAP, they would let anyone on the network put a message, or the
    /// start of one, before what the layer decrypts.
    /// </summary>
    public void ReplaceLayer(SaslLayer? layer)
    {
        var leftover = Incoming.TakeAll();
        _layer = layer;
        Incoming.Append(leftover);
    }

    /// <summary>Decodes the next message, if it is complete.</summary>
    public bool TryRead([NotNullWhen(true)] out LdapMessage? message, out int length)
    {
        while (true)
        {
            if (LdapMessage.TryGetLength(_plain.Span, out var size))
            {
                if (size > MaxMessageLength)
                {
                    throw new LdapProtocolException($"message of {size} bytes");
                }

                if (_plain.Count >= size)
                {
                    length = (int)size;
                    message = LdapMessage.Decode(_plain.Span[..length]);
                    _plain.Consume(length);
                    return true;
                }
            }

            // More LDAP bytes are needed: unwrap the next SASL buffer, if it is complete.
            if (_layer is null || !_layer.TryGetLength(_raw.Span, out var wrapped) || _raw.Count < wrapped)
            {
                (message, length) = (null, 0);
                return false;
            }

            _plain.Append(_layer.Unwrap(_raw.Span[..wrapped]));
            _raw.Consume(wrapped);
        }
    }
}
