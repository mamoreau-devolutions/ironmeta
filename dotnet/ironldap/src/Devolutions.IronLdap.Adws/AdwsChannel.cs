using System.Buffers;
using System.Xml.Linq;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Adws;

/// <summary>What an <see cref="AdwsChannel"/> received: a record, and the document of a message.</summary>
public readonly record struct AdwsIncoming(FramingRecord Record, XElement? Message);

/// <summary>
/// The protected stream of an authenticated session, on either side, without I/O. What it makes must be sent in order. It
/// owns the security context.
/// </summary>
public sealed class AdwsChannel : IDisposable
{
    /// <summary>The largest message accepted, unless told otherwise.</summary>
    public const int DefaultMaxMessage = 64 << 20;

    /// <summary>The data that one frame protects, which leaves room for what the protection adds.</summary>
    private const int Chunk = 0xF000;

    private readonly ISecurityContext _context;
    private readonly int _maxMessage;

    /// <summary>What came from the network.</summary>
    private readonly ReceiveBuffer _raw = new();

    /// <summary>The records that it held.</summary>
    private readonly ReceiveBuffer _plain = new();
    private readonly BinaryXml.ReceivedStrings _strings = new();

    public AdwsChannel(ISecurityContext context, int maxMessage = DefaultMaxMessage)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!context.IsComplete)
        {
            throw new ArgumentException("the authentication is not complete", nameof(context));
        }

        (_context, _maxMessage) = (context, maxMessage);
    }

    public void Dispose() => _context.Dispose();

    /// <summary>The bytes of a message to send.</summary>
    public byte[] Message(XElement message) => Record(FramingRecordType.SizedEnvelope, BinaryXml.EncodeMessage(message));

    /// <summary>The bytes of a record to send.</summary>
    public byte[] Record(FramingRecordType type, ReadOnlySpan<byte> payload = default)
    {
        var plain = new ArrayBufferWriter<byte>(payload.Length + 10);
        MessageFraming.Write(plain, type, payload);
        var sealedBytes = new ArrayBufferWriter<byte>(plain.WrittenCount + 100);
        for (var rest = plain.WrittenSpan; !rest.IsEmpty; rest = rest[Math.Min(Chunk, rest.Length)..])
        {
            NegotiateFraming.WriteData(sealedBytes, _context.Wrap(rest[..Math.Min(Chunk, rest.Length)]));
        }

        return sealedBytes.WrittenSpan.ToArray();
    }

    /// <summary>Adds bytes that came from the network.</summary>
    public void Receive(ReadOnlySpan<byte> bytes) => _raw.Append(bytes);

    /// <summary>
    /// The next thing that the other side sent; false when more bytes are needed. After an exception, the session is over.
    /// </summary>
    public bool TryRead(out AdwsIncoming incoming)
    {
        while (true)
        {
            if (MessageFraming.TryRead(_plain.Span, _maxMessage, out var record, out var length))
            {
                _plain.Consume(length);
                incoming = record.Type switch
                {
                    FramingRecordType.SizedEnvelope =>
                        new(record, BinaryXml.DecodeMessage(record.Payload, _strings)),
                    FramingRecordType.PreambleEnd or FramingRecordType.PreambleAck or FramingRecordType.End
                        or FramingRecordType.Fault => new(record, null),
                    _ => throw new WireFormatException($"unexpected record {record.Type}"),
                };
                return true;
            }

            if (!NegotiateFraming.TryReadData(_raw.Span, out var data, out length))
            {
                incoming = default;
                return false;
            }

            var plain = _context.Unwrap(data, out var encrypted);
            if (!encrypted)
            {
                throw new WireFormatException("the other side did not encrypt what it sent");
            }

            _raw.Consume(length);
            _plain.Append(plain);
        }
    }
}
