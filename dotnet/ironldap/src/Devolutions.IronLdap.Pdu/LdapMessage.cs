namespace Devolutions.IronLdap.Pdu;

/// <summary><c>LDAPMessage</c>: the envelope of every request and response (RFC 4511 section 4.1.1).</summary>
/// <param name="MessageId">Chosen by the client, echoed by the server; 0 for unsolicited notifications.</param>
/// <param name="ProtocolOp">The operation.</param>
public sealed record LdapMessage(int MessageId, ProtocolOp ProtocolOp)
{
    private static readonly BerTag ControlsTag = BerTag.Context(0, true);

    public LdapMessage(int messageId, ProtocolOp protocolOp, IReadOnlyList<Control> controls)
        : this(messageId, protocolOp)
    {
        Controls = controls;
    }

    /// <summary><c>controls [0]</c>.</summary>
    public IReadOnlyList<Control> Controls { get; init; } = [];

    /// <summary>Whether this is an unsolicited notification (message ID 0).</summary>
    public bool IsUnsolicited => MessageId == 0;

    public byte[] Encode()
    {
        var writer = new BerWriter();
        Encode(writer);
        return writer.ToArray();
    }

    public void Encode(BerWriter destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        using var message = destination.WriteConstructed(BerTag.Sequence);
        destination.WriteMaxInt(MessageId, "messageID");
        ProtocolOp.Encode(destination);
        if (Controls.Count == 0)
        {
            return;
        }

        using var controls = destination.WriteConstructed(ControlsTag);
        foreach (var control in Controls)
        {
            control.Encode(destination);
        }
    }

    /// <summary>
    /// Decodes the message that <paramref name="bytes"/> hold, all of them. Fails with
    /// <see cref="LdapFormatException.IsIncomplete"/> when they are only its start.
    /// </summary>
    public static LdapMessage Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new BerReader(bytes, isPartial: true);
        var message = Decode(ref reader);
        return reader.IsEmpty
            ? message
            : throw new LdapFormatException($"{reader.Remaining} unexpected bytes after the message");
    }

    /// <summary>Decodes one message and advances past it.</summary>
    public static LdapMessage Decode(ref BerReader source)
    {
        var contents = source.ReadElement(BerTag.Sequence);
        var messageId = Wire.ReadMaxInt(ref contents, "messageID");
        var protocolOp = ProtocolOp.Decode(ref contents);
        var message = new LdapMessage(messageId, protocolOp);
        if (!contents.TryReadElement(ControlsTag, out var list))
        {
            return message;
        }

        var controls = new List<Control>();
        while (!list.IsEmpty)
        {
            controls.Add(Control.Decode(ref list));
        }

        return message with { Controls = controls };
    }

    /// <summary>
    /// Reads the message ID of the complete message in <paramref name="bytes"/>, whatever its operation is worth: when
    /// the message cannot be decoded, it tells which request that concerns.
    /// </summary>
    public static int DecodeMessageId(ReadOnlySpan<byte> bytes)
    {
        var reader = new BerReader(bytes);
        var contents = reader.ReadElement(BerTag.Sequence);
        var messageId = Wire.ReadMaxInt(ref contents, "messageID");
        return contents.IsEmpty ? throw new LdapFormatException("a message without operation") : messageId;
    }

    /// <summary>
    /// The size of the message at the start of <paramref name="bytes"/>, from its header alone: a stream reader learns
    /// how many bytes to wait for, and can refuse an oversized message before buffering it. False while the header is
    /// incomplete.
    /// </summary>
    public static bool TryGetLength(ReadOnlySpan<byte> bytes, out long length)
    {
        if (!bytes.IsEmpty && bytes[0] != 0x30)
        {
            throw new LdapFormatException($"a message starts with 0x30, not 0x{bytes[0]:X2}");
        }

        return BerReader.TryGetFrameLength(bytes, out length);
    }

    /// <summary>
    /// Encodes the response of a Sicily bind step (MS-ADTS 5.1.1.1.3), whose <c>serverCreds</c> take the place of the
    /// <c>matchedDN</c> and may not be UTF-8: <see cref="LdapResult"/> cannot carry them, and
    /// <see cref="BindResponse"/> decodes them into <see cref="BindResponse.ServerSaslCreds"/>.
    /// </summary>
    public static byte[] EncodeSicilyResponse(
        int messageId,
        ResultCode resultCode,
        string diagnosticMessage,
        ReadOnlySpan<byte> serverCreds)
    {
        var writer = new BerWriter();
        using (writer.WriteConstructed(BerTag.Sequence))
        {
            writer.WriteMaxInt(messageId, "messageID");
            using var response = writer.WriteConstructed(BindResponse.ResponseTag);
            resultCode.Write(writer);
            writer.WriteOctetString(BerTag.OctetString, serverCreds);
            writer.WriteString(BerTag.OctetString, diagnosticMessage);
        }

        return writer.ToArray();
    }
}
