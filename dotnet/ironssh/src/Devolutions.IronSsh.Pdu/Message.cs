using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// An SSH message, the payload of a binary packet. <see cref="Decode"/> needs no state, except that the messages of the
/// key exchange (30 to 49) and authentication (60 to 79) methods come out as <see cref="RawMessage"/>: decode those with
/// the <c>Decode</c> of the expected type.
/// </summary>
public abstract record Message
{
    public abstract byte Number { get; }

    /// <summary>Decodes a whole packet payload; trailing bytes are an error.</summary>
    public static Message Decode(ReadOnlySpan<byte> payload)
    {
        if (payload.IsEmpty)
        {
            throw new WireFormatException("empty message");
        }

        var reader = new WireReader(payload[1..]);
        Message message = payload[0] switch
        {
            MessageNumber.Disconnect => Disconnect.Read(ref reader),
            MessageNumber.Ignore => Ignore.Read(ref reader),
            MessageNumber.Unimplemented => Unimplemented.Read(ref reader),
            MessageNumber.Debug => DebugMessage.Read(ref reader),
            MessageNumber.ServiceRequest => ServiceRequest.Read(ref reader),
            MessageNumber.ServiceAccept => ServiceAccept.Read(ref reader),
            MessageNumber.ExtInfo => ExtInfo.Read(ref reader),
            MessageNumber.NewCompress => new NewCompress(),
            MessageNumber.KexInit => KexInit.Read(ref reader),
            MessageNumber.NewKeys => new NewKeys(),
            MessageNumber.UserauthRequest => UserauthRequest.Read(ref reader),
            MessageNumber.UserauthFailure => UserauthFailure.Read(ref reader),
            MessageNumber.UserauthSuccess => new UserauthSuccess(),
            MessageNumber.UserauthBanner => UserauthBanner.Read(ref reader),
            MessageNumber.GlobalRequest => GlobalRequest.Read(ref reader),
            MessageNumber.RequestSuccess => RequestSuccess.Read(ref reader),
            MessageNumber.RequestFailure => new RequestFailure(),
            MessageNumber.ChannelOpen => ChannelOpen.Read(ref reader),
            MessageNumber.ChannelOpenConfirmation => ChannelOpenConfirmation.Read(ref reader),
            MessageNumber.ChannelOpenFailure => ChannelOpenFailure.Read(ref reader),
            MessageNumber.ChannelWindowAdjust => ChannelWindowAdjust.Read(ref reader),
            MessageNumber.ChannelData => ChannelData.Read(ref reader),
            MessageNumber.ChannelExtendedData => ChannelExtendedData.Read(ref reader),
            MessageNumber.ChannelEof => ChannelEof.Read(ref reader),
            MessageNumber.ChannelClose => ChannelClose.Read(ref reader),
            MessageNumber.ChannelRequest => ChannelRequest.Read(ref reader),
            MessageNumber.ChannelSuccess => ChannelSuccess.Read(ref reader),
            MessageNumber.ChannelFailure => ChannelFailure.Read(ref reader),
            _ => new RawMessage(payload[0], reader.ReadToEnd().ToArray()),
        };
        reader.EnsureEnd();
        return message;
    }

    /// <summary>Appends the message, with its number.</summary>
    public void Encode(WireWriter writer)
    {
        writer.WriteByte(Number);
        WriteFields(writer);
    }

    public byte[] ToArray()
    {
        var writer = new WireWriter();
        Encode(writer);
        var bytes = writer.ToArray();
        writer.Clear();
        return bytes;
    }

    private protected virtual void WriteFields(WireWriter writer)
    {
    }

    private protected delegate T FieldsReader<out T>(ref WireReader reader);

    /// <summary>Decodes a message of a known type, for the numbers that several types share.</summary>
    private protected static T DecodeAs<T>(ReadOnlySpan<byte> payload, byte number, FieldsReader<T> read)
    {
        var reader = new WireReader(payload);
        reader.ExpectNumber(number);
        var message = read(ref reader);
        reader.EnsureEnd();
        return message;
    }
}

/// <summary>
/// A message whose meaning depends on the key exchange or authentication method, or that is unknown: the answer to the
/// latter is <see cref="Unimplemented"/>.
/// </summary>
/// <param name="RawNumber">The message number.</param>
/// <param name="Data">The payload after the number.</param>
public sealed record RawMessage(byte RawNumber, byte[] Data) : Message
{
    public override byte Number => RawNumber;

    public bool IsKexMethod => MessageNumber.IsKexMethod(RawNumber);

    public bool IsUserauthMethod => MessageNumber.IsUserauthMethod(RawNumber);

    private protected override void WriteFields(WireWriter writer) => writer.WriteBytes(Data);

    // The answers of keyboard-interactive are among these.
    protected override bool PrintMembers(StringBuilder builder)
    {
        builder.Append(RawNumber).Append(", ").Append(Data.Length).Append(" bytes");
        return true;
    }
}
