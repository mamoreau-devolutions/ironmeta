using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary>The body of a PDU.</summary>
public abstract class PduBody
{
    public abstract PacketType PacketType { get; }

    /// <summary>The stub data of a request, response or fault, authentication padding included; null for the others.</summary>
    internal virtual byte[]? PaddedStub => null;

    internal abstract void Encode(WireWriter writer);

    internal static PduBody Decode(PacketType type, PfcFlags flags, ref WireReader reader) => type switch
    {
        PacketType.Request => Request.Decode(ref reader, flags.HasFlag(PfcFlags.ObjectUuid)),
        PacketType.Response => Response.Decode(ref reader),
        PacketType.Fault => Fault.Decode(ref reader),
        PacketType.Bind or PacketType.AlterContext => Bind.Decode(ref reader, type),
        PacketType.BindAck or PacketType.AlterContextResponse => BindAck.Decode(ref reader, type),
        PacketType.BindNak => BindNak.Decode(ref reader),
        PacketType.Auth3 or PacketType.Shutdown or PacketType.CoCancel or PacketType.Orphaned => new EmptyBody(type),
        _ => throw new WireFormatException($"unsupported RPC packet type {(byte)type}"),
    };

    /// <summary>The number of padding octets to a multiple of 4 bytes from the start of the PDU.</summary>
    private protected static int PaddingTo4(int position) => -(PduHeader.Size + position) & 3;

    private protected static byte Count8(int count, string field) =>
        count <= byte.MaxValue ? (byte)count : throw new ArgumentException($"{field}: {count} does not fit in 8 bits");
}

/// <summary>
/// The body of auth3, shutdown, co_cancel and orphaned PDUs: nothing. The token of an auth3 is in the
/// <see cref="AuthVerifier"/>.
/// </summary>
public sealed class EmptyBody(PacketType packetType) : PduBody
{
    public override PacketType PacketType => packetType;

    internal override void Encode(WireWriter writer)
    {
        // pad: 4 octets ignored on receipt (MS-RPCE 2.2.2.10).
        if (packetType == PacketType.Auth3)
        {
            writer.WriteZeros(4);
        }
    }
}
