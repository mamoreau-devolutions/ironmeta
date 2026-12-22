using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary>
/// A whole connection-oriented PDU (C706 12.6): header, body and authentication, always in the little-endian data
/// representation.
/// </summary>
public sealed class RpcPdu
{
    public RpcPdu(uint callId, PduBody body)
    {
        CallId = callId;
        Body = body;
    }

    /// <summary>The flags of an unfragmented PDU by default.</summary>
    public PfcFlags Flags { get; init; } = PfcFlags.SingleFragment;

    public uint CallId { get; }

    public PduBody Body { get; }

    /// <summary>The <c>sec_trailer</c> and token, when <c>auth_length</c> is not zero.</summary>
    public AuthVerifier? Auth { get; init; }

    public PacketType PacketType => Body.PacketType;

    public bool IsFirstFragment => Flags.HasFlag(PfcFlags.FirstFragment);

    public bool IsLastFragment => Flags.HasFlag(PfcFlags.LastFragment);

    /// <summary>
    /// The stub data of a request, response or fault, without the authentication padding; empty for the other PDUs.
    /// </summary>
    public ReadOnlyMemory<byte> StubData
    {
        get
        {
            var stub = Body.PaddedStub ?? [];
            return stub.AsMemory(0, Math.Max(stub.Length - (Auth?.PadLength ?? 0), 0));
        }
    }

    /// <summary>
    /// Offset of the <c>sec_trailer</c> in an encoded PDU, from its <c>frag_length</c> and <c>auth_length</c>; null when it
    /// does not fit.
    /// </summary>
    public static int? SecTrailerOffset(int fragmentLength, int authLength)
    {
        var offset = fragmentLength - authLength - PduHeader.SecTrailerSize;
        return offset >= PduHeader.Size ? offset : null;
    }

    public byte[] Encode()
    {
        var stub = Body.PaddedStub;
        var writer = new WireWriter(PduHeader.Size + 48 + (stub?.Length ?? 64) + (Auth?.Token.Length ?? 0));
        var flags = Flags;
        if (Body is Request request)
        {
            flags = request.Object is null ? flags & ~PfcFlags.ObjectUuid : flags | PfcFlags.ObjectUuid;
        }

        writer.WriteByte(PduHeader.RpcVersion);
        writer.WriteByte(PduHeader.RpcVersionMinor);
        writer.WriteByte((byte)PacketType);
        writer.WriteByte((byte)flags);
        writer.WriteBytes(PduHeader.DataRepresentation);
        writer.WriteUInt32LittleEndian(0); // frag_length, auth_length
        writer.WriteUInt32LittleEndian(CallId);
        Body.Encode(writer);
        if (Auth is { } auth)
        {
            if (stub is null)
            {
                writer.WriteZeros(auth.PadLength);
            }
            else if (stub.Length < auth.PadLength)
            {
                throw new ArgumentException("auth_pad_length is longer than the stub data, which must include the padding");
            }

            writer.WriteByte((byte)auth.AuthType);
            writer.WriteByte((byte)auth.AuthLevel);
            writer.WriteByte(auth.PadLength);
            writer.WriteByte(0); // auth_reserved
            writer.WriteUInt32LittleEndian(auth.ContextId);
            writer.WriteBytes(auth.Token);
            PatchLength(writer, PduHeader.AuthLengthOffset, auth.Token.Length);
        }

        PatchLength(writer, PduHeader.FragmentLengthOffset, writer.Length);
        return writer.ToArray();
    }

    /// <summary>Decodes <paramref name="bytes"/>, which must be exactly one PDU.</summary>
    public static RpcPdu Decode(ReadOnlySpan<byte> bytes)
    {
        var pdu = Decode(bytes, out var consumed);
        return consumed == bytes.Length
            ? pdu
            : throw new WireFormatException($"{bytes.Length - consumed} unexpected bytes after the RPC PDU");
    }

    /// <summary>Decodes the PDU at the start of <paramref name="bytes"/> (exactly <c>frag_length</c> bytes).</summary>
    public static RpcPdu Decode(ReadOnlySpan<byte> bytes, out int consumed)
    {
        var header = new WireReader(bytes);
        var version = header.ReadByte();
        var minor = header.ReadByte();
        var type = (PacketType)header.ReadByte();
        var flags = (PfcFlags)header.ReadByte();
        var representation = header.ReadBytes(4)[0];
        var fragmentLength = header.ReadUInt16LittleEndian();
        var authLength = header.ReadUInt16LittleEndian();
        var callId = header.ReadUInt32LittleEndian();
        if (version != PduHeader.RpcVersion || minor > 1)
        {
            throw new WireFormatException($"unsupported RPC version {version}.{minor}");
        }

        if (representation >> 4 != PduHeader.DataRepresentation[0] >> 4)
        {
            throw new WireFormatException("unsupported RPC data representation: big-endian");
        }

        if (!Enum.IsDefined(type))
        {
            throw new WireFormatException($"unsupported RPC packet type {(byte)type}");
        }

        if (fragmentLength < PduHeader.Size || fragmentLength > bytes.Length)
        {
            throw new WireFormatException($"frag_length {fragmentLength} for {bytes.Length} bytes");
        }

        int end = fragmentLength;
        AuthVerifier? auth = null;
        if (authLength > 0)
        {
            end = SecTrailerOffset(fragmentLength, authLength)
                ?? throw new WireFormatException($"auth_length {authLength} does not fit the RPC PDU");
            var trailer = new WireReader(bytes[end..fragmentLength]);
            var authType = (AuthType)trailer.ReadByte();
            var authLevel = (AuthLevel)trailer.ReadByte();
            var padLength = trailer.ReadByte();
            trailer.Skip(1);
            auth = new AuthVerifier
            {
                AuthType = authType,
                AuthLevel = authLevel,
                PadLength = padLength,
                ContextId = trailer.ReadUInt32LittleEndian(),
                Token = trailer.RemainingSpan.ToArray(),
            };
        }

        var body = new WireReader(bytes[PduHeader.Size..end]);
        consumed = fragmentLength;
        return new RpcPdu(callId, PduBody.Decode(type, flags, ref body)) { Flags = flags, Auth = auth };
    }

    private static void PatchLength(WireWriter writer, int offset, int length)
    {
        if (length > ushort.MaxValue)
        {
            throw new ArgumentException($"an RPC PDU field of {length} bytes does not fit in 16 bits");
        }

        BinaryPrimitives.WriteUInt16LittleEndian(writer.Patch(offset, 2), (ushort)length);
    }
}
