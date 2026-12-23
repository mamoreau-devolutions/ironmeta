using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary><c>PTYPE</c> of the connection-oriented PDUs.</summary>
public enum PacketType : byte
{
    Request = 0,
    Response = 2,
    Fault = 3,
    Bind = 11,
    BindAck = 12,
    BindNak = 13,
    AlterContext = 14,
    AlterContextResponse = 15,

    /// <summary><c>rpc_auth_3</c> (MS-RPCE 2.2.2.10): the last leg of a three-leg authentication.</summary>
    Auth3 = 16,

    /// <summary>The server asks the client to close the connection.</summary>
    Shutdown = 17,

    /// <summary>The client cancels the call in progress.</summary>
    CoCancel = 18,

    /// <summary>The client abandons the call in progress.</summary>
    Orphaned = 19,
}

/// <summary><c>pfc_flags</c> (C706 12.6.3.1, MS-RPCE 2.2.2.3).</summary>
[Flags]
public enum PfcFlags : byte
{
    None = 0,

    /// <summary>First fragment of a request or response.</summary>
    FirstFragment = 0x01,

    /// <summary>Last fragment of a request or response.</summary>
    LastFragment = 0x02,

    /// <summary>A PDU that is not fragmented.</summary>
    SingleFragment = FirstFragment | LastFragment,

    /// <summary>A cancel was pending at the call end (request, response and fault PDUs).</summary>
    PendingCancel = 0x04,

    /// <summary>
    /// Header signing is supported (bind, bind_ack, alter_context, alter_context_resp and auth3 PDUs: the same bit as
    /// <see cref="PendingCancel"/>).
    /// </summary>
    SupportHeaderSign = 0x04,
    Reserved1 = 0x08,

    /// <summary>Concurrent multiplexing of calls is supported (bind PDUs).</summary>
    ConcurrentMultiplexing = 0x10,

    /// <summary>The call did not execute (fault PDUs).</summary>
    DidNotExecute = 0x20,

    /// <summary><c>maybe</c> call semantics.</summary>
    Maybe = 0x40,

    /// <summary>The request carries an object UUID.</summary>
    ObjectUuid = 0x80,
}

/// <summary>The common header of the connection-oriented PDUs (C706 12.6.1, MS-RPCE 2.2.2).</summary>
public static class PduHeader
{
    /// <summary><c>rpc_vers</c>: connection-oriented DCE/RPC is version 5.</summary>
    public const byte RpcVersion = 5;

    /// <summary><c>rpc_vers_minor</c> sent by this library.</summary>
    public const byte RpcVersionMinor = 0;

    /// <summary>Size of the common header.</summary>
    public const int Size = 16;

    /// <summary>Offset of <c>frag_length</c>.</summary>
    public const int FragmentLengthOffset = 8;

    /// <summary>Offset of <c>auth_length</c>.</summary>
    public const int AuthLengthOffset = 10;

    /// <summary>Offset of <c>call_id</c>.</summary>
    public const int CallIdOffset = 12;

    /// <summary>Size of the <c>sec_trailer</c> that precedes the authentication token.</summary>
    public const int SecTrailerSize = 8;

    /// <summary>Size of the request header (common header, alloc_hint, p_cont_id, opnum), without object UUID.</summary>
    public const int RequestSize = 24;

    /// <summary>Size of the response header (common header, alloc_hint, p_cont_id, cancel_count, reserved).</summary>
    public const int ResponseSize = 24;

    /// <summary>
    /// The <c>sec_trailer</c> is aligned to this many bytes, counted from the start of the stub data (MS-RPCE 2.2.2.11).
    /// </summary>
    public const int AuthPadAlignment = 16;

    /// <summary>
    /// <c>packed_drep</c> of this library: little-endian integers, ASCII characters, IEEE floating point.
    /// </summary>
    public static ReadOnlySpan<byte> DataRepresentation => [0x10, 0, 0, 0];

    /// <summary>
    /// Length of the PDU that starts <paramref name="bytes"/> (its <c>frag_length</c>), once its header is there. A
    /// connection-oriented transport delivers a stream: read <see cref="Size"/> bytes, then the rest of the frame.
    /// </summary>
    /// <exception cref="WireFormatException">
    /// The bytes start no PDU. The first one tells, as another protocol has no length there to wait for.
    /// </exception>
    public static int? FrameLength(ReadOnlySpan<byte> bytes)
    {
        if (!bytes.IsEmpty && bytes[0] != RpcVersion)
        {
            throw new WireFormatException($"RPC version {bytes[0]}: not an RPC PDU");
        }

        if (bytes.Length < FragmentLengthOffset + 2)
        {
            return null;
        }

        int length = BinaryPrimitives.ReadUInt16LittleEndian(bytes[FragmentLengthOffset..]);
        return length >= Size
            ? length
            : throw new WireFormatException($"frag_length {length} is shorter than the header of an RPC PDU");
    }
}
