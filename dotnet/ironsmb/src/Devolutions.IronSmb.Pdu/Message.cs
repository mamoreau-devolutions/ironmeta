using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>Body of a request; one derived record for each command.</summary>
public abstract record RequestBody
{
    public abstract Command Command { get; }

    /// <summary>
    /// The largest of what the request sends and what its response may carry, in bytes.
    /// </summary>
    public virtual uint PayloadSize => 0;

    /// <summary>
    /// The credits the request costs when the connection has multi-credit requests ([MS-SMB2] 3.1.5.2).
    /// </summary>
    public ushort CreditCharge =>
        (ushort)Math.Min((PayloadSize == 0 ? 0 : (PayloadSize - 1) / 65536) + 1, ushort.MaxValue);

    internal abstract void EncodeBody(WireWriter writer);

    /// <summary>
    /// Encodes a request made of <paramref name="header"/> and this body, with the signature the header has. The
    /// header's command is taken from the body.
    /// </summary>
    public byte[] EncodeRequest(Header header)
    {
        header.Command = Command;
        header.Flags &= ~HeaderFlags.ServerToRedir;
        var writer = new WireWriter(Header.Size + 128);
        header.Encode(writer);
        EncodeBody(writer);
        return writer.ToArray();
    }

    internal static RequestBody Decode(Command command, ReadOnlyMemory<byte> message)
    {
        var reader = new WireReader(message.Span);
        reader.Skip(Header.Size);
        return command switch
        {
            Command.Negotiate => NegotiateRequest.DecodeBody(message, ref reader),
            Command.SessionSetup => SessionSetupRequest.DecodeBody(message, ref reader),
            Command.Logoff => EmptyBody.Decode<LogoffRequest>(ref reader),
            Command.TreeConnect => TreeConnectRequest.DecodeBody(message, ref reader),
            Command.TreeDisconnect => EmptyBody.Decode<TreeDisconnectRequest>(ref reader),
            Command.Create => CreateRequest.DecodeBody(message, ref reader),
            Command.Close => CloseRequest.DecodeBody(ref reader),
            Command.Flush => FlushRequest.DecodeBody(ref reader),
            Command.Read => ReadRequest.DecodeBody(ref reader),
            Command.Write => WriteRequest.DecodeBody(message, ref reader),
            Command.Lock => LockRequest.DecodeBody(ref reader),
            Command.Ioctl => IoctlRequest.DecodeBody(message, ref reader),
            Command.Cancel => EmptyBody.Decode<CancelRequest>(ref reader),
            Command.Echo => EmptyBody.Decode<EchoRequest>(ref reader),
            Command.QueryDirectory => QueryDirectoryRequest.DecodeBody(message, ref reader),
            Command.ChangeNotify => ChangeNotifyRequest.DecodeBody(ref reader),
            Command.QueryInfo => QueryInfoRequest.DecodeBody(message, ref reader),
            Command.SetInfo => SetInfoRequest.DecodeBody(message, ref reader),
            Command.OplockBreak => OplockBreaks.DecodeRequest(ref reader),
            _ => throw Body.Unsupported("Request", $"command 0x{(ushort)command:X4}"),
        };
    }
}

/// <summary>
/// Body of a response; one derived record for each command, and <see cref="ErrorResponse"/> for any of them.
/// </summary>
public abstract record ResponseBody
{
    internal abstract void EncodeBody(WireWriter writer);

    /// <summary>
    /// <see langword="true"/> when a response to <paramref name="command"/> with <paramref name="status"/> carries an
    /// ERROR body.
    /// </summary>
    private static bool IsErrorBody(Command command, NtStatus status, ushort structureSize) => status switch
    {
        NtStatus.Success => false,
        NtStatus.MoreProcessingRequired when command == Command.SessionSetup => false,

        // Their own bodies have the size of an error's. Those of READ and IOCTL do not: Windows servers answer most
        // FSCTLs without room for their output with an error ([MS-SMB2] <379>).
        NtStatus.BufferOverflow when command is Command.QueryInfo or Command.ChangeNotify => false,

        // Some failures carry the regular body (such as IOCTL errors with output); error bodies have size 9.
        _ => structureSize == ErrorResponse.StructureSize,
    };

    internal static ResponseBody Decode(in Header header, ReadOnlyMemory<byte> message)
    {
        var reader = new WireReader(message.Span);
        reader.Skip(Header.Size);
        var peek = reader;
        if (IsErrorBody(header.Command, header.Status, peek.ReadUInt16LittleEndian()))
        {
            return ErrorResponse.DecodeBody(message, ref reader);
        }

        return header.Command switch
        {
            Command.Negotiate => NegotiateResponse.DecodeBody(message, ref reader),
            Command.SessionSetup => SessionSetupResponse.DecodeBody(message, ref reader),
            Command.Logoff => EmptyBody.Decode<LogoffResponse>(ref reader),
            Command.TreeConnect => TreeConnectResponse.DecodeBody(ref reader),
            Command.TreeDisconnect => EmptyBody.Decode<TreeDisconnectResponse>(ref reader),
            Command.Create => CreateResponse.DecodeBody(message, ref reader),
            Command.Close => CloseResponse.DecodeBody(ref reader),
            Command.Flush => EmptyBody.Decode<FlushResponse>(ref reader),
            Command.Read => ReadResponse.DecodeBody(message, ref reader),
            Command.Write => WriteResponse.DecodeBody(ref reader),
            Command.Lock => EmptyBody.Decode<LockResponse>(ref reader),
            Command.Ioctl => IoctlResponse.DecodeBody(message, ref reader),
            Command.Cancel => throw Body.Invalid("Response", "Command", "CANCEL has no response"),
            Command.Echo => EmptyBody.Decode<EchoResponse>(ref reader),
            Command.QueryDirectory => new QueryDirectoryResponse
            {
                Buffer = OutputBufferResponse.DecodeBuffer(message, ref reader),
            },
            Command.ChangeNotify => new ChangeNotifyResponse
            {
                Buffer = OutputBufferResponse.DecodeBuffer(message, ref reader),
            },
            Command.QueryInfo => new QueryInfoResponse
            {
                Buffer = OutputBufferResponse.DecodeBuffer(message, ref reader),
            },
            Command.SetInfo => SetInfoResponse.DecodeBody(ref reader),
            Command.OplockBreak => OplockBreaks.DecodeResponse(ref reader),
            _ => throw Body.Unsupported("Response", $"command 0x{(ushort)header.Command:X4}"),
        };
    }
}

/// <summary>
/// A request: a header and a body. Decoded buffers borrow the message they come from, which must not change while they
/// are used.
/// </summary>
public sealed record RequestMessage(Header Header, RequestBody Body)
{
    /// <summary>Encodes the message, with the signature the header has.</summary>
    public byte[] Encode() => Body.EncodeRequest(Header);

    /// <summary>Decodes one request (not a compound chain: see <see cref="Framing.SplitCompound"/>).</summary>
    public static RequestMessage Decode(ReadOnlyMemory<byte> message)
    {
        var header = Header.Decode(message.Span);
        return new RequestMessage(header, RequestBody.Decode(header.Command, message));
    }
}

/// <summary>
/// A response: a header and a body. Decoded buffers borrow the message they come from, which must not change while they
/// are used.
/// </summary>
public sealed record ResponseMessage(Header Header, ResponseBody Body)
{
    /// <summary>
    /// Encodes the message, with the signature the header has; the <see cref="HeaderFlags.ServerToRedir"/> flag is set.
    /// </summary>
    public byte[] Encode()
    {
        var header = Header;
        header.Flags |= HeaderFlags.ServerToRedir;
        var writer = new WireWriter(Header.Size + 128);
        header.Encode(writer);
        Body.EncodeBody(writer);
        return writer.ToArray();
    }

    /// <summary>Decodes one response (not a compound chain: see <see cref="Framing.SplitCompound"/>).</summary>
    public static ResponseMessage Decode(ReadOnlyMemory<byte> message)
    {
        var header = Header.Decode(message.Span);
        return new ResponseMessage(header, ResponseBody.Decode(header, message));
    }
}
