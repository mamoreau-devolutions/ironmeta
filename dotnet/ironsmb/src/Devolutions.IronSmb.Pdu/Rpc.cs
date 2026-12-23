using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

// Connection-oriented DCE/RPC over named pipes ([C706] chapter 12, [MS-RPCE] 2.2.2) and the one call this library
// needs: srvsvc NetrShareEnum ([MS-SRVS] 3.1.4.8), which lists the shares of a server. Only what that needs is
// implemented: BIND / BIND_ACK, REQUEST / RESPONSE / FAULT, without authentication (named pipes are protected by the
// SMB session).
namespace Devolutions.IronSmb.Pdu.Rpc;

/// <summary>An interface or transfer syntax: UUID and version.</summary>
public readonly record struct SyntaxId(Guid Uuid, ushort Major, ushort Minor)
{
    /// <summary>The srvsvc interface.</summary>
    public static SyntaxId Srvsvc { get; } = new(new Guid("4B324FC8-1670-01D3-1278-5A47BF6EE188"), 3, 0);

    /// <summary>The NDR 2.0 transfer syntax.</summary>
    public static SyntaxId Ndr { get; } = new(new Guid("8A885D04-1CEB-11C9-9FE8-08002B104860"), 2, 0);

    internal void Encode(WireWriter writer)
    {
        writer.WriteGuid(Uuid);
        writer.WriteUInt16LittleEndian(Major);
        writer.WriteUInt16LittleEndian(Minor);
    }

    internal static SyntaxId Decode(ref WireReader reader) =>
        new(reader.ReadGuid(), reader.ReadUInt16LittleEndian(), reader.ReadUInt16LittleEndian());
}

/// <summary>A presentation context of a BIND.</summary>
public sealed record PresentationContext(ushort Id, SyntaxId AbstractSyntax, IReadOnlyList<SyntaxId> TransferSyntaxes);

/// <summary>The answer to a presentation context: result (0: accepted), reason and transfer syntax.</summary>
public readonly record struct PresentationResult(ushort Result, ushort Reason, SyntaxId TransferSyntax);

/// <summary>One connection-oriented PDU.</summary>
public abstract record RpcPdu(uint CallId)
{
    /// <summary>Fragment size this library offers and accepts.</summary>
    public const ushort MaxFragment = 4280;

    /// <summary><c>nca_s_op_rng_error</c>: the server does not implement the operation.</summary>
    public const uint OperationRangeError = 0x1C01_0002;

    /// <summary><c>nca_s_proto_error</c>.</summary>
    public const uint ProtocolError = 0x1C01_000B;

    /// <summary>Size of the header, which <see cref="FrameLength"/> needs.</summary>
    public const int HeaderSize = 16;

    private const byte FirstFragment = 0x01;
    private const byte LastFragment = 0x02;

    private protected abstract byte PacketType { get; }

    /// <summary><see langword="true"/> for the first fragment of a call.</summary>
    public bool First { get; init; } = true;

    /// <summary><see langword="true"/> for the last fragment of a call.</summary>
    public bool Last { get; init; } = true;

    private protected abstract void EncodeBody(WireWriter writer);

    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteByte(5);
        writer.WriteByte(0);
        writer.WriteByte(PacketType);
        writer.WriteByte((byte)((First ? FirstFragment : 0) | (Last ? LastFragment : 0)));
        writer.WriteUInt32LittleEndian(0x10); // Little-endian integers, ASCII characters, IEEE floats.
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian(CallId);
        EncodeBody(writer);
        Body.PatchUInt16(writer, 8, Body.UInt16(nameof(RpcPdu), writer.Length));
        return writer.ToArray();
    }

    /// <summary>
    /// Length of the first PDU of <paramref name="bytes"/>; <see langword="null"/> until its header is there.
    /// </summary>
    public static int? FrameLength(ReadOnlySpan<byte> bytes) =>
        bytes.Length < 10 ? null : BinaryPrimitives.ReadUInt16LittleEndian(bytes[8..]);

    /// <summary>Decodes one PDU (exactly <see cref="FrameLength"/> bytes).</summary>
    public static RpcPdu Decode(ReadOnlySpan<byte> bytes)
    {
        var header = new WireReader(bytes);
        var version = header.ReadByte();
        header.Skip(1);
        var type = header.ReadByte();
        var flags = header.ReadByte();
        var representation = header.ReadBytes(4)[0];
        var length = header.ReadUInt16LittleEndian();
        var authLength = header.ReadUInt16LittleEndian();
        var callId = header.ReadUInt32LittleEndian();
        if (version != 5)
        {
            throw Body.Unsupported(nameof(RpcPdu), $"RPC version {version}");
        }

        if ((representation & 0xF0) != 0x10)
        {
            throw Body.Unsupported(nameof(RpcPdu), "big-endian data representation");
        }

        if (authLength != 0)
        {
            throw Body.Unsupported(nameof(RpcPdu), "authenticated RPC");
        }

        var reader = new WireReader(header.ReadBytes(length - HeaderSize));
        RpcPdu pdu = type switch
        {
            RpcBind.Type => RpcBind.DecodeBody(callId, ref reader),
            RpcBindAck.Type => RpcBindAck.DecodeBody(callId, ref reader),
            RpcBindNak.Type => new RpcBindNak(callId, reader.ReadUInt16LittleEndian()),
            RpcRequest.Type => RpcRequest.DecodeBody(callId, ref reader),
            RpcResponse.Type => RpcResponse.DecodeBody(callId, ref reader),
            RpcFault.Type => RpcFault.DecodeBody(callId, ref reader),
            _ => throw Body.Unsupported(nameof(RpcPdu), $"PDU type {type}"),
        };
        return pdu with { First = (flags & FirstFragment) != 0, Last = (flags & LastFragment) != 0 };
    }
}

public sealed record RpcBind(uint CallId, IReadOnlyList<PresentationContext> Contexts) : RpcPdu(CallId)
{
    internal const byte Type = 11;

    private protected override byte PacketType => Type;

    public ushort MaxTransmitFragment { get; init; } = MaxFragment;

    public ushort MaxReceiveFragment { get; init; } = MaxFragment;

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(MaxTransmitFragment);
        writer.WriteUInt16LittleEndian(MaxReceiveFragment);
        writer.WriteUInt32LittleEndian(0);
        writer.WriteByte(checked((byte)Contexts.Count));
        writer.WriteZeros(3);
        foreach (var context in Contexts)
        {
            writer.WriteUInt16LittleEndian(context.Id);
            writer.WriteByte(checked((byte)context.TransferSyntaxes.Count));
            writer.WriteByte(0);
            context.AbstractSyntax.Encode(writer);
            foreach (var syntax in context.TransferSyntaxes)
            {
                syntax.Encode(writer);
            }
        }
    }

    internal static RpcBind DecodeBody(uint callId, ref WireReader reader)
    {
        var transmit = reader.ReadUInt16LittleEndian();
        var receive = reader.ReadUInt16LittleEndian();
        reader.Skip(4);
        var contexts = new PresentationContext[reader.ReadByte()];
        reader.Skip(3);
        for (var i = 0; i < contexts.Length; i++)
        {
            var id = reader.ReadUInt16LittleEndian();
            var transfer = new SyntaxId[reader.ReadByte()];
            reader.Skip(1);
            var abstractSyntax = SyntaxId.Decode(ref reader);
            for (var j = 0; j < transfer.Length; j++)
            {
                transfer[j] = SyntaxId.Decode(ref reader);
            }

            contexts[i] = new PresentationContext(id, abstractSyntax, transfer);
        }

        return new RpcBind(callId, contexts) { MaxTransmitFragment = transmit, MaxReceiveFragment = receive };
    }
}

public sealed record RpcBindAck(uint CallId, IReadOnlyList<PresentationResult> Results) : RpcPdu(CallId)
{
    internal const byte Type = 12;

    private protected override byte PacketType => Type;

    public ushort MaxTransmitFragment { get; init; } = MaxFragment;

    public ushort MaxReceiveFragment { get; init; } = MaxFragment;

    public uint AssociationGroupId { get; init; }

    public string SecondaryAddress { get; init; } = "";

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(MaxTransmitFragment);
        writer.WriteUInt16LittleEndian(MaxReceiveFragment);
        writer.WriteUInt32LittleEndian(AssociationGroupId);
        var address = Encoding.UTF8.GetBytes(SecondaryAddress);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(RpcBindAck), address.Length + 1));
        writer.WriteBytes(address);
        writer.WriteByte(0);
        Body.Align(writer, 4); // Relative to the start of the PDU.
        writer.WriteByte(checked((byte)Results.Count));
        writer.WriteZeros(3);
        foreach (var result in Results)
        {
            writer.WriteUInt16LittleEndian(result.Result);
            writer.WriteUInt16LittleEndian(result.Reason);
            result.TransferSyntax.Encode(writer);
        }
    }

    internal static RpcBindAck DecodeBody(uint callId, ref WireReader reader)
    {
        var transmit = reader.ReadUInt16LittleEndian();
        var receive = reader.ReadUInt16LittleEndian();
        var group = reader.ReadUInt32LittleEndian();
        var address = reader.ReadBytes(reader.ReadUInt16LittleEndian());
        if (!address.IsEmpty && address[^1] == 0)
        {
            address = address[..^1];
        }

        var position = HeaderSize + reader.Position;
        reader.Skip(Body.AlignUp(position, 4) - position);
        var results = new PresentationResult[reader.ReadByte()];
        reader.Skip(3);
        for (var i = 0; i < results.Length; i++)
        {
            results[i] = new PresentationResult(
                reader.ReadUInt16LittleEndian(), reader.ReadUInt16LittleEndian(), SyntaxId.Decode(ref reader));
        }

        return new RpcBindAck(callId, results)
        {
            MaxTransmitFragment = transmit,
            MaxReceiveFragment = receive,
            AssociationGroupId = group,
            SecondaryAddress = Encoding.UTF8.GetString(address),
        };
    }
}

public sealed record RpcBindNak(uint CallId, ushort Reason) : RpcPdu(CallId)
{
    internal const byte Type = 13;

    private protected override byte PacketType => Type;

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(Reason);
        writer.WriteByte(0);
    }
}

public sealed record RpcRequest(uint CallId, ushort ContextId, ushort Opnum, ReadOnlyMemory<byte> Stub) : RpcPdu(CallId)
{
    internal const byte Type = 0;

    private protected override byte PacketType => Type;

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian((uint)Stub.Length);
        writer.WriteUInt16LittleEndian(ContextId);
        writer.WriteUInt16LittleEndian(Opnum);
        writer.WriteBytes(Stub.Span);
    }

    internal static RpcRequest DecodeBody(uint callId, ref WireReader reader)
    {
        reader.Skip(4); // AllocHint
        return new RpcRequest(
            callId, reader.ReadUInt16LittleEndian(), reader.ReadUInt16LittleEndian(), reader.RemainingSpan.ToArray());
    }
}

public sealed record RpcResponse(uint CallId, ushort ContextId, ReadOnlyMemory<byte> Stub) : RpcPdu(CallId)
{
    internal const byte Type = 2;

    private protected override byte PacketType => Type;

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian((uint)Stub.Length);
        writer.WriteUInt16LittleEndian(ContextId);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteBytes(Stub.Span);
    }

    internal static RpcResponse DecodeBody(uint callId, ref WireReader reader)
    {
        reader.Skip(4); // AllocHint
        var contextId = reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        return new RpcResponse(callId, contextId, reader.RemainingSpan.ToArray());
    }

    /// <summary>
    /// Splits a response stub into RESPONSE fragments of at most <paramref name="maxFragment"/> bytes.
    /// </summary>
    public static List<RpcResponse> Fragments(
        uint callId, ushort contextId, ReadOnlyMemory<byte> stub, ushort maxFragment)
    {
        // Header (16) and response fields (8).
        var room = Math.Max(maxFragment - (HeaderSize + 8), 8) & ~7;
        var fragments = new List<RpcResponse>();
        var offset = 0;
        do
        {
            var length = Math.Min(room, stub.Length - offset);
            fragments.Add(new RpcResponse(callId, contextId, stub.Slice(offset, length))
            {
                First = offset == 0,
                Last = offset + length == stub.Length,
            });
            offset += length;
        }
        while (offset < stub.Length);
        return fragments;
    }
}

public sealed record RpcFault(uint CallId, uint Status) : RpcPdu(CallId)
{
    internal const byte Type = 3;

    private protected override byte PacketType => Type;

    private protected override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt64LittleEndian(0);
        writer.WriteUInt32LittleEndian(Status);
        writer.WriteUInt32LittleEndian(0);
    }

    internal static RpcFault DecodeBody(uint callId, ref WireReader reader)
    {
        reader.Skip(8);
        return new RpcFault(callId, reader.ReadUInt32LittleEndian());
    }
}

/// <summary>NDR encoding with the alignment rules of [C706] chapter 14 (relative to the start of the stub).</summary>
internal sealed class NdrWriter
{
    private readonly WireWriter _writer = new();
    private uint _referent = 0x0002_0000;

    public void UInt32(uint value)
    {
        Body.Align(_writer, 4);
        _writer.WriteUInt32LittleEndian(value);
    }

    /// <summary>A non-null unique or full pointer.</summary>
    public void Pointer()
    {
        _referent += 4;
        UInt32(_referent);
    }

    /// <summary>A conformant varying string of <c>wchar_t</c>, terminator included.</summary>
    public void String(string value)
    {
        var count = (uint)value.Length + 1;
        UInt32(count);
        UInt32(0);
        UInt32(count);
        _writer.WriteBytes(Utf16.GetBytes(value));
        _writer.WriteUInt16LittleEndian(0);
    }

    public byte[] ToArray() => _writer.ToArray();
}

internal ref struct NdrReader(ReadOnlySpan<byte> bytes)
{
    private WireReader _reader = new(bytes);

    public uint UInt32()
    {
        _reader.Skip(Body.AlignUp(_reader.Position, 4) - _reader.Position);
        return _reader.ReadUInt32LittleEndian();
    }

    public string String()
    {
        UInt32();
        Units(UInt32());
        return Utf16.GetString(Units(UInt32())).TrimEnd('\0');
    }

    private ReadOnlySpan<byte> Units(uint count) =>
        count <= int.MaxValue / 2
            ? _reader.ReadBytes((int)count * 2)
            : throw Body.Invalid("Ndr", "string", "longer than the message");
}

/// <summary><c>STYPE_*</c> values: the type of a share, with flags.</summary>
[Flags]
public enum ShareTypes : uint
{
    DiskTree = 0,
    PrintQueue = 1,
    Device = 2,
    Ipc = 3,

    /// <summary>The bits of the type itself.</summary>
    Mask = 0xFFFF,
    Temporary = 0x4000_0000,

    /// <summary>Administrative shares such as <c>IPC$</c> and <c>C$</c>.</summary>
    Special = 0x8000_0000,
}

/// <summary>A share, as <c>SHARE_INFO_1</c> describes it.</summary>
public sealed record ShareInfo1(string Name, ShareTypes ShareType, string Remark)
{
    /// <summary>Whether the share holds files, as opposed to a printer, a device or <c>IPC$</c>.</summary>
    public bool IsDisk => (ShareType & ShareTypes.Mask) == ShareTypes.DiskTree;

    /// <summary>
    /// Whether the share is administrative, such as <c>C$</c> and <c>ADMIN$</c>, which only administrators may use.
    /// </summary>
    public bool IsSpecial => (ShareType & ShareTypes.Special) != 0;
}

/// <summary>NetrShareEnum request, at information level 1.</summary>
public sealed record NetShareEnumRequest
{
    /// <summary><c>NetrShareEnum</c> operation number.</summary>
    public const ushort Opnum = 15;

    /// <summary><c>\\server</c>.</summary>
    public string ServerName { get; init; } = "";

    public uint Level { get; init; } = 1;

    public uint PreferredMaximumLength { get; init; } = uint.MaxValue;

    public uint? ResumeHandle { get; init; } = 0;

    public byte[] Encode()
    {
        var ndr = new NdrWriter();
        ndr.Pointer(); // ServerName: [in, string, unique] wchar_t*.
        ndr.String(ServerName);
        ndr.UInt32(Level); // InfoStruct: [in, out] LPSHARE_ENUM_STRUCT (a reference pointer: no referent id).
        ndr.UInt32(Level); // union discriminant
        ndr.Pointer(); // SHARE_INFO_1_CONTAINER*
        ndr.UInt32(0); // EntriesRead
        ndr.UInt32(0); // Buffer: null
        ndr.UInt32(PreferredMaximumLength);
        ShareEnum.WriteResumeHandle(ndr, ResumeHandle);
        return ndr.ToArray();
    }

    public static NetShareEnumRequest Decode(ReadOnlySpan<byte> stub)
    {
        var ndr = new NdrReader(stub);
        var server = ndr.UInt32() == 0 ? "" : ndr.String();
        var level = ndr.UInt32();
        ndr.UInt32();
        if (ndr.UInt32() != 0)
        {
            ndr.UInt32();
            ndr.UInt32();
        }

        return new NetShareEnumRequest
        {
            ServerName = server,
            Level = level,
            PreferredMaximumLength = ndr.UInt32(),
            ResumeHandle = ndr.UInt32() == 0 ? null : ndr.UInt32(),
        };
    }
}

internal static class ShareEnum
{
    public static void WriteResumeHandle(NdrWriter ndr, uint? handle)
    {
        if (handle is { } value)
        {
            ndr.Pointer();
            ndr.UInt32(value);
        }
        else
        {
            ndr.UInt32(0);
        }
    }
}

/// <summary>NetrShareEnum response, at information level 1.</summary>
public sealed record NetShareEnumResponse
{
    public IReadOnlyList<ShareInfo1> Shares { get; init; } = [];

    public uint TotalEntries { get; init; }

    public uint? ResumeHandle { get; init; }

    /// <summary>Win32 error code (0 for success).</summary>
    public uint Status { get; init; }

    public byte[] Encode()
    {
        var ndr = new NdrWriter();
        ndr.UInt32(1); // Level
        ndr.UInt32(1); // union discriminant
        ndr.Pointer(); // SHARE_INFO_1_CONTAINER*
        ndr.UInt32((uint)Shares.Count); // EntriesRead
        if (Shares.Count == 0)
        {
            ndr.UInt32(0);
        }
        else
        {
            ndr.Pointer(); // Buffer
            ndr.UInt32((uint)Shares.Count); // conformance
        }

        foreach (var share in Shares)
        {
            ndr.Pointer(); // shi1_netname
            ndr.UInt32((uint)share.ShareType);
            ndr.Pointer(); // shi1_remark
        }

        foreach (var share in Shares)
        {
            ndr.String(share.Name);
            ndr.String(share.Remark);
        }

        ndr.UInt32(TotalEntries);
        ShareEnum.WriteResumeHandle(ndr, ResumeHandle);
        ndr.UInt32(Status);
        return ndr.ToArray();
    }

    public static NetShareEnumResponse Decode(ReadOnlySpan<byte> stub)
    {
        const string context = nameof(NetShareEnumResponse);
        var ndr = new NdrReader(stub);
        var level = ndr.UInt32();
        ndr.UInt32();
        var shares = new List<ShareInfo1>();
        if (ndr.UInt32() != 0)
        {
            if (level != 1)
            {
                throw Body.Unsupported(context, $"information level {level}");
            }

            var entries = ndr.UInt32();
            if (ndr.UInt32() != 0)
            {
                var count = ndr.UInt32();
                if (count != entries)
                {
                    throw Body.Invalid(context, "EntriesRead", "does not match the array size");
                }

                // Each entry takes 12 bytes: the count, from the server, cannot reserve more than the reply holds.
                if (count > stub.Length / 12)
                {
                    throw Body.Invalid(context, "EntriesRead", "more than the reply holds");
                }

                var pointers = new (uint Name, uint Type, uint Remark)[count];
                for (var i = 0; i < pointers.Length; i++)
                {
                    pointers[i] = (ndr.UInt32(), ndr.UInt32(), ndr.UInt32());
                }

                foreach (var (name, type, remark) in pointers)
                {
                    shares.Add(new ShareInfo1(
                        name == 0 ? "" : ndr.String(), (ShareTypes)type, remark == 0 ? "" : ndr.String()));
                }
            }
        }

        return new NetShareEnumResponse
        {
            Shares = shares,
            TotalEntries = ndr.UInt32(),
            ResumeHandle = ndr.UInt32() == 0 ? null : ndr.UInt32(),
            Status = ndr.UInt32(),
        };
    }
}
