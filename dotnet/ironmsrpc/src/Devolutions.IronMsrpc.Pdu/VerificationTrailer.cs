using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary><c>rpc_sec_vt_header2</c>: the fields of the request header.</summary>
public readonly record struct VerificationHeader(
    byte PacketType, uint DataRepresentation, uint CallId, ushort ContextId, ushort Opnum);

/// <summary>
/// The verification trailer of a request (MS-RPCE 2.2.2.13): what the security provider does not protect (the header bit
/// that offered header signing, the presentation context the bind negotiated, the request header), restated inside the stub,
/// where packet integrity or privacy covers it. It follows the stub data, 4-byte aligned, and precedes the authentication
/// padding: a header of eight signature octets, then at most one of each command, the last of which carries
/// <see cref="CommandEnd"/>.
/// </summary>
public sealed class VerificationTrailer
{
    /// <summary><c>SEC_VT_COMMAND_BITMASK_1</c>.</summary>
    public const ushort CommandBitmask1 = 0x0001;

    /// <summary><c>SEC_VT_COMMAND_PCONTEXT</c>.</summary>
    public const ushort CommandPresentationContext = 0x0002;

    /// <summary><c>SEC_VT_COMMAND_HEADER2</c>.</summary>
    public const ushort CommandHeader2 = 0x0003;

    /// <summary><c>SEC_VT_COMMAND_END</c>: set on the last command.</summary>
    public const ushort CommandEnd = 0x4000;

    /// <summary><c>SEC_VT_MUST_PROCESS_COMMAND</c>: a server that does not know the command rejects the request.</summary>
    public const ushort CommandMustProcess = 0x8000;

    /// <summary>
    /// <c>CLIENT_SUPPORT_HEADER_SIGNING</c> of <see cref="Bitmask"/>: the bind carried
    /// <see cref="PfcFlags.SupportHeaderSign"/>.
    /// </summary>
    public const uint ClientSupportHeaderSigning = 0x0000_0001;

    /// <summary>The command type: the low 14 bits.</summary>
    private const ushort CommandType = 0x3FFF;

    /// <summary>
    /// How far from the end of the stub a trailer is looked for: its known commands take 80 bytes in all. Without a bound, a
    /// stub full of signatures would take a time quadratic in its size.
    /// </summary>
    private const int MaxTrailer = 4096;

    private const int BitmaskLength = 4;
    private const int PresentationContextLength = 2 * SyntaxId.Size;
    private const int Header2Length = 16;

    /// <summary>The signature that starts a verification trailer.</summary>
    public static ReadOnlySpan<byte> Signature => [0x8a, 0xe3, 0x13, 0x71, 0x02, 0xf4, 0x36, 0x71];

    /// <summary><c>rpc_sec_vt_bitmask</c>: <see cref="ClientSupportHeaderSigning"/> or 0.</summary>
    public uint? Bitmask { get; init; }

    /// <summary>
    /// <c>rpc_sec_vt_pcontext</c>: the interface and transfer syntax of the request's presentation context.
    /// </summary>
    public (SyntaxId Interface, SyntaxId TransferSyntax)? PresentationContext { get; init; }

    /// <summary><c>rpc_sec_vt_header2</c>.</summary>
    public VerificationHeader? Header { get; init; }

    /// <summary>The commands this library does not know, with their flags, in order.</summary>
    public IReadOnlyList<ushort> Unknown { get; init; } = [];

    public bool IsEmpty => Bitmask is null && PresentationContext is null && Header is null && Unknown.Count == 0;

    /// <summary>
    /// A command this library does not know carries <see cref="CommandMustProcess"/>: the request is to be rejected.
    /// </summary>
    public bool HasUnknownMandatoryCommand => Unknown.Any(command => (command & CommandMustProcess) != 0);

    /// <summary>
    /// The stub followed by the trailer: padding to 4 bytes, the signature and the known commands. The stub alone when there
    /// is no command.
    /// </summary>
    public byte[] AppendTo(ReadOnlySpan<byte> stub)
    {
        var last = Header is not null ? CommandHeader2
            : PresentationContext is not null ? CommandPresentationContext
            : Bitmask is not null ? CommandBitmask1
            : (ushort)0;
        if (last == 0)
        {
            return stub.ToArray();
        }

        var writer = new WireWriter(stub.Length + 96);
        writer.WriteBytes(stub);
        writer.WriteZeros(-stub.Length & 3);
        writer.WriteBytes(Signature);
        if (Bitmask is { } bits)
        {
            WriteCommand(writer, CommandBitmask1, last, BitmaskLength);
            writer.WriteUInt32LittleEndian(bits);
        }

        if (PresentationContext is { } context)
        {
            WriteCommand(writer, CommandPresentationContext, last, PresentationContextLength);
            context.Interface.Write(writer);
            context.TransferSyntax.Write(writer);
        }

        if (Header is { } header)
        {
            WriteCommand(writer, CommandHeader2, last, Header2Length);
            writer.WriteByte(header.PacketType);
            writer.WriteZeros(3);
            writer.WriteUInt32LittleEndian(header.DataRepresentation);
            writer.WriteUInt32LittleEndian(header.CallId);
            writer.WriteUInt16LittleEndian(header.ContextId);
            writer.WriteUInt16LittleEndian(header.Opnum);
        }

        return writer.ToArray();
    }

    /// <summary>
    /// Finds the verification trailer at the end of a request's stub (authentication padding removed): a signature at a
    /// 4-byte aligned offset whose commands end, with <see cref="CommandEnd"/>, exactly where the stub ends.
    /// <para>
    /// The server cannot know where the stub data ends before it unmarshals the parameters, so this searches the last 4 KiB
    /// backwards (MS-RPCE 2.2.2.13 asks servers to search rather than assume a position).
    /// </para>
    /// </summary>
    /// <param name="offset">The offset of the signature, where the stub data ends (with its alignment padding).</param>
    /// <returns>The trailer, or null without one.</returns>
    public static VerificationTrailer? Find(ReadOnlySpan<byte> stub, out int offset)
    {
        var last = stub.Length - Signature.Length;
        var first = Math.Max(stub.Length - MaxTrailer, 0);
        for (offset = last - (last & 3); last >= 0 && offset >= first; offset -= 4)
        {
            if (stub[offset..].StartsWith(Signature)
                && TryDecodeCommands(stub[(offset + Signature.Length)..]) is { } trailer)
            {
                return trailer;
            }
        }

        offset = stub.Length;
        return null;
    }

    /// <summary>
    /// Decodes the commands after the signature; null unless they end with <see cref="CommandEnd"/> at the end of
    /// <paramref name="input"/>. Without exceptions: this runs at every offset of stub data that looks like a trailer.
    /// </summary>
    private static VerificationTrailer? TryDecodeCommands(ReadOnlySpan<byte> input)
    {
        uint? bitmask = null;
        (SyntaxId, SyntaxId)? context = null;
        VerificationHeader? header = null;
        var unknown = new List<ushort>();
        var reader = new WireReader(input);
        while (true)
        {
            if (reader.Remaining < 4)
            {
                return null;
            }

            var command = reader.ReadUInt16LittleEndian();
            var length = reader.ReadUInt16LittleEndian();
            if (length > reader.Remaining)
            {
                return null;
            }

            var body = new WireReader(reader.ReadBytes(length));
            switch (command & CommandType)
            {
                // Each at most once.
                case CommandBitmask1 when length == BitmaskLength && bitmask is null:
                    bitmask = body.ReadUInt32LittleEndian();
                    break;
                case CommandPresentationContext when length == PresentationContextLength && context is null:
                    context = (SyntaxId.Read(ref body), SyntaxId.Read(ref body));
                    break;
                case CommandHeader2 when length == Header2Length && header is null:
                    var type = body.ReadByte();
                    body.Skip(3);
                    header = new VerificationHeader(
                        type,
                        body.ReadUInt32LittleEndian(),
                        body.ReadUInt32LittleEndian(),
                        body.ReadUInt16LittleEndian(),
                        body.ReadUInt16LittleEndian());
                    break;
                case CommandBitmask1 or CommandPresentationContext or CommandHeader2:
                    return null;
                default:
                    unknown.Add(command);
                    break;
            }

            if ((command & CommandEnd) != 0)
            {
                break;
            }
        }

        return reader.IsEmpty
            ? new VerificationTrailer
            {
                Bitmask = bitmask,
                PresentationContext = context,
                Header = header,
                Unknown = unknown,
            }
            : null;
    }

    private static void WriteCommand(WireWriter writer, ushort command, ushort last, int length)
    {
        writer.WriteUInt16LittleEndian(command == last ? (ushort)(command | CommandEnd) : command);
        writer.WriteUInt16LittleEndian((ushort)length);
    }
}
