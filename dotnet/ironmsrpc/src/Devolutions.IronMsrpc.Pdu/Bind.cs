using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary>
/// A presentation context (<c>p_cont_elem_t</c>): an interface and the transfer syntaxes the client proposes for it.
/// </summary>
/// <param name="ContextId"><c>p_cont_id</c>, which requests name to select the context.</param>
public sealed record ContextElement(ushort ContextId, SyntaxId AbstractSyntax, params SyntaxId[] TransferSyntaxes)
{
    /// <summary>
    /// The extra context that offers bind time feature negotiation for an interface (MS-RPCE 3.3.1.5.3): it follows the
    /// context of the same interface, with a single transfer syntax that carries the features.
    /// </summary>
    public static ContextElement ForBindTimeFeatures(
        ushort contextId, SyntaxId abstractSyntax, BindTimeFeatures features) =>
        new(contextId, abstractSyntax, SyntaxId.ForBindTimeFeatures(features));
}

/// <summary>The body of a bind or alter_context PDU (C706 12.6.4.3, 12.6.4.1).</summary>
public sealed class Bind(PacketType packetType = PacketType.Bind) : PduBody
{
    /// <summary>Fragment size the Windows RPC runtime offers, and a good default.</summary>
    public const ushort DefaultMaxFragment = 5840;

    /// <summary>Smallest fragment size a peer must accept (C706 12.6.3.1 <c>MustRecvFragSize</c>).</summary>
    public const ushort MinMaxFragment = 1432;

    public override PacketType PacketType => packetType;

    public ushort MaxTransmitFragment { get; init; } = DefaultMaxFragment;

    public ushort MaxReceiveFragment { get; init; } = DefaultMaxFragment;

    /// <summary>0 to create a new association group, or the group to join.</summary>
    public uint AssociationGroupId { get; init; }

    public IReadOnlyList<ContextElement> Contexts { get; init; } = [];

    /// <summary>The bind time features the client offers, if one of its contexts negotiates them.</summary>
    public BindTimeFeatures? BindTimeFeatures =>
        Contexts.Select(c => c.TransferSyntaxes is [var only] ? only.BindTimeFeatures : null)
            .FirstOrDefault(features => features is not null);

    internal static Bind Decode(ref WireReader reader, PacketType type)
    {
        var transmit = reader.ReadUInt16LittleEndian();
        var receive = reader.ReadUInt16LittleEndian();
        var group = reader.ReadUInt32LittleEndian();
        var count = reader.ReadByte();
        reader.Skip(3);
        var contexts = new List<ContextElement>();
        for (var i = 0; i < count; i++)
        {
            var id = reader.ReadUInt16LittleEndian();
            var syntaxes = new SyntaxId[reader.ReadByte()];
            reader.Skip(1);
            var abstractSyntax = SyntaxId.Read(ref reader);
            for (var j = 0; j < syntaxes.Length; j++)
            {
                syntaxes[j] = SyntaxId.Read(ref reader);
            }

            contexts.Add(new ContextElement(id, abstractSyntax, syntaxes));
        }

        return new Bind(type)
        {
            MaxTransmitFragment = transmit,
            MaxReceiveFragment = receive,
            AssociationGroupId = group,
            Contexts = contexts,
        };
    }

    internal override void Encode(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(MaxTransmitFragment);
        writer.WriteUInt16LittleEndian(MaxReceiveFragment);
        writer.WriteUInt32LittleEndian(AssociationGroupId);
        writer.WriteByte(Count8(Contexts.Count, "n_context_elem"));
        writer.WriteZeros(3);
        foreach (var context in Contexts)
        {
            writer.WriteUInt16LittleEndian(context.ContextId);
            writer.WriteByte(Count8(context.TransferSyntaxes.Length, "n_transfer_syn"));
            writer.WriteByte(0);
            context.AbstractSyntax.Write(writer);
            foreach (var syntax in context.TransferSyntaxes)
            {
                syntax.Write(writer);
            }
        }
    }
}

/// <summary><c>p_cont_def_result_t</c>: the outcome of a presentation context.</summary>
public enum ContextResultCode : ushort
{
    Acceptance = 0,
    UserRejection = 1,
    ProviderRejection = 2,

    /// <summary>The answer to a bind time feature negotiation context (MS-RPCE 2.2.2.4).</summary>
    NegotiateAck = 3,
}

/// <summary><c>p_provider_reason_t</c>: why a presentation context was rejected.</summary>
public enum ProviderReason : ushort
{
    NotSpecified = 0,
    AbstractSyntaxNotSupported = 1,
    ProposedTransferSyntaxesNotSupported = 2,
    LocalLimitExceeded = 3,
}

/// <summary>The server's answer to one presentation context (<c>p_result_t</c>), in the order of the bind.</summary>
/// <param name="Reason">
/// A <see cref="ProviderReason"/> when the context is rejected, the <see cref="Pdu.BindTimeFeatures"/> the server supports
/// for a <see cref="ContextResultCode.NegotiateAck"/>, 0 otherwise.
/// </param>
/// <param name="TransferSyntax">The accepted transfer syntax (nil for a rejection or a feature negotiation).</param>
public readonly record struct ContextResult(ContextResultCode Result, ushort Reason, SyntaxId TransferSyntax)
{
    public bool IsAccepted => Result == ContextResultCode.Acceptance;

    /// <summary>The bind time features the server supports, when this answers a feature negotiation context.</summary>
    public BindTimeFeatures? BindTimeFeatures =>
        Result == ContextResultCode.NegotiateAck ? (BindTimeFeatures)(byte)Reason : null;

    public static ContextResult Accepted(SyntaxId transferSyntax) =>
        new(ContextResultCode.Acceptance, 0, transferSyntax);

    public static ContextResult Rejected(ProviderReason reason) =>
        new(ContextResultCode.ProviderRejection, (ushort)reason, default);

    /// <summary>The answer to a bind time feature negotiation context.</summary>
    public static ContextResult NegotiateAck(BindTimeFeatures features) =>
        new(ContextResultCode.NegotiateAck, (byte)features, default);
}

/// <summary>The body of a bind_ack or alter_context_resp PDU (C706 12.6.4.4, 12.6.4.2).</summary>
public sealed class BindAck(PacketType packetType = PacketType.BindAck) : PduBody
{
    public override PacketType PacketType => packetType;

    public ushort MaxTransmitFragment { get; init; } = Bind.DefaultMaxFragment;

    public ushort MaxReceiveFragment { get; init; } = Bind.DefaultMaxFragment;

    public uint AssociationGroupId { get; init; }

    /// <summary>
    /// <c>sec_addr</c>: the server's port (such as <c>135</c> or <c>\PIPE\lsass</c>). Empty in an alter_context_resp.
    /// </summary>
    public string SecondaryAddress { get; init; } = "";

    public IReadOnlyList<ContextResult> Results { get; init; } = [];

    /// <summary>The bind time features the server supports, if it answered a feature negotiation context.</summary>
    public BindTimeFeatures? BindTimeFeatures =>
        Results.Select(r => r.BindTimeFeatures).FirstOrDefault(features => features is not null);

    internal static BindAck Decode(ref WireReader reader, PacketType type)
    {
        var transmit = reader.ReadUInt16LittleEndian();
        var receive = reader.ReadUInt16LittleEndian();
        var group = reader.ReadUInt32LittleEndian();
        var address = reader.ReadBytes(reader.ReadUInt16LittleEndian());
        var end = address.IndexOf((byte)0);

        // p_result_list is aligned to 4 bytes from the start of the PDU.
        reader.Skip(PaddingTo4(reader.Position));
        var count = reader.ReadByte();
        reader.Skip(3);
        var results = new List<ContextResult>();
        for (var i = 0; i < count; i++)
        {
            results.Add(new ContextResult(
                (ContextResultCode)reader.ReadUInt16LittleEndian(),
                reader.ReadUInt16LittleEndian(),
                SyntaxId.Read(ref reader)));
        }

        return new BindAck(type)
        {
            MaxTransmitFragment = transmit,
            MaxReceiveFragment = receive,
            AssociationGroupId = group,
            SecondaryAddress = Encoding.UTF8.GetString(end < 0 ? address : address[..end]),
            Results = results,
        };
    }

    internal override void Encode(WireWriter writer)
    {
        var start = writer.Length;
        writer.WriteUInt16LittleEndian(MaxTransmitFragment);
        writer.WriteUInt16LittleEndian(MaxReceiveFragment);
        writer.WriteUInt32LittleEndian(AssociationGroupId);
        if (SecondaryAddress.Length == 0)
        {
            writer.WriteUInt16LittleEndian(0);
        }
        else
        {
            var address = Encoding.UTF8.GetBytes(SecondaryAddress);
            writer.WriteUInt16LittleEndian(checked((ushort)(address.Length + 1)));
            writer.WriteBytes(address);
            writer.WriteByte(0);
        }

        writer.WriteZeros(PaddingTo4(writer.Length - start));
        writer.WriteByte(Count8(Results.Count, "n_results"));
        writer.WriteZeros(3);
        foreach (var result in Results)
        {
            writer.WriteUInt16LittleEndian((ushort)result.Result);
            writer.WriteUInt16LittleEndian(result.Reason);
            result.TransferSyntax.Write(writer);
        }
    }
}

/// <summary><c>provider_reject_reason</c> of a bind_nak (C706 12.6.3.1, MS-RPCE 2.2.2.5).</summary>
public enum RejectReason : ushort
{
    NotSpecified = 0,
    TemporaryCongestion = 1,
    LocalLimitExceeded = 2,
    CalledPaddrUnknown = 3,
    ProtocolVersionNotSupported = 4,
    DefaultContextNotSupported = 5,
    UserDataNotReadable = 6,
    NoPsapAvailable = 7,
    AuthenticationTypeNotRecognized = 8,
    InvalidChecksum = 9,
}

/// <summary>The body of a bind_nak PDU (MS-RPCE 2.2.2.9).</summary>
public sealed class BindNak : PduBody
{
    /// <summary>The signature that marks extended error information in a bind_nak (MS-RPCE 2.2.1.1.2).</summary>
    public static readonly Guid ExtendedErrorSignature = new("90740320-fad0-11d3-82d7-009027b130ab");

    public override PacketType PacketType => PacketType.BindNak;

    public RejectReason RejectReason { get; init; }

    /// <summary>The protocol versions the server supports (<c>p_rt_versions_supported_t</c>).</summary>
    public IReadOnlyList<(byte Major, byte Minor)> Versions { get; init; } = [];

    /// <summary>The extended error information blob (MS-EERR) that follows the signature, if any.</summary>
    public byte[]? ExtendedError { get; init; }

    internal static BindNak Decode(ref WireReader reader)
    {
        var reason = (RejectReason)reader.ReadUInt16LittleEndian();

        // Some servers end the PDU after the reason.
        var count = reader.IsEmpty ? 0 : reader.ReadByte();
        var versions = new List<(byte, byte)>();
        for (var i = 0; i < count; i++)
        {
            versions.Add((reader.ReadByte(), reader.ReadByte()));
        }

        // The signature follows the versions, aligned to 4 bytes as a UUID is; look for it there and right after the
        // versions. Anything else after the versions is padding.
        var padding = PaddingTo4(reader.Position);
        var rest = reader.ReadBytes(reader.Remaining);
        return new BindNak
        {
            RejectReason = reason,
            Versions = versions,
            ExtendedError = AfterSignature(rest, padding) ?? AfterSignature(rest, 0),
        };
    }

    internal override void Encode(WireWriter writer)
    {
        var start = writer.Length;
        writer.WriteUInt16LittleEndian((ushort)RejectReason);
        writer.WriteByte(Count8(Versions.Count, "n_protocols"));
        foreach (var (major, minor) in Versions)
        {
            writer.WriteByte(major);
            writer.WriteByte(minor);
        }

        if (ExtendedError is not null)
        {
            writer.WriteZeros(PaddingTo4(writer.Length - start));
            writer.WriteGuid(ExtendedErrorSignature);
            writer.WriteBytes(ExtendedError);
        }
    }

    private static byte[]? AfterSignature(ReadOnlySpan<byte> bytes, int offset) =>
        bytes.Length >= offset + 16 && new Guid(bytes.Slice(offset, 16)) == ExtendedErrorSignature
            ? bytes[(offset + 16)..].ToArray()
            : null;
}
