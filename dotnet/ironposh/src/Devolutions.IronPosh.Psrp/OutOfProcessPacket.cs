using System.Xml;

namespace Devolutions.IronPosh.Psrp;

/// <summary>The kinds of <see cref="OutOfProcessPacket"/>.</summary>
public enum OutOfProcessPacketKind
{
    Data,
    DataAck,
    Command,
    CommandAck,
    Close,
    CloseAck,
    Signal,
    SignalAck,
}

/// <summary>The streams of a <see cref="OutOfProcessPacketKind.Data"/> packet.</summary>
public enum PsrpStream
{
    Default,

    /// <summary>The client's answers to host calls, which go ahead of input that waits.</summary>
    PromptResponse,
}

/// <summary>
/// A line of the framing PowerShell uses over a pair of streams: the standard ones of <c>pwsh -s</c>, those of its SSH
/// subsystem, and named pipes and Hyper-V sockets. Microsoft does not specify it; its source code
/// (<c>OutOfProcTransportManager.cs</c>) does.
/// </summary>
/// <param name="Kind">The kind.</param>
/// <param name="Id">The pipeline; empty for the session.</param>
/// <param name="Stream">The stream of the data.</param>
/// <param name="Data">The fragments; empty except for <see cref="OutOfProcessPacketKind.Data"/>.</param>
public sealed record OutOfProcessPacket(
    OutOfProcessPacketKind Kind, Guid Id, PsrpStream Stream = PsrpStream.Default, ReadOnlyMemory<byte> Data = default)
{
    /// <summary>As large as the fragments in a packet may be: what PowerShell itself uses.</summary>
    public const int MaxFragmentSize = 32 * 1024;

    /// <summary>The line, without its end.</summary>
    public string Encode() => Kind == OutOfProcessPacketKind.Data
        ? $"<Data Stream='{Stream}' PSGuid='{Id:D}'>{Convert.ToBase64String(Data.Span)}</Data>"
        : $"<{Kind} PSGuid='{Id:D}' />";

    /// <exception cref="PsrpException">
    /// The line is not a packet. A shell that prints something when it starts, or a program that writes to the console,
    /// does this.
    /// </exception>
    public static OutOfProcessPacket Decode(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        try
        {
            using var reader = XmlReader.Create(
                new StringReader(line),
                new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            reader.MoveToContent();
            if (reader.NodeType != XmlNodeType.Element || Parse(reader.LocalName) is not { } kind
                || !Guid.TryParse(reader.GetAttribute("PSGuid"), out var id))
            {
                throw Unexpected(line, null);
            }

            if (kind != OutOfProcessPacketKind.Data)
            {
                return new OutOfProcessPacket(kind, id);
            }

            var stream = reader.GetAttribute("Stream") switch
            {
                nameof(PsrpStream.PromptResponse) => PsrpStream.PromptResponse,
                _ => PsrpStream.Default,
            };
            return new OutOfProcessPacket(
                kind, id, stream, Convert.FromBase64String(reader.ReadElementContentAsString()));
        }
        catch (Exception e) when (e is XmlException or FormatException)
        {
            throw Unexpected(line, e);
        }
    }

    private static OutOfProcessPacketKind? Parse(string name) => name switch
    {
        "Data" => OutOfProcessPacketKind.Data,
        "DataAck" => OutOfProcessPacketKind.DataAck,
        "Command" => OutOfProcessPacketKind.Command,
        "CommandAck" => OutOfProcessPacketKind.CommandAck,
        "Close" => OutOfProcessPacketKind.Close,
        "CloseAck" => OutOfProcessPacketKind.CloseAck,
        "Signal" => OutOfProcessPacketKind.Signal,
        "SignalAck" => OutOfProcessPacketKind.SignalAck,
        _ => null,
    };

    /// <summary>With the start of the line, which tells what printed it.</summary>
    private static PsrpException Unexpected(string line, Exception? inner)
    {
        // A packet that is cut has data in it, which is nobody's business.
        var text = line.StartsWith("<Data", StringComparison.Ordinal) ? "<Data..." : line.Length > 100 ? line[..100] + "..." : line;
        var message = $"PowerShell sent something that is not a packet: {text}";
        return inner is null ? new PsrpException(message) : new PsrpException(message, inner);
    }

    public override string ToString() => $"{Kind} {Id} ({Data.Length} bytes)";
}
