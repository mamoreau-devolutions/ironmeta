using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary><c>EVENT_DESCRIPTOR</c> (MS-DTYP 2.3.1): which event of its publisher an event is.</summary>
public readonly record struct EventDescriptor(
    ushort Id, byte Version, byte Channel, byte Level, byte Opcode, ushort Task, ulong Keywords)
{
    internal byte[] Encode()
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, Id);
        bytes[2] = Version;
        bytes[3] = Channel;
        bytes[4] = Level;
        bytes[5] = Opcode;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), Task);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), Keywords);
        return bytes;
    }
}

/// <summary>The levels that Windows defines. A publisher may define others, from 16.</summary>
public enum WindowsEventLevel : byte
{
    /// <summary>No level: as information, for an event viewer.</summary>
    LogAlways = 0,
    Critical = 1,
    Error = 2,
    Warning = 3,
    Information = 4,
    Verbose = 5,
}

/// <summary>An event. What it leaves out is empty, zero or null.</summary>
public sealed class WindowsEvent
{
    private readonly EventElement _system;

    /// <param name="element">The <c>Event</c> element.</param>
    public WindowsEvent(EventElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        Element = element;
        _system = element.Element("System") ?? throw new WireFormatException("an event without a System element");
    }

    /// <summary>The <c>Event</c> element. Its <c>ToString</c> gives the XML of the event.</summary>
    public EventElement Element { get; }

    /// <summary>The name of the publisher, for <see cref="WindowsEventClient.OpenPublisherAsync"/>.</summary>
    public string ProviderName => Attribute("Provider", "Name") ?? "";

    public Guid? ProviderId => Id("Provider", "Guid");

    /// <summary>The name that a classic event source has besides its provider.</summary>
    public string? EventSourceName => Attribute("Provider", "EventSourceName");

    public ushort EventId => Number<ushort>(Text("EventID")) ?? 0;

    /// <summary>The high half of the identifier of a classic event.</summary>
    public ushort? Qualifiers => Number<ushort>(Attribute("EventID", "Qualifiers"));

    public byte Version => Number<byte>(Text("Version")) ?? 0;

    public WindowsEventLevel Level => (WindowsEventLevel)(Number<byte>(Text("Level")) ?? 0);

    public ushort Task => Number<ushort>(Text("Task")) ?? 0;

    public byte Opcode => Number<byte>(Text("Opcode")) ?? 0;

    public ulong Keywords
    {
        get
        {
            var text = Text("Keywords").Trim();
            text = text.StartsWith("0x", StringComparison.Ordinal) ? text[2..] : text;
            return ulong.TryParse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value)
                ? value
                : 0;
        }
    }

    /// <summary>When the event was logged, in UTC.</summary>
    public DateTime? TimeCreated => DateTime.TryParseExact(
        Attribute("TimeCreated", "SystemTime"),
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
        CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
        out var time)
        ? time
        : null;

    /// <summary>The number of the event in its log.</summary>
    public ulong? RecordId => Number<ulong>(Text("EventRecordID"));

    public Guid? ActivityId => Id("Correlation", "ActivityID");

    public Guid? RelatedActivityId => Id("Correlation", "RelatedActivityID");

    public uint? ProcessId => Number<uint>(Attribute("Execution", "ProcessID"));

    public uint? ThreadId => Number<uint>(Attribute("Execution", "ThreadID"));

    public string Channel => Text("Channel");

    public string ComputerName => Text("Computer");

    /// <summary>The SID of the user, as text.</summary>
    public string? UserId => Attribute("Security", "UserID");

    /// <summary>
    /// The values in the order in which the message refers to them (<c>%1</c>, <c>%2</c>...): the <c>Data</c> elements of
    /// <c>EventData</c>, or the innermost elements of <c>UserData</c>.
    /// </summary>
    public IReadOnlyList<string> Values => Element.Element("EventData") is { } data
        ? [.. data.Elements.Where(e => e.Name == "Data").Select(e => e.Text)]
        : [.. Element.Element("UserData")?.Elements.SelectMany(e => e.Leaves()) ?? []];

    /// <summary>
    /// The descriptor that the server finds the message of the event with. An event does not tell the number of its
    /// channel, which is 0 here.
    /// </summary>
    public EventDescriptor Descriptor => new(EventId, Version, 0, (byte)Level, Opcode, Task, Keywords);

    /// <summary>Reads the BinXml of an event (<see cref="EventRecord.BinXml"/>).</summary>
    public static WindowsEvent Decode(ReadOnlySpan<byte> binXml) =>
        new(WindowsEvents.BinXml.Decode(binXml));

    /// <summary>The XML of the event.</summary>
    public override string ToString() => Element.ToString();

    private static T? Number<T>(string? text)
        where T : struct, IUnsignedNumber<T> =>
        T.TryParse(text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null;

    private string? Attribute(string element, string name) => _system.Element(element)?.Attribute(name);

    private string Text(string element) => _system.Element(element)?.Text ?? "";

    private Guid? Id(string element, string name) =>
        Guid.TryParse(Attribute(element, name), out var id) ? id : null;
}
