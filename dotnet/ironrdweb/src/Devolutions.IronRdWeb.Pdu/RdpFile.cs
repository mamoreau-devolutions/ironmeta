using System.Globalization;
using System.Text;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>A line of an <see cref="RdpFile"/>: a setting, or what is none.</summary>
public sealed class RdpLine
{
    /// <summary>Values that are not for a log.</summary>
    private static readonly string[] Secrets = ["password 51", "gatewayaccesstoken", "signature", "clearmodepassword"];

    private RdpLine(string text, string? name, char kind, string value, long? integer)
    {
        Text = text;
        Name = name;
        Kind = kind;
        Value = value;
        Integer = integer;
    }

    /// <summary>The whole line, with its value, which can be a secret.</summary>
    public string Text { get; }

    /// <summary>The name of the setting, also of one whose value cannot be read; null for what is not a setting.</summary>
    public string? Name { get; }

    /// <summary>
    /// <c>i</c> for a number, <c>s</c> for text, <c>b</c> for bytes in hexadecimal, or 0 when the value is not what its type
    /// says.
    /// </summary>
    public char Kind { get; }

    public string Value { get; }

    /// <summary>The value, with the kind <c>i</c>.</summary>
    public long? Integer { get; }

    /// <summary>The line without a value that is a secret.</summary>
    public override string ToString() => Secrets.Any(Is) ? $"{Name}:***" : Text;

    internal static RdpLine Parse(string line)
    {
        var parts = line.Split(':', 3);
        if (parts.Length < 3)
        {
            return new RdpLine(line, null, '\0', line, null);
        }

        var name = parts[0].Trim();
        switch (parts[1].Trim())
        {
            case "i" or "I" when long.TryParse(
                parts[2].Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number):
                return Of(name, number);
            case "s" or "S":
                return Of(name, 's', parts[2]);
            case "b" or "B":
                return Of(name, 'b', parts[2]);
            default:
                return new RdpLine(line, name, '\0', parts[2], null);
        }
    }

    internal static RdpLine Of(string name, long value)
    {
        var text = value.ToString(CultureInfo.InvariantCulture);
        return new RdpLine($"{name}:i:{text}", name, 'i', text, value);
    }

    internal static RdpLine Of(string name, char kind, string value) =>
        new($"{name}:{kind}:{value}", name, kind, value, null);

    internal bool Is(string name) => name.Equals(Name, StringComparison.OrdinalIgnoreCase);
}

/// <summary>The signature of a <c>.rdp</c> file, which nobody checked.</summary>
/// <param name="Scope">The settings that it covers, by the names of the tools of Windows, such as <c>Full Address</c>.</param>
/// <param name="Value">Base64: 12 bytes, then a detached PKCS #7 message.</param>
public sealed record RdpSignature(IReadOnlyList<string> Scope, string Value);

/// <summary>A <c>.rdp</c> file: its lines in their order, also those that are not known.</summary>
/// <remarks>
/// Names are compared without their case. Of a setting that is there twice, the last one counts, and <c>Set</c> leaves only
/// one. Not thread-safe.
/// </remarks>
public sealed class RdpFile
{
    /// <summary>The longest <c>.rdp</c> file that is read: some have a certificate chain in them.</summary>
    public const int MaxLength = 1024 * 1024;

    private const int MaxLines = 10_000;

    private readonly List<RdpLine> _lines = [];

    public IReadOnlyList<RdpLine> Lines => _lines;

    public RdpEncoding Encoding { get; set; }

    /// <summary>What is known of the settings.</summary>
    public RdpSettings Settings => RdpSettings.Read(this);

    /// <summary>
    /// The signature, which is <b>not checked</b>: that it is there says nothing about who wrote the file.
    /// </summary>
    public RdpSignature? Signature => Text("signature") is { } value
        ? new RdpSignature(
            (Text("signscope") ?? string.Empty)
                .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries),
            value)
        : null;

    /// <summary>Whether it has a signature, which is not checked.</summary>
    public bool IsSigned => Text("signature") is not null;

    /// <summary>The token for the RD gateway: a secret.</summary>
    public string? GatewayAccessToken => Text("gatewayaccesstoken");

    /// <summary>Reads a file in UTF-8, or in UTF-16 with its mark.</summary>
    /// <exception cref="FeedException">It is no text, or too long.</exception>
    public static RdpFile Parse(ReadOnlySpan<byte> file)
    {
        if (file.Length > MaxLength)
        {
            throw FeedException.TooLarge("the .rdp file", MaxLength);
        }

        var (encoding, text) = FileText.Decode(".rdp file", file);

        // Text ends there for a program in C.
        if (text.Contains('\0', StringComparison.Ordinal))
        {
            throw FeedException.Malformed(".rdp file", "a control character");
        }

        var parsed = new RdpFile { Encoding = encoding };
        foreach (var line in text.Split('\r', '\n'))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            if (parsed._lines.Count == MaxLines)
            {
                throw FeedException.Malformed(".rdp file", $"more than {MaxLines} lines");
            }

            parsed._lines.Add(RdpLine.Parse(line));
        }

        return parsed;
    }

    /// <summary>The number of a setting, or null.</summary>
    public long? Integer(string name) => Get(name)?.Integer;

    /// <summary>Whether a setting is not 0, or null.</summary>
    public bool? Flag(string name) => Integer(name) is { } value ? value != 0 : null;

    /// <summary>
    /// The text of a setting. Null also for an empty one: files have many of them, for what is not set.
    /// </summary>
    public string? Text(string name) => Get(name) is { Kind: 's', Value: { Length: > 0 } value } ? value : null;

    /// <summary>The last line with this setting whose value can be read.</summary>
    public RdpLine? Get(string name) => _lines.FindLast(line => line.Kind != '\0' && line.Is(name));

    /// <summary>
    /// Replaces the setting where it is, or adds it at the end. A signature does not cover the new value: see
    /// <see cref="RemoveSignature"/>.
    /// </summary>
    /// <exception cref="ArgumentException">The name or the value does not fit a line.</exception>
    public void Set(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (HasBreak(value))
        {
            throw new ArgumentException("The value does not fit a line of a .rdp file.", nameof(value));
        }

        Set(name, known => RdpLine.Of(known, 's', value));
    }

    /// <inheritdoc cref="Set(string, string)"/>
    public void Set(string name, long value) => Set(name, known => RdpLine.Of(known, value));

    /// <inheritdoc cref="Set(string, string)"/>
    public void Set(string name, bool value) => Set(name, value ? 1 : 0);

    /// <summary>Whether it was there.</summary>
    public bool Remove(string name) => _lines.RemoveAll(line => line.Is(name)) > 0;

    /// <summary>For a file that was changed: its signature is no longer right, and Windows refuses such a file.</summary>
    public void RemoveSignature()
    {
        Remove("signature");
        Remove("signscope");
    }

    /// <summary>The file, its secrets included.</summary>
    public byte[] ToArray() => FileText.Encode(Encoding, ToText());

    /// <summary>The text of the file, its secrets included.</summary>
    public string ToText()
    {
        var text = new StringBuilder();
        foreach (var line in _lines)
        {
            text.Append(line.Text).Append("\r\n");
        }

        return text.ToString();
    }

    /// <summary>The lines, without the values that are secrets.</summary>
    public override string ToString() => string.Join(Environment.NewLine, _lines);

    private static bool HasBreak(string text) => text.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0;

    private void Set(string name, Func<string, RdpLine> line)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name.Contains(':', StringComparison.Ordinal) || HasBreak(name))
        {
            throw new ArgumentException("The name does not fit a line of a .rdp file.", nameof(name));
        }

        var index = _lines.FindIndex(other => other.Is(name));
        if (index < 0)
        {
            _lines.Add(line(name));
            return;
        }

        var kept = line(_lines[index].Name ?? name);
        _lines[index] = kept;
        _lines.RemoveAll(other => other != kept && other.Is(name));
    }
}
