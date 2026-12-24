using System.Text;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>A line of a section that is neither empty nor a comment.</summary>
/// <param name="Key">The key of <c>key = value</c>, or null for a line without <c>=</c>.</param>
/// <param name="Value">The value, or the whole line. It has no spaces around it; quotes are part of it.</param>
public readonly record struct IniItem(string? Key, string Value);

/// <summary>
/// A file with sections and lines, such as <c>gpt.ini</c>, <c>scripts.ini</c> and <c>GptTmpl.inf</c>. It keeps every line,
/// also those that are not understood: a file that is read and written is the same to the byte, and a change touches only its
/// own line. As Windows does, it takes the first of two sections, or of two keys, with the same name, whatever their case.
/// </summary>
public sealed class IniFile
{
    private const string LineBreak = "\r\n";

    private List<Line> _lines = [];

    public IniFile(TextEncoding encoding)
    {
        Encoding = encoding;
    }

    public TextEncoding Encoding { get; }

    /// <summary>The names of the sections, in the order of the file.</summary>
    public IEnumerable<string> Sections => _lines.Select(line => SectionName(line.Text)).OfType<string>();

    /// <exception cref="WireFormatException">The file is too large, or its text is not valid.</exception>
    public static IniFile Parse(ReadOnlySpan<byte> bytes)
    {
        var (encoding, text) = FileText.Decode(bytes);
        var ini = new IniFile(encoding);
        for (var start = 0; start < text.Length;)
        {
            var length = text.AsSpan(start).IndexOfAny('\r', '\n');
            if (length < 0)
            {
                ini._lines.Add(new Line(text[start..], ""));
                break;
            }

            var end = start + length;
            var next = text[end] == '\r' && end + 1 < text.Length && text[end + 1] == '\n' ? end + 2 : end + 1;
            ini._lines.Add(new Line(text[start..end], text[end..next]));
            start = next;
        }

        return ini;
    }

    public byte[] ToBytes()
    {
        var text = new StringBuilder();
        foreach (var line in _lines)
        {
            text.Append(line.Text).Append(line.Ending);
        }

        return FileText.Encode(Encoding, text.ToString());
    }

    public bool HasSection(string section) => Range(section) is not null;

    /// <summary>What is in a section, without comments and empty lines.</summary>
    public IEnumerable<IniItem> Items(string section)
    {
        var (start, end) = Range(section) ?? default;
        return _lines.Take(start..end).Select(line => Item(line.Text)).OfType<IniItem>();
    }

    /// <summary>The value of a key.</summary>
    public string? Get(string section, string key)
    {
        foreach (var item in Items(section))
        {
            if (item.Key is not null && FileText.Same(item.Key, key))
            {
                return item.Value;
            }
        }

        return null;
    }

    /// <summary>
    /// Writes the value of a key: in its line, or in a new one at the end of the section, which is made when there is none.
    /// </summary>
    /// <exception cref="ArgumentException">It would not be read back as it is.</exception>
    public void Set(string section, string key, string value)
    {
        var line = $"{key}={value}";
        if (key.Length == 0 || Item(line) != new IniItem(key, value) || SectionName(line) is not null)
        {
            throw new ArgumentException($"The key '{key}' cannot have this value in an INI file.");
        }

        Check(section, line);
        var (start, end) = Range(section) ?? default;
        var style = "=";
        for (var index = start; index < end; index++)
        {
            var (text, ending) = _lines[index];
            if (Item(text) is not { Key: { } name } item)
            {
                continue;
            }

            var head = text.TrimEnd()[..^item.Value.Length];
            if (FileText.Same(name, key))
            {
                _lines[index] = new Line(head + value, ending);
                return;
            }

            if (head.EndsWith(" = ", StringComparison.Ordinal))
            {
                style = " = ";
            }
        }

        Append(section, $"{key}{style}{value}");
    }

    /// <summary>Adds a line at the end of a section, which is made when there is none.</summary>
    /// <exception cref="ArgumentException">It would not be read back as it is.</exception>
    public void AddLine(string section, string line)
    {
        if (Item(line) is null || SectionName(line) is not null || line.Trim() != line)
        {
            throw new ArgumentException($"The line '{line}' cannot be in an INI file.");
        }

        Check(section, line);
        Append(section, line);
    }

    /// <summary>Takes out what <paramref name="filter"/> finds in a section, and says how much that was.</summary>
    public int Remove(string section, Func<IniItem, bool> filter)
    {
        var (start, end) = Range(section) ?? default;
        var index = 0;
        return _lines.RemoveAll(line =>
        {
            var isHere = index >= start && index < end;
            index++;
            return isHere && Item(line.Text) is { } item && filter(item);
        });
    }

    /// <summary>Takes a key out of a section.</summary>
    public bool RemoveKey(string section, string key) =>
        Remove(section, item => item.Key is not null && FileText.Same(item.Key, key)) > 0;

    /// <summary>
    /// Writes each line that is neither empty nor a comment in another way. <paramref name="map"/> gets the name of the section.
    /// </summary>
    /// <exception cref="ArgumentException">A new line cannot be in the file.</exception>
    internal void MapLines(Func<string, string, string> map) => Change(() =>
    {
        var section = "";
        for (var index = 0; index < _lines.Count; index++)
        {
            var (text, ending) = _lines[index];
            if (SectionName(text) is { } name)
            {
                section = name;
            }
            else if (Item(text) is not null && map(section, text) is var line && line != text)
            {
                Check(section, line);
                _lines[index] = new Line(line, ending);
            }
        }
    });

    /// <summary>Does several changes, or none of them when one fails.</summary>
    internal void Change(Action change)
    {
        var before = _lines.ToList();
        try
        {
            change();
        }
        catch
        {
            _lines = before;
            throw;
        }
    }

    /// <summary>The name of the section that starts in this line.</summary>
    private static string? SectionName(string line)
    {
        line = line.TrimStart();
        return line.StartsWith('[') && line.IndexOf(']') is > 0 and var end ? line[1..end].Trim() : null;
    }

    /// <summary>
    /// Where the <c>=</c> between key and value is. One in a name in quotes, as the names of files and registry keys are, is
    /// not it.
    /// </summary>
    private static int Separator(string line)
    {
        var start = 0;
        if (line.StartsWith('"'))
        {
            start = line.IndexOf('"', 1);
            if (start < 0)
            {
                return -1;
            }
        }

        return line.IndexOf('=', start);
    }

    private static IniItem? Item(string line)
    {
        line = line.Trim();
        if (line.Length == 0 || line[0] == ';')
        {
            return null;
        }

        var at = Separator(line);
        return at < 0 ? new IniItem(null, line) : new IniItem(line[..at].TrimEnd(), line[(at + 1)..].TrimStart());
    }

    /// <summary>The first line after the header of a section, and the line after its last one.</summary>
    private (int Start, int End)? Range(string section)
    {
        var start = _lines.FindIndex(line => SectionName(line.Text) is { } name && FileText.Same(name, section)) + 1;
        if (start == 0)
        {
            return null;
        }

        var end = _lines.FindIndex(start, line => SectionName(line.Text) is not null);
        return (start, end < 0 ? _lines.Count : end);
    }

    /// <summary>Whether the section and the line are read back as they are.</summary>
    private void Check(string section, string line)
    {
        if (section.Length == 0 || SectionName($"[{section}]") != section)
        {
            throw new ArgumentException($"A section of an INI file cannot have the name '{section}'.");
        }

        foreach (var text in (string[])[section, line])
        {
            if (text.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
            {
                throw new ArgumentException("A line of an INI file cannot have a line break or a NUL.");
            }

            if (Encoding == TextEncoding.Ansi && !Ascii.IsValid(text))
            {
                throw new ArgumentException("A character is not ASCII, and the code page of the file is not known.");
            }

            // Refuses half of a pair of surrogates.
            FileText.EncodeUtf16(text);
        }
    }

    private void Append(string section, string text)
    {
        if (Range(section) is not var (start, end))
        {
            Insert(_lines.Count, $"[{section}]");
            start = end = _lines.Count;
        }

        // Before the empty lines that end the section.
        while (end > start && string.IsNullOrWhiteSpace(_lines[end - 1].Text))
        {
            end--;
        }

        Insert(end, text);
    }

    private void Insert(int at, string text)
    {
        if (at > 0 && _lines[at - 1].Ending.Length == 0)
        {
            _lines[at - 1] = _lines[at - 1] with { Ending = LineBreak };
        }

        _lines.Insert(at, new Line(text, LineBreak));
    }

    /// <summary>The ending is empty at the end of the file.</summary>
    private readonly record struct Line(string Text, string Ending);
}
