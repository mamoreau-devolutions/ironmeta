using System.Globalization;
using System.Text;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>What a server publishes for one user (<c>ResourceCollection</c> of MS-TSWP).</summary>
/// <remarks>
/// The URLs in it are as the server wrote them, relative or not: <see cref="FeedSession.File"/> resolves them.
/// </remarks>
public sealed record Feed
{
    /// <summary>The XML namespace of a feed.</summary>
    public const string Namespace = "http://schemas.microsoft.com/ts/2007/05/tswf";

    /// <summary>The longest feed that is read. One resource takes some 2 KiB.</summary>
    public const int MaxLength = 16 * 1024 * 1024;

    /// <summary>
    /// The longest time after which a client gets its feed again (MS-TSWP section 2.2.4). The protocol has no pages and no
    /// hint of the server when to come back.
    /// </summary>
    public static TimeSpan RefreshInterval { get; } = TimeSpan.FromHours(24);

    public required SchemaVersion Version { get; init; }

    public DateTimeOffset? Published { get; init; }

    /// <summary>One, says the specification; the schema allows more.</summary>
    public IReadOnlyList<FeedPublisher> Publishers { get; init; } = [];

    public IEnumerable<FeedResource> Resources => Publishers.SelectMany(publisher => publisher.Resources);

    /// <summary>Reads the XML. What the schema does not have is left out.</summary>
    /// <exception cref="FeedException">It is no feed, or one that is refused.</exception>
    public static Feed Parse(ReadOnlySpan<byte> document)
    {
        if (document.Length > MaxLength)
        {
            throw FeedException.TooLarge("the feed", MaxLength);
        }

        var root = XmlTree.Parse(FileText.Decode("feed", document).Text, Namespace);
        if (root.Name != "ResourceCollection")
        {
            throw FeedException.Malformed("feed", $"it starts with {root.Name}");
        }

        var version = root.Text("SchemaVersion");
        return new Feed
        {
            Version = SchemaVersion.Parse(version) is { Major: 1 or 2 } known
                ? known
                : throw FeedException.Malformed("feed", $"the schema version \"{version}\" is not known"),
            Published = root.Time("PubDate"),

            // The specification has the reconnection and the folder at the root, its schema and its examples here.
            Publishers =
            [
                .. root.Named("Publisher").Select(publisher => new FeedPublisher
                {
                    Id = publisher.Text("ID"),
                    Name = publisher.Text("Name"),
                    Description = publisher.Text("Description"),
                    LastUpdated = publisher.Time("LastUpdated"),
                    SupportsReconnect = publisher.Flag("SupportsReconnect") ?? root.Flag("SupportsReconnect"),
                    DisplayFolder = publisher.Attribute("DisplayFolder") ?? root.Attribute("DisplayFolder"),
                    SubFolders = ReadFolders(publisher, "SubFolders"),
                    Resources = [.. publisher.List("Resources", "Resource").Select(ReadResource)],
                    TerminalServers =
                    [
                        .. publisher.List("TerminalServers", "TerminalServer").Select(server =>
                            new FeedTerminalServer(server.Text("ID"), server.Text("Name"), server.Time("LastUpdated"))),
                    ],
                }),
            ],
        };
    }

    /// <summary>The XML, with what <see cref="Version"/> has.</summary>
    public string ToXml()
    {
        var writer = new FeedXmlWriter();
        writer.Start("ResourceCollection")
            .Time("PubDate", Published)
            .Attribute("SchemaVersion", Version.ToString())
            .Attribute("xmlns", Namespace);
        foreach (var publisher in Publishers)
        {
            WritePublisher(writer, publisher);
        }

        writer.End();
        return writer.ToString();
    }

    private static FeedResource ReadResource(XmlTree element) => new()
    {
        Id = element.Attribute("ID") ?? throw FeedException.Malformed("feed", "a resource without an ID"),
        Alias = element.Text("Alias"),
        Title = element.Text("Title"),
        Kind = element.Text("Type"),
        LastUpdated = element.Time("LastUpdated"),
        Executable = element.Text("ExecutableName"),
        ShowByDefault = element.Flag("ShowByDefault") ?? true,
        Icons = ReadIcons(element, "Icons"),
        FileExtensions =
        [
            .. element.List("FileExtensions", "FileExtension").Select(extension => new FeedFileExtension
            {
                Name = extension.Text("Name"),
                PrimaryHandler = extension.Flag("PrimaryHandler"),
                Icons = ReadIcons(extension, "FileAssociationIcons"),
            }),
        ],
        Folders = ReadFolders(element, "Folders"),
        Hosts =
        [
            .. element.List("HostingTerminalServers", "HostingTerminalServer").Select(host => new FeedHost(
                host.Named("TerminalServerRef").FirstOrDefault()?.Text("Ref") ?? string.Empty,
                host.Named("ResourceFile").FirstOrDefault() is { } file
                    ? new FeedFile(file.Attribute("FileExtension") ?? ".rdp", file.Text("URL"))
                    : null)),
        ],
    };

    private static List<string> ReadFolders(XmlTree element, string list) =>
        [.. element.List(list, "Folder").Select(folder => folder.Attribute("Name")).OfType<string>()];

    private static List<FeedIcon> ReadIcons(XmlTree element, string list) =>
    [
        .. element.Named(list)
            .SelectMany(icons => icons.Children)
            .Where(icon => icon.Name is "Icon" or "IconRaw" || FeedIcon.Side(icon.Name) is not null)
            .Select(icon => new FeedIcon
            {
                Element = icon.Name,
                Dimensions = ReadDimensions(icon.Text("Dimensions")),
                FileType = icon.Text("FileType"),
                Url = icon.Text("FileURL"),
            }),
    ];

    private static (int Width, int Height)? ReadDimensions(string text)
    {
        var parts = text.Split('x', 'X');
        return parts.Length == 2 && Read(parts[0], out var width) && Read(parts[1], out var height)
            ? (width, height)
            : null;

        static bool Read(string text, out int value) =>
            int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static void WriteFolders(FeedXmlWriter writer, string list, IReadOnlyList<string> folders)
    {
        writer.Start(list);
        foreach (var folder in folders)
        {
            writer.Start("Folder").Attribute("Name", folder).End();
        }

        writer.End();
    }

    /// <summary>In the order of the schema: raw, by size, others.</summary>
    private static void WriteIcons(FeedXmlWriter writer, string list, IReadOnlyList<FeedIcon> icons)
    {
        if (icons.Count == 0)
        {
            return;
        }

        string[] names = ["IconRaw", "Icon16", "Icon32", "Icon48", "Icon64", "Icon100", "Icon256"];
        writer.Start(list);
        var named = names.SelectMany(name => icons.Where(icon => icon.Element == name));
        var others = icons.Where(icon => !names.Contains(icon.Element));
        foreach (var icon in named.Concat(others))
        {
            writer.Start(names.Contains(icon.Element) ? icon.Element : "Icon");
            if ((icon.Dimensions ?? (icon.Pixels is { } side ? (side, side) : null)) is var (width, height))
            {
                writer.Attribute("Dimensions", string.Create(CultureInfo.InvariantCulture, $"{width}x{height}"));
            }

            writer.Text("FileType", icon.FileType).Text("FileURL", icon.Url).End();
        }

        writer.End();
    }

    private void WritePublisher(FeedXmlWriter writer, FeedPublisher publisher)
    {
        writer.Start("Publisher")
            .Time("LastUpdated", publisher.LastUpdated)
            .Attribute("Name", publisher.Name)
            .Attribute("ID", publisher.Id)
            .Attribute("Description", publisher.Description);
        if (Version >= SchemaVersion.V2_0)
        {
            writer.Flag("SupportsReconnect", publisher.SupportsReconnect);
            if (publisher.DisplayFolder is { } folder)
            {
                writer.Attribute("DisplayFolder", folder);
                WriteFolders(writer, "SubFolders", publisher.SubFolders);
            }
        }

        writer.Start("Resources");
        foreach (var resource in publisher.Resources)
        {
            WriteResource(writer, resource);
        }

        writer.End().Start("TerminalServers");
        foreach (var server in publisher.TerminalServers)
        {
            writer.Start("TerminalServer")
                .Attribute("ID", server.Id)
                .Attribute("Name", server.Name)
                .Time("LastUpdated", server.LastUpdated)
                .End();
        }

        writer.End().End();
    }

    private void WriteResource(FeedXmlWriter writer, FeedResource resource)
    {
        var hasFolders = Version >= SchemaVersion.V2_0;
        writer.Start("Resource")
            .Attribute("ID", resource.Id)
            .Attribute("Alias", resource.Alias)
            .Attribute("Title", resource.Title)
            .Time("LastUpdated", resource.LastUpdated)
            .Text("Type", resource.Kind)
            .Text("ExecutableName", resource.Executable)
            .Flag("ShowByDefault", Version >= SchemaVersion.V2_1 ? resource.ShowByDefault : null);
        WriteIcons(writer, "Icons", resource.Icons);
        writer.Start("FileExtensions");
        foreach (var extension in resource.FileExtensions)
        {
            writer.Start("FileExtension").Attribute("Name", extension.Name);
            if (hasFolders)
            {
                writer.Flag("PrimaryHandler", extension.PrimaryHandler);
                WriteIcons(writer, "FileAssociationIcons", extension.Icons);
            }

            writer.End();
        }

        writer.End();
        if (hasFolders)
        {
            WriteFolders(writer, "Folders", resource.Folders);
        }

        writer.Start("HostingTerminalServers");
        foreach (var host in resource.Hosts)
        {
            writer.Start("HostingTerminalServer");
            if (host.File is { } file)
            {
                writer.Start("ResourceFile").Attribute("FileExtension", file.Extension).Text("URL", file.Url).End();
            }

            writer.Start("TerminalServerRef").Attribute("Ref", host.TerminalServer).End().End();
        }

        writer.End().End();
    }
}

/// <summary>Writes elements with attributes, indented: the same bytes as the Rust side.</summary>
internal sealed class FeedXmlWriter
{
    private readonly StringBuilder _out = new("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n");
    private readonly Stack<string> _open = [];

    /// <summary>The start tag is not closed yet.</summary>
    private bool _isStarted;

    public FeedXmlWriter Start(string name)
    {
        if (_isStarted)
        {
            _out.Append(">\r\n");
        }

        _out.Append(' ', 2 * _open.Count).Append('<').Append(name);
        _open.Push(name);
        _isStarted = true;
        return this;
    }

    public FeedXmlWriter Attribute(string name, string value)
    {
        _out.Append(' ').Append(name).Append("=\"");
        foreach (var rune in value.EnumerateRunes())
        {
            _ = rune.Value switch
            {
                '<' => _out.Append("&lt;"),
                '>' => _out.Append("&gt;"),
                '&' => _out.Append("&amp;"),
                '"' => _out.Append("&quot;"),
                '\t' => _out.Append("&#9;"),
                '\n' => _out.Append("&#10;"),
                '\r' => _out.Append("&#13;"),

                // No XML can have these. Half a surrogate is one already.
                < ' ' or 0xFFFE or 0xFFFF => _out.Append('\uFFFD'),
                _ => _out.Append(rune.ToString()),
            };
        }

        _out.Append('"');
        return this;
    }

    /// <summary>Leaves out an empty value.</summary>
    public FeedXmlWriter Text(string name, string value) => value.Length > 0 ? Attribute(name, value) : this;

    public FeedXmlWriter Flag(string name, bool? value) =>
        value is { } known ? Attribute(name, known ? "true" : "false") : this;

    public FeedXmlWriter Time(string name, DateTimeOffset? value) =>
        value is { } known ? Attribute(name, FeedTime.Format(known)) : this;

    public FeedXmlWriter End()
    {
        var name = _open.Pop();
        if (_isStarted)
        {
            _isStarted = false;
            _out.Append(" />\r\n");
        }
        else
        {
            _out.Append(' ', 2 * _open.Count).Append("</").Append(name).Append(">\r\n");
        }

        return this;
    }

    /// <inheritdoc/>
    public override string ToString() => _out.ToString();
}
