using System.Globalization;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>
/// The version of the XML schema: 1.1, 2.0 and 2.1 are known. Any other 1.x or 2.x is read as those.
/// </summary>
public readonly record struct SchemaVersion(ushort Major, ushort Minor) : IComparable<SchemaVersion>
{
    public static SchemaVersion V1_1 { get; } = new(1, 1);

    /// <summary>Folders, file types and reconnection.</summary>
    public static SchemaVersion V2_0 { get; } = new(2, 0);

    /// <summary><see cref="FeedResource.ShowByDefault"/>.</summary>
    public static SchemaVersion V2_1 { get; } = new(2, 1);

    public static bool operator <(SchemaVersion left, SchemaVersion right) => left.CompareTo(right) < 0;

    public static bool operator >(SchemaVersion left, SchemaVersion right) => left.CompareTo(right) > 0;

    public static bool operator <=(SchemaVersion left, SchemaVersion right) => left.CompareTo(right) <= 0;

    public static bool operator >=(SchemaVersion left, SchemaVersion right) => left.CompareTo(right) >= 0;

    /// <inheritdoc/>
    public int CompareTo(SchemaVersion other) => (Major, Minor).CompareTo((other.Major, other.Minor));

    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}");

    internal static SchemaVersion? Parse(string text)
    {
        var parts = text.Trim().Split('.', 2);
        ushort minor = 0;
        return ushort.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major)
            && (parts.Length == 1
                || ushort.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out minor))
            ? new SchemaVersion(major, minor)
            : null;
    }
}

/// <summary>A workspace, as clients show it (<c>Publisher</c>).</summary>
public sealed record FeedPublisher
{
    /// <summary>A GUID or the name of the server: it stays the same.</summary>
    public required string Id { get; init; }

    public string Name { get; init; } = string.Empty;

    public string Description { get; init; } = string.Empty;

    public DateTimeOffset? LastUpdated { get; init; }

    /// <summary>The server can be asked for the sessions to connect again (MS-RDWR).</summary>
    public bool? SupportsReconnect { get; init; }

    /// <summary>Only the resources of this folder are in the feed.</summary>
    public string? DisplayFolder { get; init; }

    /// <summary>The folders in <see cref="DisplayFolder"/>.</summary>
    public IReadOnlyList<string> SubFolders { get; init; } = [];

    public IReadOnlyList<FeedResource> Resources { get; init; } = [];

    public IReadOnlyList<FeedTerminalServer> TerminalServers { get; init; } = [];
}

/// <summary>A program or a desktop.</summary>
public sealed record FeedResource
{
    /// <summary>A <see cref="Kind"/>.</summary>
    public const string RemoteApp = "RemoteApp";

    /// <summary>A <see cref="Kind"/>.</summary>
    public const string Desktop = "Desktop";

    /// <summary>Unique in its publisher, and the same in the next feed.</summary>
    public required string Id { get; init; }

    /// <summary>The name that the server knows it by.</summary>
    public string Alias { get; init; } = string.Empty;

    /// <summary>The name for the user.</summary>
    public string Title { get; init; } = string.Empty;

    /// <summary>
    /// <see cref="RemoteApp"/> or <see cref="Desktop"/>, or what else a server says (<c>Type</c>).
    /// </summary>
    public string Kind { get; init; } = RemoteApp;

    public DateTimeOffset? LastUpdated { get; init; }

    public string Executable { get; init; } = string.Empty;

    /// <summary>False for what a client offers in a list, and does not install by itself.</summary>
    public bool ShowByDefault { get; init; } = true;

    public IReadOnlyList<FeedIcon> Icons { get; init; } = [];

    public IReadOnlyList<FeedFileExtension> FileExtensions { get; init; } = [];

    /// <summary>Such as <c>/Office</c>. Empty for the root, <c>/</c>.</summary>
    public IReadOnlyList<string> Folders { get; init; } = [];

    public IReadOnlyList<FeedHost> Hosts { get; init; } = [];

    /// <summary>The title, or what else there is.</summary>
    public string Name => Title.Length > 0 ? Title : Alias.Length > 0 ? Alias : Id;

    /// <summary>The first <c>.rdp</c> file.</summary>
    public FeedFile? RdpFile =>
        Hosts.Select(host => host.File).FirstOrDefault(file => file is { IsRdp: true, Url.Length: > 0 });

    /// <summary>
    /// The icon that is best shown with <paramref name="pixels"/> a side: the smallest one that is large enough, else the
    /// largest one, else the raw one, which has several sizes in it.
    /// </summary>
    public FeedIcon? Icon(int pixels)
    {
        var sized = Icons.Where(icon => icon.Pixels is not null).ToList();
        return sized.Where(icon => icon.Pixels >= pixels).MinBy(icon => icon.Pixels)
            ?? sized.MaxBy(icon => icon.Pixels)
            ?? (Icons.Count > 0 ? Icons[0] : null);
    }
}

/// <summary>An icon. <see cref="Raw"/> and <see cref="Square"/> make the usual ones.</summary>
public sealed record FeedIcon
{
    /// <summary>
    /// The element that the icon has in the feed: <c>IconRaw</c>, a file that can have several sizes, <c>Icon16</c> to
    /// <c>Icon256</c>, or <c>Icon</c>, whose size is in <see cref="Dimensions"/>.
    /// </summary>
    public required string Element { get; init; }

    public (int Width, int Height)? Dimensions { get; init; }

    /// <summary><c>Ico</c> or <c>Png</c>.</summary>
    public string FileType { get; init; } = string.Empty;

    public required string Url { get; init; }

    /// <summary>The side of the square.</summary>
    internal int? Pixels => Side(Element) ?? (Element == "Icon" && Dimensions is var (width, height)
        ? Math.Min(width, height)
        : null);

    public static FeedIcon Raw(string fileType, string url) =>
        new() { Element = "IconRaw", FileType = fileType, Url = url };

    public static FeedIcon Square(int pixels, string fileType, string url) => new()
    {
        Element = string.Create(CultureInfo.InvariantCulture, $"Icon{pixels}"),
        Dimensions = (pixels, pixels),
        FileType = fileType,
        Url = url,
    };

    /// <summary>The number in the name of the element.</summary>
    internal static int? Side(string element) =>
        element.StartsWith("Icon", StringComparison.Ordinal)
        && int.TryParse(element.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var side)
            ? side
            : null;
}

/// <summary>A file type that the program opens.</summary>
public sealed record FeedFileExtension
{
    /// <summary>With its dot: <c>.txt</c>.</summary>
    public required string Name { get; init; }

    public bool? PrimaryHandler { get; init; }

    public IReadOnlyList<FeedIcon> Icons { get; init; } = [];
}

/// <summary>A server that has the resource, and the file that starts it there (<c>HostingTerminalServer</c>).</summary>
/// <param name="TerminalServer">The <see cref="FeedTerminalServer.Id"/>.</param>
/// <param name="File">Null when the feed names none.</param>
public sealed record FeedHost(string TerminalServer, FeedFile? File);

/// <summary>A file of a resource.</summary>
/// <param name="Extension"><c>.rdp</c>; anything else is not downloaded.</param>
/// <param name="Url">As the server wrote it, relative or not.</param>
public sealed record FeedFile(string Extension, string Url)
{
    public bool IsRdp => Extension.Equals(".rdp", StringComparison.OrdinalIgnoreCase);

    public static FeedFile Rdp(string url) => new(".rdp", url);
}

/// <summary>A server of the farm.</summary>
public sealed record FeedTerminalServer(string Id, string Name, DateTimeOffset? LastUpdated = null);
