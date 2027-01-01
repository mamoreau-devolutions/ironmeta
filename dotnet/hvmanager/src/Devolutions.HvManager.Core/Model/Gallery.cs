using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Devolutions.HvManager.Core;

// The gallery of Quick Create: lists of virtual machines to download, that their publishers keep on the web.

/// <summary>What the gallery offers to this host.</summary>
public sealed record Gallery
{
    public IReadOnlyList<GalleryImage> Images { get; init; } = [];

    /// <summary>Why something is missing.</summary>
    public IReadOnlyList<string> Problems { get; init; } = [];

    /// <summary>What is free where the host keeps its virtual hard disks; null when it does not tell.</summary>
    public ulong? FreeBytes { get; init; }
}

/// <summary>A system that is ready to use, on a virtual hard disk.</summary>
public sealed record GalleryImage
{
    public string Name { get; init; } = "";

    public string Publisher { get; init; } = "";

    public string Version { get; init; } = "";

    public string Locale { get; init; } = "";

    /// <summary>The date of the last change, as the list has it.</summary>
    public string Updated { get; init; } = "";

    public string Description { get; init; } = "";

    /// <summary>More facts, each with its name.</summary>
    public IReadOnlyList<(string Name, string Value)> Details { get; init; } = [];

    public GalleryFile Disk { get; init; } = new();

    /// <summary>The disk in <see cref="Disk"/>, when that is a ZIP archive.</summary>
    public string? ArchiveEntry { get; init; }

    /// <summary>What the disk needs on top of the download.</summary>
    public ulong DiskSpace { get; init; }

    public bool HasSecureBoot { get; init; }

    /// <summary>Whether enhanced sessions go through a Hyper-V socket.</summary>
    public bool UsesHyperVSocket { get; init; }

    public BootSource? BootSource { get; init; }

    public GalleryFile? Picture { get; init; }

    /// <summary>The first version of Windows that it is for.</summary>
    public IReadOnlyList<uint>? FirstHost { get; init; }

    /// <summary>The last version of Windows that it is for.</summary>
    public IReadOnlyList<uint>? LastHost { get; init; }

    /// <summary>Whether it is for a host of this version.</summary>
    public bool Suits(IReadOnlyList<uint> host)
    {
        ArgumentNullException.ThrowIfNull(host);
        return (FirstHost is null || GalleryVersions.Compare(FirstHost, host) <= 0)
            && (LastHost is null || GalleryVersions.Compare(LastHost, host) >= 0);
    }

    /// <summary>What should be free before it is downloaded.</summary>
    public ulong NeededBytes() => Disk.SizeBytes > ulong.MaxValue - DiskSpace ? ulong.MaxValue : Disk.SizeBytes + DiskSpace;

    internal static GalleryImage FromJson(JsonElement image)
    {
        static HvException Missing(string name) => HvException.InvalidInput($"An image of the gallery has no {name}.");
        string Required(string name) => GalleryJson.TextOf(image, name) is { Length: > 0 } text ? text : throw Missing(name);

        var disk = GalleryJson.Member(image, "disk") ?? throw Missing("disk");
        var config = GalleryJson.Member(image, "config");
        GalleryFile? picture = null;
        foreach (var name in (string[])["symbol", "thumbnail", "logo"])
        {
            if (GalleryJson.Member(image, name) is { } file && GalleryFile.TryFromJson(file) is { } found)
            {
                picture = found;
                break;
            }
        }

        var transport = GalleryJson.TextOf(config, "enhancedSessionTransportType");
        var details = GalleryJson.Member(image, "details") is { ValueKind: JsonValueKind.Array } list
            ? list.EnumerateArray().Select(d => (GalleryJson.TextOf(d, "name"), GalleryJson.TextOf(d, "value"))).ToList()
            : [];
        var description = GalleryJson.Member(image, "description") switch
        {
            { ValueKind: JsonValueKind.Array } parts => string.Concat(parts.EnumerateArray().Select(GalleryJson.Text)),
            { } other => GalleryJson.Text(other),
            null => "",
        };
        var diskSpace = GalleryJson.Member(image, "requirements") is { } needs
            && ulong.TryParse(GalleryJson.TextOf(needs, "diskSpace"), NumberStyles.None, CultureInfo.InvariantCulture, out var space)
                ? space
                : 0;
        return new GalleryImage
        {
            Name = Required("name"),
            Publisher = Required("publisher"),
            Version = GalleryJson.TextOf(image, "version"),
            Locale = GalleryJson.TextOf(image, "locale"),
            Updated = GalleryJson.TextOf(image, "lastUpdated"),
            Description = description,
            Details = details,
            Disk = GalleryFile.FromJson(disk),
            ArchiveEntry = GalleryJson.TextOf(disk, "archiveRelativePath") is { Length: > 0 } entry ? entry : null,
            DiskSpace = diskSpace,
            HasSecureBoot = GalleryJson.TextOf(config, "secureBoot").Equals("true", StringComparison.OrdinalIgnoreCase),
            UsesHyperVSocket = transport.Equals("HvSocket", StringComparison.OrdinalIgnoreCase) || transport == "1",
            BootSource = GalleryJson.Member(config, "boot") is { } boot ? BootSource.FromJson(boot) : null,
            Picture = picture,
            FirstHost = GalleryVersions.Parse(GalleryJson.TextOf(image, "minHostVersion")),
            LastHost = GalleryVersions.Parse(GalleryJson.TextOf(image, "maxHostVersion")),
        };
    }
}

/// <summary>A file on the web.</summary>
public sealed record GalleryFile
{
    public string Uri { get; init; } = "";

    /// <summary>In small hexadecimal digits.</summary>
    public string Sha256 { get; init; } = "";

    /// <summary>0 until it is known.</summary>
    public ulong SizeBytes { get; init; }

    /// <summary>Where a download is kept: under its hash, so that it serves again.</summary>
    public string LocalPath()
    {
        var end = Uri.IndexOfAny(['?', '#']);
        var address = end < 0 ? Uri : Uri[..end];
        var dot = address.LastIndexOf('.');
        var extension = dot < 0 ? null : address[(dot + 1)..];
        if (extension is null || extension.Length > 4 || !extension.All(char.IsAsciiLetterOrDigit))
        {
            extension = "bin";
        }

        return System.IO.Path.Join(System.IO.Path.GetTempPath(), $"hvmanager-gallery-{Sha256}.{extension.ToLowerInvariant()}");
    }

    internal static GalleryFile? TryFromJson(JsonElement file)
    {
        try
        {
            return FromJson(file);
        }
        catch (HvException)
        {
            return null;
        }
    }

    internal static GalleryFile FromJson(JsonElement file)
    {
        var uri = GalleryJson.TextOf(file, "uri");
        var hash = GalleryJson.TextOf(file, "hash");
        var colon = hash.IndexOf(':', StringComparison.Ordinal);
        var sha256 = colon >= 0 && hash[..colon].Equals("sha256", StringComparison.OrdinalIgnoreCase)
            ? hash[(colon + 1)..].ToLowerInvariant()
            : "";

        // It becomes a part of the name of a file.
        var isHash = sha256.Length == 64 && sha256.All(char.IsAsciiHexDigit);
        if (uri.Length == 0 || !isHash)
        {
            throw HvException.InvalidInput($"A file of the gallery has no address or no SHA-256 hash: '{uri}'.");
        }

        return new GalleryFile { Uri = uri, Sha256 = sha256 };
    }
}

/// <summary>What the firmware starts from, when it is not a device of the virtual machine.</summary>
public sealed record BootSource
{
    /// <summary><c>BootSourceType</c> of <c>Msvm_BootSourceSettingData</c>.</summary>
    public uint Kind { get; init; }

    public string Location { get; init; } = "";

    public string DevicePath { get; init; } = "";

    public string Description { get; init; } = "";

    internal static BootSource FromJson(JsonElement boot)
    {
        var kind = GalleryJson.TextOf(boot, "bootSourceType");
        var devicePath = GalleryJson.TextOf(boot, "firmwareDevicePath");
        var location = GalleryJson.TextOf(boot, "otherLocation");
        return new BootSource
        {
            Kind = kind.ToLowerInvariant() switch
            {
                "drive" => 1,
                "network" => 2,
                "file" => 3,
                var other => uint.TryParse(other, NumberStyles.None, CultureInfo.InvariantCulture, out var code) ? code : 0,
            },
            Location = location.Length == 0 ? devicePath : location,
            DevicePath = devicePath,
            Description = GalleryJson.TextOf(boot, "bootSourceDescription"),
        };
    }
}

/// <summary>The numbers of a version, such as 10, 0 and 26100.</summary>
public static class GalleryVersions
{
    public static IReadOnlyList<uint>? Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var parts = new List<uint>();
        foreach (var part in text.Trim().Split('.'))
        {
            if (!uint.TryParse(part, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number))
            {
                return null;
            }

            parts.Add(number);
        }

        return parts;
    }

    /// <summary>Compares the numbers in order; a version that is the start of another is before it.</summary>
    public static int Compare(IReadOnlyList<uint> first, IReadOnlyList<uint> second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        for (var i = 0; i < Math.Min(first.Count, second.Count); i++)
        {
            if (first[i] != second[i])
            {
                return first[i].CompareTo(second[i]);
            }
        }

        return first.Count.CompareTo(second.Count);
    }
}

public static class GalleryLists
{
    /// <summary>Read a list of images. Those that are not valid are left out, with the reasons.</summary>
    public static (IReadOnlyList<GalleryImage> Images, IReadOnlyList<string> Problems) ParseGallery(ReadOnlySpan<byte> bytes)
    {
        JsonDocument document;
        try
        {
            // The list of Microsoft has commas before the end of its arrays, which JSON does not allow.
            document = JsonDocument.Parse(Decode(bytes), new JsonDocumentOptions { AllowTrailingCommas = true });
        }
        catch (JsonException e)
        {
            throw HvException.Json(e);
        }

        using (document)
        {
            if (GalleryJson.Member(document.RootElement, "images") is not { ValueKind: JsonValueKind.Array } images)
            {
                throw HvException.InvalidInput("The gallery has no list of images.");
            }

            var (valid, problems) = (new List<GalleryImage>(), new List<string>());
            foreach (var image in images.EnumerateArray())
            {
                try
                {
                    valid.Add(GalleryImage.FromJson(image));
                }
                catch (HvException e)
                {
                    problems.Add(e.Message);
                }
            }

            return (valid, problems);
        }
    }

    /// <summary>Text in UTF-8, or in UTF-16 with a mark at its start.</summary>
    private static string Decode(ReadOnlySpan<byte> bytes) => bytes switch
    {
        [0xFF, 0xFE, ..] => Encoding.Unicode.GetString(bytes[2..(bytes.Length - (bytes.Length % 2))]),
        [0xFE, 0xFF, ..] => Encoding.BigEndianUnicode.GetString(bytes[2..(bytes.Length - (bytes.Length % 2))]),
        [0xEF, 0xBB, 0xBF, ..] => Encoding.UTF8.GetString(bytes[3..]),
        _ => Encoding.UTF8.GetString(bytes),
    };
}

internal static class GalleryJson
{
    /// <summary>A member of an object, whatever the case of its name; null when it is absent or null.</summary>
    public static JsonElement? Member(JsonElement? value, string name)
    {
        if (value is not { ValueKind: JsonValueKind.Object } found)
        {
            return null;
        }

        foreach (var member in found.EnumerateObject())
        {
            if (member.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return member.Value.ValueKind == JsonValueKind.Null ? null : member.Value;
            }
        }

        return null;
    }

    public static string TextOf(JsonElement? value, string name) => Member(value, name) is { } member ? Text(member) : "";

    /// <summary>The lists have numbers and booleans as such, or as texts.</summary>
    public static string Text(JsonElement value) =>
        value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.GetRawText();
}
