using System.Buffers;
using System.Globalization;
using System.Text;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>A link to the policy, for whoever restores it: links are not part of a policy.</summary>
/// <param name="Container">The distinguished name of the site, domain or organizational unit.</param>
/// <param name="Order">From 1, the strongest.</param>
public sealed record BackupLink(string Container, int Order, uint Options);

/// <summary>
/// One policy, complete: its attributes, its files, and where it was linked.
/// <para>
/// In a folder it is <c>backup.ini</c>, which has the attributes, the links and the list of files, and below <c>Files</c> the
/// files of SYSVOL as they were. This is a format of our own, and not that of the Group Policy Management Console.
/// </para>
/// </summary>
public sealed class PolicyBackup
{
    private const string Index = "backup.ini";
    private const string Folder = @"Files\";
    private const string Base64 = "base64:";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly SearchValues<char> AttributeCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-;.");

    /// <summary>The distinguished name of the policy.</summary>
    public required string DistinguishedName { get; init; }

    /// <summary>The DNS name of its domain.</summary>
    public required string Domain { get; init; }

    /// <summary>The domain controller that both halves were read from.</summary>
    public required string Controller { get; init; }

    /// <summary>When it was made, to the second.</summary>
    public required DateTimeOffset Created { get; init; }

    /// <summary>The attributes, one item for each value.</summary>
    public required IReadOnlyList<(string Name, byte[] Value)> Attributes { get; init; }

    public IReadOnlyList<BackupLink> Links { get; init; } = [];

    public required PolicyFiles Files { get; init; }

    /// <summary>
    /// The versions in the directory and in SYSVOL. Null without a <c>gpt.ini</c>. When they are not the same, the domain
    /// controller had only one half of a change.
    /// </summary>
    /// <exception cref="WireFormatException">One of them cannot be read.</exception>
    public GpoVersions? Versions =>
        Files.GptIni is { } ini ? new GpoVersions(ToContainer().Version, ini.Version) : null;

    /// <summary>The object of the policy, from its attributes.</summary>
    /// <exception cref="WireFormatException">An attribute cannot be understood.</exception>
    public GroupPolicyContainer ToContainer() => GroupPolicyContainer.FromAttributes(DistinguishedName, Attributes);

    /// <summary>
    /// The files of the backup, with their paths in its folder. Write them in this order, into a new folder: the last one is
    /// the index, without which a folder is no backup.
    /// </summary>
    /// <exception cref="ArgumentException">An attribute has a name that none can have.</exception>
    public IReadOnlyList<PolicyFile> ToFiles()
    {
        var index = new IniFile(TextEncoding.Utf8);
        index.Set("Backup", "Format", "1");
        index.Set("Backup", "DistinguishedName", Encode(DistinguishedName));
        index.Set("Backup", "Domain", Encode(Domain));
        index.Set("Backup", "Controller", Encode(Controller));
        index.Set("Backup", "Created", Text(Created.ToUnixTimeSeconds()));
        foreach (var (name, value) in Attributes)
        {
            if (name.Length == 0 || name.AsSpan().ContainsAnyExcept(AttributeCharacters))
            {
                throw new ArgumentException($"An attribute cannot have the name '{name}'.");
            }

            index.AddLine("Attributes", $"{name}={Encode(value)}");
        }

        foreach (var link in Links)
        {
            index.AddLine("Links", $"{Text(link.Order)},{Text(link.Options)}={Encode(link.Container)}");
        }

        foreach (var folder in Files.Folders)
        {
            index.AddLine("Folders", $"Folder={Encode(folder)}");
        }

        foreach (var file in Files.Files)
        {
            index.AddLine("Files", $"{Text(file.Data.Length)}={Encode(file.Path)}");
        }

        return
        [
            .. Files.Files.Select(file => file with { Path = Folder + file.Path }),
            new PolicyFile(Index, index.ToBytes()),
        ];
    }

    /// <summary>Reads what <see cref="ToFiles"/> gave.</summary>
    /// <exception cref="WireFormatException">
    /// It is no backup, or a file is missing, new, or of another size.
    /// </exception>
    public static PolicyBackup FromFiles(IReadOnlyList<PolicyFile> files)
    {
        var data = files.FirstOrDefault(file => file.Path == Index)?.Data;
        var index = IniFile.Parse(data ?? throw new WireFormatException("A backup without its index."));
        if (index.Get("Backup", "Format") != "1")
        {
            throw new WireFormatException("A backup in another format.");
        }

        var found = new Dictionary<string, byte[]>();
        foreach (var file in files.Where(file => file.Path != Index))
        {
            if (!found.TryAdd(file.Path, file.Data))
            {
                throw new WireFormatException($"The backup has '{file.Path}' twice.");
            }
        }

        var known = new List<PolicyFile>();
        foreach (var (size, value) in Pairs(index, "Files"))
        {
            var path = DecodeText(value);
            known.Add(found.Remove(Folder + path, out var content) && content.Length == Number(size, int.MaxValue)
                ? new PolicyFile(path, content)
                : throw new WireFormatException($"The file '{path}' of the backup has changed."));
        }

        if (found.Count != 0)
        {
            throw new WireFormatException("The backup has more files than its index.");
        }

        var created = Number(Field(index, "Created"), DateTimeOffset.MaxValue.ToUnixTimeSeconds());
        return new PolicyBackup
        {
            DistinguishedName = Field(index, "DistinguishedName"),
            Domain = Field(index, "Domain"),
            Controller = Field(index, "Controller"),
            Created = DateTimeOffset.FromUnixTimeSeconds(created),
            Attributes = [.. Pairs(index, "Attributes").Select(pair => (pair.Key, Decode(pair.Value)))],
            Links = [.. Pairs(index, "Links").Select(ParseLink)],
            Files = new PolicyFiles(known, [.. Pairs(index, "Folders").Select(pair => DecodeText(pair.Value))]),
        };
    }

    private static BackupLink ParseLink((string Key, string Value) pair) => pair.Key.Split(',') is [var order, var options]
        ? new BackupLink(
            DecodeText(pair.Value), (int)Number(order, int.MaxValue), (uint)Number(options, uint.MaxValue))
        : throw new WireFormatException("A link of the backup.");

    private static IEnumerable<(string Key, string Value)> Pairs(IniFile index, string section) => index.Items(section).Select(
        item => (item.Key ?? throw new WireFormatException("A line of the index that is not known."), item.Value));

    private static string Field(IniFile index, string key) => DecodeText(
        index.Get("Backup", key) ?? throw new WireFormatException($"The index has no {key}."));

    private static string Text<T>(T number)
        where T : IFormattable => number.ToString(null, CultureInfo.InvariantCulture);

    private static long Number(string text, long most) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number <= most
            ? number
            : throw new WireFormatException($"'{text}' in the index is not a number.");

    private static string Encode(string text) => Encode(Utf8.GetBytes(text));

    /// <summary>Text that a line of the index can have as it is, or Base64.</summary>
    private static string Encode(byte[] value)
    {
        try
        {
            var text = Utf8.GetString(value);
            if (text.Trim() == text && !text.Any(char.IsControl) && !text.StartsWith(Base64, StringComparison.Ordinal))
            {
                return text;
            }
        }
        catch (DecoderFallbackException)
        {
        }

        return Base64 + Convert.ToBase64String(value);
    }

    private static byte[] Decode(string value)
    {
        if (!value.StartsWith(Base64, StringComparison.Ordinal))
        {
            return Utf8.GetBytes(value);
        }

        // Only one form of a value: with its padding, and without bits that are lost.
        var text = value[Base64.Length..];
        var bytes = new byte[text.Length];
        return Convert.TryFromBase64String(text, bytes, out var length)
            && Convert.ToBase64String(bytes, 0, length) == text
                ? bytes[..length]
                : throw new WireFormatException("A value of the index that is not Base64.");
    }

    private static string DecodeText(string value) => FileText.DecodeUtf8(Decode(value));
}
