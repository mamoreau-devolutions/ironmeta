using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// A path on an SMB share: <c>\\server\share\dir\file</c>, <c>//server/share/dir/file</c> or
/// <c>smb://server[:port]/share/dir/file</c>.
/// </summary>
/// <param name="Server">The server, without the brackets of an IPv6 address.</param>
/// <param name="Port">The port, when the path has one.</param>
/// <param name="Share">The share; empty when the path has none.</param>
/// <param name="Path">
/// Path inside the share, with backslashes and without a leading separator; empty for the share root.
/// </param>
public sealed record UncPath(string Server, int? Port, string Share, string Path)
{
    private static readonly char[] Separators = ['\\', '/'];

    /// <summary><c>\\server\share</c>, as sent in TREE_CONNECT.</summary>
    public string SharePath => $@"\\{Server}\{Share}";

    public static UncPath Parse(string text) =>
        TryParse(text, out var path, out var error) ? path : throw new FormatException(error);

    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out UncPath? path) =>
        TryParse(text, out path, out _);

    /// <summary>
    /// Converts a path inside a share to SMB form: backslashes, no leading or trailing separator, no empty or <c>.</c>
    /// components. <c>..</c> components are refused.
    /// </summary>
    public static string NormalizeSharePath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return Normalize(path) ?? throw new ArgumentException("`..` is not allowed in SMB paths", nameof(path));
    }

    public override string ToString() => Path.Length == 0 ? SharePath : $@"{SharePath}\{Path}";

    private static string? Normalize(string path)
    {
        var parts = path.Split(Separators).Where(p => p is not ("" or ".")).ToArray();
        return parts.Contains("..") ? null : string.Join('\\', parts);
    }

    private static bool TryParse(
        string? text, [NotNullWhen(true)] out UncPath? path, [NotNullWhen(false)] out string? error)
    {
        path = null;
        string rest;
        if (text is null)
        {
            error = "no path";
            return false;
        }

        if (text.StartsWith("smb://", StringComparison.OrdinalIgnoreCase))
        {
            rest = text["smb://".Length..];
        }
        else if (text.StartsWith(@"\\", StringComparison.Ordinal) || text.StartsWith("//", StringComparison.Ordinal))
        {
            rest = text[2..];
        }
        else
        {
            error = $@"`{text}` is not a UNC path (\\server\share) or smb:// URL";
            return false;
        }

        var parts = rest.Split(Separators, 3);

        // Drop the user of URLs (smb://user@host/share).
        var authority = parts[0][(parts[0].LastIndexOf('@') + 1)..];
        if (!TrySplitPort(authority, out var server, out var port) || server.Length == 0)
        {
            error = $"`{authority}` is not a server name";
            return false;
        }

        if (Normalize(parts.Length > 2 ? parts[2] : "") is not { } inside)
        {
            error = "`..` is not allowed in SMB paths";
            return false;
        }

        path = new UncPath(server, port, parts.Length > 1 ? parts[1] : "", inside);
        error = null;
        return true;
    }

    private static bool TrySplitPort(string authority, out string server, out int? port)
    {
        server = authority;
        port = null;
        string? portText = null;
        if (authority.StartsWith('['))
        {
            var end = authority.IndexOf(']', StringComparison.Ordinal);
            if (end < 0)
            {
                return false;
            }

            server = authority[1..end];
            if (authority.Length > end + 1)
            {
                if (authority[end + 1] != ':')
                {
                    return false;
                }

                portText = authority[(end + 2)..];
            }
        }
        else if (authority.Count(c => c == ':') == 1)
        {
            var colon = authority.IndexOf(':', StringComparison.Ordinal);
            server = authority[..colon];
            portText = authority[(colon + 1)..];
        }

        if (portText is null)
        {
            return true;
        }

        var valid = ushort.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var value);
        port = value;
        return valid;
    }
}
