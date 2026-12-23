using System.Text;

namespace Devolutions.IronWmi.Wmio;

/// <summary>The parts of an object path, with the key values as text.</summary>
/// <param name="Namespace">
/// The namespace, such as <c>root\cimv2</c>; null when the path has none. The server of a path is left out.
/// </param>
/// <param name="Class">The class.</param>
/// <param name="Keys">
/// Empty for a class, and for the instance of a singleton class. A key written without its name has an empty one.
/// </param>
public sealed record PathParts(string? Namespace, string Class, IReadOnlyList<(string Name, string Value)> Keys)
{
    /// <summary>
    /// Reads <c>[[\\server\]namespace:]Class.Key="value",Key2=2</c>, <c>Class="value"</c> (the only key, without its name),
    /// <c>Class=@</c> (a singleton) or <c>Class</c>. Single quotes do as well. Null when it is not valid.
    /// </summary>
    public static PathParts? Parse(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (Split(path) is not var (home, relative))
        {
            return null;
        }

        home = home?.Replace('/', '\\');
        if (home?.StartsWith(@"\\", StringComparison.Ordinal) == true)
        {
            var end = home.IndexOf('\\', 2);
            home = end < 0 ? null : home[(end + 1)..];
        }

        return ParseRelative(relative) is var (className, keys) ? new(home, className, keys) : null;
    }

    /// <summary>The part of a path that follows the server and the namespace, as it is written.</summary>
    public static string Relative(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return Split(path)?.Relative ?? path;
    }

    /// <summary>What comes before the colon that ends the namespace, if there is one, and the rest.</summary>
    private static (string? Home, string Relative)? Split(string path)
    {
        path = path.Trim();
        if (path.StartsWith('\\') || path.StartsWith('/'))
        {
            var colon = path.IndexOf(':', StringComparison.Ordinal);
            return colon < 0 ? null : (path[..colon], path[(colon + 1)..]);
        }

        // The namespace ends at the first colon before any key.
        var mark = path.AsSpan().IndexOfAny(':', '.', '=');
        return mark >= 0 && path[mark] == ':' ? (path[..mark], path[(mark + 1)..]) : (null, path);
    }

    private static (string Class, List<(string Name, string Value)> Keys)? ParseRelative(string path)
    {
        var mark = path.AsSpan().IndexOfAny('.', '=');
        if (mark < 0)
        {
            return path.Length == 0 ? null : (path, []);
        }

        var className = path[..mark].Trim();
        if (path.AsSpan(mark).Trim() is "=@")
        {
            return (className, []);
        }

        var keys = new List<(string Name, string Value)>();
        var position = mark;
        while (position < path.Length)
        {
            var name = string.Empty;
            if (path[position] != '=')
            {
                var equal = path.IndexOf('=', position);
                if (path[position] is not ('.' or ',') || equal < 0)
                {
                    return null;
                }

                name = path[(position + 1)..equal].Trim();
                position = equal;
            }

            position++;
            if (position < path.Length && path[position] is '"' or '\'')
            {
                if (ReadQuoted(path, ref position) is not { } value)
                {
                    return null;
                }

                keys.Add((name, value));
            }
            else
            {
                var comma = path.IndexOf(',', position);
                var end = comma < 0 ? path.Length : comma;
                keys.Add((name, path[position..end].Trim()));
                position = end;
            }
        }

        return (className, keys);
    }

    /// <summary>Reads a quoted value, with its escapes, and moves past it.</summary>
    private static string? ReadQuoted(string text, ref int position)
    {
        var quote = text[position];
        var value = new StringBuilder();
        for (var i = position + 1; i < text.Length; i++)
        {
            if (text[i] == quote)
            {
                position = i + 1;
                return value.ToString();
            }

            if (text[i] == '\\' && ++i == text.Length)
            {
                break;
            }

            value.Append(text[i]);
        }

        return null;
    }
}
