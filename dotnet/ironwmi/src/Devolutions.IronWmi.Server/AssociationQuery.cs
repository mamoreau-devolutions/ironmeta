using System.Text;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Server;

/// <summary>
/// An <c>ASSOCIATORS OF {path}</c> or <c>REFERENCES OF {path}</c> query, with <c>WHERE AssocClass = A ResultClass = C
/// Role = R ResultRole = S</c>: any of them, in any order.
/// </summary>
internal sealed record AssociationQuery
{
    /// <summary>Whether it asks for the associated instances, not for the associations.</summary>
    public required bool IsAssociators { get; init; }

    /// <summary>The class of the object.</summary>
    public required string Class { get; init; }

    /// <summary>The key values of the object: none for a singleton, one without a name for <c>Class="value"</c>.</summary>
    public required IReadOnlyList<(string Name, string Value)> Selectors { get; init; }

    public string? AssociationClass { get; init; }

    public string? ResultClass { get; init; }

    public string? Role { get; init; }

    public string? ResultRole { get; init; }

    /// <summary>Whether a text is such a query, valid or not.</summary>
    public static bool Is(string text)
    {
        var word = Split(text.TrimStart()).Word;
        return AsciiCase.Equals(word, "ASSOCIATORS") || AsciiCase.Equals(word, "REFERENCES");
    }

    /// <summary>Reads a query; null when it is another one, or invalid.</summary>
    public static AssociationQuery? Parse(string text)
    {
        if (!Is(text))
        {
            return null;
        }

        var (keyword, rest) = Split(text.TrimStart());
        var isAssociators = AsciiCase.Equals(keyword, "ASSOCIATORS");
        rest = rest.TrimStart();
        if (rest.Length < 2 || !AsciiCase.Equals(rest[..2], "OF"))
        {
            return null;
        }

        rest = rest[2..].TrimStart();
        if (!rest.StartsWith('{')
            || PathEnd(rest) is not { } end
            || ParseObjectPath(rest[1..end]) is not { } path
            || Wql.Tokenize(rest[(end + 1)..]) is not { } tokens)
        {
            return null;
        }

        var query = new AssociationQuery
        {
            IsAssociators = isAssociators,
            Class = path.Class,
            Selectors = path.Selectors,
        };
        if (tokens.Count == 0)
        {
            return query;
        }

        if (!AsciiCase.Equals(tokens[0], "WHERE") || (tokens.Count - 1) % 3 != 0)
        {
            return null;
        }

        for (var i = 1; i < tokens.Count; i += 3)
        {
            if (tokens[i + 1] != "=")
            {
                return null;
            }

            var value = tokens[i + 2] is ['\'', .. var quoted] ? quoted : tokens[i + 2];
            switch (AsciiCase.ToLower(tokens[i]))
            {
                case "assocclass" when isAssociators:
                    query = query with { AssociationClass = value };
                    break;
                case "resultclass":
                    query = query with { ResultClass = value };
                    break;
                case "role":
                    query = query with { Role = value };
                    break;
                case "resultrole" when isAssociators:
                    query = query with { ResultRole = value };
                    break;
                default:
                    return null;
            }
        }

        return query;
    }

    /// <summary>
    /// Reads an object path: <c>[\\server\namespace:]Class.Key="value",Key2=2</c>, <c>Class="value"</c> (a key without its
    /// name, given with an empty one), <c>Class=@</c> or <c>Class</c>. Single quotes do as well. Null when invalid.
    /// </summary>
    public static (string Class, List<(string Name, string Value)> Selectors)? ParseObjectPath(string path)
    {
        path = path.Trim();

        // The namespace ends at the first colon before any key.
        var mark = path.AsSpan().IndexOfAny(':', '.', '=');
        if (path.StartsWith('\\') || path.StartsWith('/'))
        {
            var colon = path.IndexOf(':', StringComparison.Ordinal);
            if (colon < 0)
            {
                return null;
            }

            path = path[(colon + 1)..];
        }
        else if (mark >= 0 && path[mark] == ':')
        {
            path = path[(mark + 1)..];
        }

        mark = path.AsSpan().IndexOfAny('.', '=');
        if (mark < 0)
        {
            return path.Length == 0 ? null : (path, []);
        }

        var className = path[..mark].Trim();
        if (path.AsSpan(mark).Trim() is "=@")
        {
            return (className, []);
        }

        var selectors = new List<(string Name, string Value)>();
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

                selectors.Add((name, value));
            }
            else
            {
                var comma = path.IndexOf(',', position);
                var end = comma < 0 ? path.Length : comma;
                selectors.Add((name, path[position..end].Trim()));
                position = end;
            }
        }

        return (className, selectors);
    }

    /// <summary>The instances that the query selects.</summary>
    public List<Instance> Evaluate(Repository repository, string ns)
    {
        // A key without its name is the only one of the class.
        var selectors = Selectors;
        if (selectors is [("", var value)] && repository.Keys(ns, Class) is [var key])
        {
            selectors = [(key, value)];
        }

        var items = new List<Instance>();
        var seen = new HashSet<string>();
        foreach (var association in repository.InstancesIn(ns))
        {
            // The role through which the association refers to the object.
            if (association.ClassName is not { } className
                || association.Properties.Find(p =>
                    p.Value is Value.ReferenceValue r && RefersTo(r.Reference, selectors) && IsWanted(Role, p.Name))
                    .Name is not { } role)
            {
                continue;
            }

            if (!IsAssociators)
            {
                if (IsWanted(ResultClass, className))
                {
                    items.Add(association);
                }

                continue;
            }

            if (!IsWanted(AssociationClass, className))
            {
                continue;
            }

            foreach (var (name, property) in association.Properties)
            {
                if (property is Value.ReferenceValue { Reference: var other }
                    && !AsciiCase.Equals(name, role)
                    && IsWanted(ResultRole, name)
                    && IsWanted(ResultClass, other.ClassName)
                    && repository.Find(ns, other.ClassName, other.Selectors) is { } instance
                    && seen.Add(AsciiCase.ToLower(other.ToPath())))
                {
                    items.Add(instance);
                }
            }
        }

        return items;
    }

    private static bool IsWanted(string? wanted, string name) => wanted is null || AsciiCase.Equals(wanted, name);

    private bool RefersTo(Reference reference, IReadOnlyList<(string Name, string Value)> selectors) =>
        AsciiCase.Equals(reference.ClassName, Class)
        && reference.Selectors.Count == selectors.Count
        && selectors.All(s => reference.Selectors.Exists(r =>
            AsciiCase.Equals(r.Name, s.Name) && AsciiCase.Equals(r.Value, s.Value)));

    private static (string Word, string After) Split(string text)
    {
        var end = 0;
        while (end < text.Length && !char.IsWhiteSpace(text[end]))
        {
            end++;
        }

        return (text[..end], text[end..]);
    }

    /// <summary>The index of the first <c>}</c> outside a quoted value.</summary>
    private static int? PathEnd(string text)
    {
        char? quote = null;
        for (var i = 1; i < text.Length; i++)
        {
            switch (text[i])
            {
                case '\\' when quote is not null:
                    i++;
                    break;
                case '"' or '\'' when quote is null:
                    quote = text[i];
                    break;
                case var c when c == quote:
                    quote = null;
                    break;
                case '}' when quote is null:
                    return i;
                default:
                    break;
            }
        }

        return null;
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
