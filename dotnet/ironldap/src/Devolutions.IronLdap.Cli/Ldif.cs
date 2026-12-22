using System.Text;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Cli;

/// <summary>LDIF change records (RFC 2849): the operations that <c>ironldap modify</c> sends.</summary>
internal static class Ldif
{
    /// <summary>
    /// The requests of an LDIF file: add, delete, modify or modify DN. Records without a <c>changetype</c> are
    /// additions. A byte order mark, which Windows editors and PowerShell write, is skipped.
    /// </summary>
    public static IReadOnlyList<ProtocolOp> Parse(string text)
    {
        var requests = new List<ProtocolOp>();
        foreach (var (number, lines) in Records(text.StartsWith('\uFEFF') ? text[1..] : text))
        {
            try
            {
                if (ParseRecord(lines) is { } request)
                {
                    requests.Add(request);
                }
            }
            catch (FormatException e)
            {
                throw new FormatException($"record at line {number}: {e.Message}", e);
            }
        }

        return requests;
    }

    /// <summary>The entry that a request changes.</summary>
    public static string Dn(ProtocolOp request) => request switch
    {
        AddRequest add => add.Entry,
        DelRequest delete => delete.Entry,
        ModifyRequest modify => modify.Object,
        ModifyDnRequest rename => rename.Entry,
        _ => throw new ArgumentException(request.Name, nameof(request)),
    };

    /// <summary>
    /// The records of the file, as unfolded lines without comments, with the number of the line each starts at.
    /// </summary>
    private static IEnumerable<(int Line, List<string> Lines)> Records(string text)
    {
        var current = new List<StringBuilder>();
        var (start, number, isComment) = (0, 0, false);
        foreach (var raw in text.Split('\n'))
        {
            number++;
            var line = raw.EndsWith('\r') ? raw[..^1] : raw;
            if (line.StartsWith(' '))
            {
                // It continues the previous line, or a comment.
                if (!isComment && current.Count > 0)
                {
                    current[^1].Append(line, 1, line.Length - 1);
                }

                continue;
            }

            isComment = line.StartsWith('#');
            if (isComment)
            {
                continue;
            }

            if (line.Length > 0)
            {
                start = current.Count == 0 ? number : start;
                current.Add(new StringBuilder(line));
            }
            else if (current.Count > 0)
            {
                yield return (start, current.ConvertAll(l => l.ToString()));
                current.Clear();
            }
        }

        if (current.Count > 0)
        {
            yield return (start, current.ConvertAll(l => l.ToString()));
        }
    }

    /// <summary>Splits <c>attr: value</c> or <c>attr:: base64</c>.</summary>
    private static (string Name, byte[] Value) Split(string line)
    {
        var colon = line.IndexOf(':', StringComparison.Ordinal);
        if (colon < 0)
        {
            throw new FormatException($"no `:` in `{line}`");
        }

        var name = line[..colon].Trim();
        var rest = line[(colon + 1)..];
        if (rest.StartsWith('<'))
        {
            throw new FormatException($"{name}: URL values are not supported");
        }

        if (!rest.StartsWith(':'))
        {
            return (name, Encoding.UTF8.GetBytes(rest.TrimStart(' ')));
        }

        try
        {
            return (name, Convert.FromBase64String(rest[1..]));
        }
        catch (FormatException e)
        {
            throw new FormatException($"invalid base64 for {name}", e);
        }
    }

    private static string Text(byte[] value, string what)
    {
        try
        {
            return Tool.StrictUtf8.GetString(value);
        }
        catch (DecoderFallbackException e)
        {
            throw new FormatException($"{what} is not UTF-8", e);
        }
    }

    private static bool Is(string name, string expected) =>
        name.Equals(expected, StringComparison.OrdinalIgnoreCase);

    private static ProtocolOp? ParseRecord(List<string> lines)
    {
        var (name, value) = Split(lines[0]);
        if (Is(name, "version"))
        {
            // `version: 1` may stand alone before the first record, or head it.
            lines = lines[1..];
            if (lines.Count == 0)
            {
                return null;
            }

            (name, value) = Split(lines[0]);
        }

        if (!Is(name, "dn"))
        {
            throw new FormatException($"a record starts with dn:, not {name}:");
        }

        var dn = Text(value, "the DN");
        lines = lines[1..];

        // Not an attribute: taken as one, the record would become an addition.
        if (lines.Find(line => Is(line.Split(':')[0].Trim(), "control")) is { } control)
        {
            throw new FormatException($"controls are not supported: `{control}`");
        }

        var changeType = "add";
        if (lines.Count > 0 && Is(lines[0].Split(':')[0].Trim(), "changetype"))
        {
            changeType = Text(Split(lines[0]).Value, "the change type").Trim();
            lines = lines[1..];
        }

        return changeType.ToUpperInvariant() switch
        {
            "ADD" => ParseAdd(dn, lines),
            "DELETE" when lines.Count > 0 => throw new FormatException($"unexpected `{lines[0]}` in a delete"),
            "DELETE" => new DelRequest(dn),
            "MODIFY" => ParseModify(dn, lines),
            "MODRDN" or "MODDN" => ParseRename(dn, lines),
            _ => throw new FormatException($"unknown changetype {changeType}"),
        };
    }

    private static AddRequest ParseAdd(string dn, List<string> lines)
    {
        var names = new List<string>();
        var values = new Dictionary<string, List<byte[]>>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            var (name, value) = Split(line);
            if (Is(name, "changetype"))
            {
                throw new FormatException("changetype must follow dn");
            }

            if (!values.TryGetValue(name, out var list))
            {
                names.Add(name);
                values.Add(name, list = []);
            }

            list.Add(value);
        }

        return new AddRequest(dn, names.ConvertAll(name => new PartialAttribute(name, values[name])));
    }

    private static ModifyRequest ParseModify(string dn, List<string> lines)
    {
        var changes = new List<Change>();
        for (var i = 0; i < lines.Count; i++)
        {
            var (kind, named) = Split(lines[i]);
            var operation = kind.ToUpperInvariant() switch
            {
                "ADD" => ModifyOperation.Add,
                "DELETE" => ModifyOperation.Delete,
                "REPLACE" => ModifyOperation.Replace,
                "INCREMENT" => ModifyOperation.Increment,
                _ => throw new FormatException($"unknown modification {kind}"),
            };
            var attribute = Text(named, "the attribute").Trim();
            var values = new List<byte[]>();
            while (++i < lines.Count && lines[i] != "-")
            {
                var (name, value) = Split(lines[i]);
                if (!Is(name, attribute))
                {
                    throw new FormatException($"{name} in a change of {attribute}");
                }

                values.Add(value);
            }

            changes.Add(new Change(operation, new PartialAttribute(attribute, values)));
        }

        return new ModifyRequest(dn, changes);
    }

    private static ModifyDnRequest ParseRename(string dn, List<string> lines)
    {
        string? newRdn = null;
        string? newSuperior = null;
        bool? deleteOldRdn = null;
        foreach (var line in lines)
        {
            var (name, value) = Split(line);
            switch (name.ToUpperInvariant())
            {
                case "NEWRDN":
                    newRdn = Text(value, "newrdn");
                    break;
                case "DELETEOLDRDN":
                    deleteOldRdn = Text(value, "deleteoldrdn").Trim() switch
                    {
                        "0" => false,
                        "1" => true,
                        _ => throw new FormatException("deleteoldrdn is 0 or 1"),
                    };
                    break;
                case "NEWSUPERIOR":
                    newSuperior = Text(value, "newsuperior");
                    break;
                default:
                    throw new FormatException($"unexpected {name} in a modrdn");
            }
        }

        return new ModifyDnRequest(
            dn,
            newRdn ?? throw new FormatException("a modrdn needs newrdn"),
            deleteOldRdn ?? throw new FormatException("a modrdn needs deleteoldrdn"),
            newSuperior);
    }
}
