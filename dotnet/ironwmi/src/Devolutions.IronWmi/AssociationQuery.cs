using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi;

/// <summary>The WQL of association queries.</summary>
internal static class AssociationQuery
{
    /// <summary>
    /// <c>ASSOCIATORS OF {path} WHERE ...</c> or <c>REFERENCES OF ...</c>, which has no <c>AssocClass</c> nor
    /// <c>ResultRole</c>.
    /// </summary>
    /// <exception cref="ArgumentException">A condition is not a name, and could change the query.</exception>
    public static string Create(AssociationKind kind, string path, AssociationFilter? filter)
    {
        var isReferences = kind == AssociationKind.References;
        (string Keyword, string? Value)[] conditions =
        [
            ("AssocClass", isReferences ? null : filter?.AssociationClass),
            ("ResultClass", filter?.ResultClass),
            ("Role", filter?.Role),
            ("ResultRole", isReferences ? null : filter?.ResultRole),
        ];

        // WMI wants a server before a namespace here.
        var server = path.TrimStart() is not ['\\' or '/', ..] && PathParts.Parse(path)?.Namespace is not null ? @"\\.\" : "";
        var query = $"{(isReferences ? "REFERENCES" : "ASSOCIATORS")} OF {{{server}{path}}}";
        var separator = " WHERE ";
        foreach (var (keyword, value) in conditions)
        {
            if (value is null)
            {
                continue;
            }

            if (value.Length == 0 || !value.All(c => char.IsLetterOrDigit(c) || c == '_'))
            {
                throw new ArgumentException($"{keyword} is not a name", nameof(filter));
            }

            query += $"{separator}{keyword}={value}";
            separator = " ";
        }

        return query;
    }
}
