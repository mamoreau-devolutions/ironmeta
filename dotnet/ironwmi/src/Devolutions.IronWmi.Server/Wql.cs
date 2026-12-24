using System.Globalization;
using System.Text;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Server;

/// <summary>A literal of a condition.</summary>
internal abstract record WqlLiteral
{
    public sealed record Text(string Value) : WqlLiteral;

    public sealed record Number(double Value) : WqlLiteral;

    public sealed record Bool(bool Value) : WqlLiteral;

    public sealed record Null : WqlLiteral;

    /// <summary>The value of another property.</summary>
    public sealed record Property(string Path) : WqlLiteral;
}

/// <summary>A comparison operator.</summary>
internal enum WqlOperator
{
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

/// <summary>A <c>WHERE</c> condition. A path may go through embedded instances: <c>TargetInstance.Name</c>.</summary>
internal abstract record WqlCondition
{
    public abstract bool Holds(Instance instance);

    public sealed record Or(IReadOnlyList<WqlCondition> Terms) : WqlCondition
    {
        public override bool Holds(Instance instance) => Terms.Any(t => t.Holds(instance));
    }

    public sealed record And(IReadOnlyList<WqlCondition> Terms) : WqlCondition
    {
        public override bool Holds(Instance instance) => Terms.All(t => t.Holds(instance));
    }

    public sealed record Not(WqlCondition Inner) : WqlCondition
    {
        public override bool Holds(Instance instance) => !Inner.Holds(instance);
    }

    public sealed record IsNull(string Path) : WqlCondition
    {
        public override bool Holds(Instance instance) => Resolve(instance, Path) is null or Value.NullValue;
    }

    public sealed record Isa(string Path, string Class) : WqlCondition
    {
        public override bool Holds(Instance instance) =>
            Resolve(instance, Path) is Value.InstanceValue { Instance: var inner } && Repository.IsOf(inner, Class);
    }

    public sealed record Like(string Path, LikePattern Pattern) : WqlCondition
    {
        public override bool Holds(Instance instance) =>
            Resolve(instance, Path) is { } value && Repository.TextOf(value) is { } text && Pattern.Matches(text);
    }

    public sealed record Compare(string Path, WqlOperator Operator, WqlLiteral Literal) : WqlCondition
    {
        public override bool Holds(Instance instance)
        {
            // With NULL, only "= NULL" of an absent value and "<> NULL" of a present one hold.
            var value = Resolve(instance, Path);
            if (Literal is WqlLiteral.Property other)
            {
                WqlLiteral? literal = Resolve(instance, other.Path) switch
                {
                    null or Value.NullValue => new WqlLiteral.Null(),
                    { } v => Repository.KeyText(v) is { } t ? new WqlLiteral.Text(t) : null,
                };
                return literal is not null && (this with { Literal = literal }).Holds(instance);
            }

            if (value is null or Value.NullValue)
            {
                return Literal is WqlLiteral.Null && Operator == WqlOperator.Equal;
            }

            if (Repository.KeyText(value) is not { } text)
            {
                return false;
            }

            if (Literal is WqlLiteral.Null)
            {
                return Operator == WqlOperator.NotEqual;
            }

            int? order = Literal switch
            {
                WqlLiteral.Bool b => Wql.ParseBool(text)?.CompareTo(b.Value),
                WqlLiteral.Number n => Wql.ParseNumber(text)?.CompareTo(n.Value),
                WqlLiteral.Text t when Wql.ParseNumber(text) is { } left && Wql.ParseNumber(t.Value) is { } right =>
                    left.CompareTo(right),
                WqlLiteral.Text t => string.CompareOrdinal(text.ToLowerInvariant(), t.Value.ToLowerInvariant()),
                _ => null,
            };
            return order is { } o && Operator switch
            {
                WqlOperator.Equal => o == 0,
                WqlOperator.NotEqual => o != 0,
                WqlOperator.Less => o < 0,
                WqlOperator.LessOrEqual => o <= 0,
                WqlOperator.Greater => o > 0,
                _ => o >= 0,
            };
        }
    }

    /// <summary>The value at a path; null when a part of it is missing.</summary>
    private static Value? Resolve(Instance instance, string path)
    {
        var current = instance;
        var parts = path.Split('.');
        for (var i = 0; ; i++)
        {
            var value = current.Get(parts[i]);
            if (i == parts.Length - 1)
            {
                return value;
            }

            if (value is not Value.InstanceValue { Instance: var inner })
            {
                return null;
            }

            current = inner;
        }
    }
}

/// <summary>A <c>SELECT</c> query.</summary>
/// <param name="Properties">The properties selected; null for <c>*</c>.</param>
/// <param name="Class">The class.</param>
/// <param name="Filter">The <c>WHERE</c> condition; null when every instance is selected.</param>
internal sealed record WqlQuery(IReadOnlyList<string>? Properties, string Class, WqlCondition? Filter)
{
    /// <summary>Whether an instance meets the condition.</summary>
    public bool Selects(Instance instance) => Filter is null || Filter.Holds(instance);

    /// <summary>
    /// The selected properties of an instance; unless they are all, it has no class name, and the keys too, as WinRM.
    /// </summary>
    public Instance Project(Instance instance, IReadOnlyList<string> keys)
    {
        if (Properties is null)
        {
            return instance;
        }

        var projected = new Instance();
        foreach (var name in Properties.Concat(keys.Where(k => !Properties.Any(p => AsciiCase.Equals(p, k)))))
        {
            if (instance.Get(name) is { } value)
            {
                projected.Properties.Add((name, value));
            }
        }

        return projected;
    }
}

/// <summary>
/// The WQL that the server evaluates: <c>SELECT * | p1, p2 FROM Class [WITHIN n] [WHERE condition]</c>. A condition combines
/// with <c>OR</c>, <c>AND</c>, <c>NOT</c> and parentheses the comparisons (either side may be the property, or both),
/// <c>p [NOT] LIKE 'pattern'</c>, <c>p IS [NOT] NULL</c> and <c>p ISA 'Class'</c>. Literals are quoted strings with
/// <c>\</c> escapes, numbers, <c>TRUE</c>, <c>FALSE</c> and <c>NULL</c>. Values compare as numbers when both are, else as
/// text without case.
/// </summary>
internal static class Wql
{
    /// <summary>The deepest nesting of <c>NOT</c> and parentheses, as each recurses.</summary>
    private const int MaxNesting = 64;

    /// <summary>Reads a <c>SELECT</c> query; null when it is another one, or invalid.</summary>
    public static WqlQuery? Parse(string text)
    {
        if (Tokenize(text) is not { } tokens)
        {
            return null;
        }

        var parser = new Parser(tokens);
        return parser.Query();
    }

    /// <summary>
    /// The tokens: quoted literals (with a <c>'</c> in front, and their escapes resolved), <c>,</c>, <c>(</c>, <c>)</c>,
    /// comparison operators and words. Null for a literal without its end, or a lone <c>!</c>.
    /// </summary>
    public static List<string>? Tokenize(string text)
    {
        var tokens = new List<string>();
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
            }
            else if (c is ',' or '(' or ')' or '=')
            {
                tokens.Add(c.ToString());
                i++;
            }
            else if (c is '<' or '>' or '!')
            {
                var isLong = i + 1 < text.Length && (text[i + 1] == '=' || (c == '<' && text[i + 1] == '>'));
                if (c == '!' && !isLong)
                {
                    return null;
                }

                tokens.Add(text.Substring(i, isLong ? 2 : 1));
                i += isLong ? 2 : 1;
            }
            else if (c is '\'' or '"')
            {
                var literal = new StringBuilder("'");
                for (i++; ; i++)
                {
                    if (i < text.Length && text[i] == c)
                    {
                        break;
                    }

                    if (i < text.Length && text[i] == '\\')
                    {
                        i++;
                    }

                    if (i >= text.Length)
                    {
                        return null;
                    }

                    literal.Append(text[i]);
                }

                i++;
                tokens.Add(literal.ToString());
            }
            else
            {
                var start = i;
                while (i < text.Length
                    && !char.IsWhiteSpace(text[i])
                    && text[i] is not (',' or '(' or ')' or '=' or '<' or '>' or '!' or '\'' or '"'))
                {
                    i++;
                }

                tokens.Add(text[start..i]);
            }
        }

        return tokens;
    }

    /// <summary>A number of a query or of a value: decimal, or hexadecimal after <c>0x</c>.</summary>
    public static double? ParseNumber(string text)
    {
        text = text.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hex)
                ? hex
                : null;
        }

        const NumberStyles Style =
            NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent;
        return text.Length > 0
            && text[0] is (>= '0' and <= '9') or '-' or '+' or '.'
            && double.TryParse(text, Style, CultureInfo.InvariantCulture, out var number)
            && double.IsFinite(number)
                ? number
                : null;
    }

    public static bool? ParseBool(string text) => AsciiCase.ToLower(text) switch
    {
        "true" or "1" => true,
        "false" or "0" => false,
        _ => null,
    };

    /// <summary>A literal token; null for a name.</summary>
    private static WqlLiteral? Literal(string token) => token switch
    {
        ['\'', .. var text] => new WqlLiteral.Text(text),
        _ when AsciiCase.Equals(token, "TRUE") => new WqlLiteral.Bool(true),
        _ when AsciiCase.Equals(token, "FALSE") => new WqlLiteral.Bool(false),
        _ when AsciiCase.Equals(token, "NULL") => new WqlLiteral.Null(),
        _ => ParseNumber(token) is { } number ? new WqlLiteral.Number(number) : null,
    };

    /// <summary>Whether a token is a property name, or a path through embedded instances.</summary>
    private static bool IsPath(string token) =>
        token.Length > 0
        && (char.IsAsciiLetter(token[0]) || token[0] == '_')
        && token.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.');

    /// <summary>The grammar, each method returning null for an invalid query.</summary>
    private sealed class Parser(List<string> tokens)
    {
        private int _position;
        private int _depth;

        public WqlQuery? Query()
        {
            if (!Eat("SELECT"))
            {
                return null;
            }

            var properties = new List<string>();
            while (!Eat("FROM"))
            {
                if (Next() is not { } token)
                {
                    return null;
                }

                if (token != ",")
                {
                    properties.Add(token);
                }
            }

            if (properties.Count == 0 || Next() is not { } className)
            {
                return null;
            }

            WqlCondition? filter = null;
            while (_position < tokens.Count)
            {
                if (Eat("WITHIN"))
                {
                    if (Next() is not { } interval || ParseNumber(interval) is null)
                    {
                        return null;
                    }
                }
                else if (filter is not null || !Eat("WHERE") || (filter = Or()) is null)
                {
                    return null;
                }
            }

            return new WqlQuery(properties is ["*"] ? null : properties, className, filter);
        }

        private string? Next() => _position < tokens.Count ? tokens[_position++] : null;

        private bool Eat(string token)
        {
            if (_position < tokens.Count && AsciiCase.Equals(tokens[_position], token))
            {
                _position++;
                return true;
            }

            return false;
        }

        private WqlCondition? Or() => Terms("OR", And, terms => new WqlCondition.Or(terms));

        private WqlCondition? And() => Terms("AND", Not, terms => new WqlCondition.And(terms));

        private WqlCondition? Terms(
            string keyword,
            Func<WqlCondition?> term,
            Func<IReadOnlyList<WqlCondition>, WqlCondition> combine)
        {
            var terms = new List<WqlCondition>();
            do
            {
                if (term() is not { } next)
                {
                    return null;
                }

                terms.Add(next);
            }
            while (Eat(keyword));
            return terms is [var only] ? only : combine(terms);
        }

        private WqlCondition? Not()
        {
            var isNegated = Eat("NOT");
            if (!isNegated && !Eat("("))
            {
                return Predicate();
            }

            if (_depth == MaxNesting)
            {
                return null;
            }

            _depth++;
            WqlCondition? condition;
            if (isNegated)
            {
                condition = Negate(Not(), isNegated);
            }
            else
            {
                condition = Or();
                condition = Eat(")") ? condition : null;
            }

            _depth--;
            return condition;
        }

        private WqlCondition? Predicate()
        {
            if (Next() is not { } left || Next() is not { } token)
            {
                return null;
            }

            if (Operator(token) is { } @operator)
            {
                return Next() is { } right ? Comparison(left, @operator, right) : null;
            }

            if (!IsPath(left))
            {
                return null;
            }

            if (AsciiCase.Equals(token, "IS"))
            {
                var isNot = Eat("NOT");
                return Eat("NULL") ? Negate(new WqlCondition.IsNull(left), isNot) : null;
            }

            var isNegated = AsciiCase.Equals(token, "NOT");
            if (isNegated)
            {
                token = Next();
            }

            if (token is null || Next() is not { } operand)
            {
                return null;
            }

            if (AsciiCase.Equals(token, "LIKE"))
            {
                return Literal(operand) is WqlLiteral.Text pattern
                    ? Negate(new WqlCondition.Like(left, new LikePattern(pattern.Value)), isNegated)
                    : null;
            }

            return AsciiCase.Equals(token, "ISA") && !isNegated
                ? new WqlCondition.Isa(left, operand is ['\'', .. var quoted] ? quoted : operand)
                : null;
        }

        private static WqlCondition? Negate(WqlCondition? condition, bool isNegated) =>
            condition is not null && isNegated ? new WqlCondition.Not(condition) : condition;

        private static WqlCondition.Compare? Comparison(string left, WqlOperator @operator, string right) =>
            (Literal(left), Literal(right)) switch
            {
                (null, { } value) when IsPath(left) => new WqlCondition.Compare(left, @operator, value),
                (null, null) when IsPath(left) && IsPath(right) =>
                    new WqlCondition.Compare(left, @operator, new WqlLiteral.Property(right)),
                ({ } value, null) when IsPath(right) => new WqlCondition.Compare(right, Swap(@operator), value),
                _ => null,
            };

        private static WqlOperator? Operator(string token) => token switch
        {
            "=" => WqlOperator.Equal,
            "<>" or "!=" => WqlOperator.NotEqual,
            "<" => WqlOperator.Less,
            "<=" => WqlOperator.LessOrEqual,
            ">" => WqlOperator.Greater,
            ">=" => WqlOperator.GreaterOrEqual,
            _ => null,
        };

        /// <summary>The operator with its operands swapped: <c>1 &lt; p</c> is <c>p &gt; 1</c>.</summary>
        private static WqlOperator Swap(WqlOperator @operator) => @operator switch
        {
            WqlOperator.Less => WqlOperator.Greater,
            WqlOperator.LessOrEqual => WqlOperator.GreaterOrEqual,
            WqlOperator.Greater => WqlOperator.Less,
            WqlOperator.GreaterOrEqual => WqlOperator.LessOrEqual,
            _ => @operator,
        };
    }
}

/// <summary>
/// The pattern of a <c>LIKE</c>: <c>%</c> any run, <c>_</c> one character, <c>[abc]</c>, <c>[a-z]</c> and <c>[^x]</c> a set.
/// Without case.
/// </summary>
internal sealed class LikePattern
{
    private readonly List<Part> _parts = [];

    public LikePattern(string pattern)
    {
        pattern = pattern.ToLowerInvariant();

        // The end of a set is not looked for again when there is none left.
        var lastClose = pattern.LastIndexOf(']');
        for (var i = 0; i < pattern.Length; i++)
        {
            switch (pattern[i])
            {
                case '%':
                    // Several in a row are one.
                    if (_parts is not [.., { Kind: PartKind.Run }])
                    {
                        _parts.Add(new Part(PartKind.Run));
                    }

                    break;
                case '_':
                    _parts.Add(new Part(PartKind.Any));
                    break;
                case '[' when i < lastClose:
                    var close = pattern.IndexOf(']', i);
                    _parts.Add(Set(pattern[(i + 1)..close]));
                    i = close;
                    break;
                default:
                    _parts.Add(new Part(PartKind.One, pattern[i]));
                    break;
            }
        }
    }

    private enum PartKind
    {
        Run,
        Any,
        One,
        OneOf,
        NoneOf,
    }

    /// <summary>Whether the pattern matches all of a text, in a time proportional to the product of their lengths.</summary>
    public bool Matches(string text)
    {
        text = text.ToLowerInvariant();

        // Whether the parts so far match the first characters of the text, by their number.
        var matched = new bool[text.Length + 1];
        matched[0] = true;
        foreach (var part in _parts)
        {
            if (part.Kind == PartKind.Run)
            {
                for (var i = 1; i <= text.Length; i++)
                {
                    matched[i] |= matched[i - 1];
                }

                continue;
            }

            var isAnyMatched = false;
            for (var i = text.Length; i > 0; i--)
            {
                matched[i] = matched[i - 1] && part.Matches(text[i - 1]);
                isAnyMatched |= matched[i];
            }

            matched[0] = false;
            if (!isAnyMatched)
            {
                return false;
            }
        }

        return matched[text.Length];
    }

    private static Part Set(string set)
    {
        var isNegated = set.StartsWith('^');
        var ranges = new List<(char Low, char High)>();
        for (var i = isNegated ? 1 : 0; i < set.Length; i++)
        {
            var isRange = i + 2 < set.Length && set[i + 1] == '-';
            ranges.Add((set[i], set[isRange ? i + 2 : i]));
            i += isRange ? 2 : 0;
        }

        return new Part(isNegated ? PartKind.NoneOf : PartKind.OneOf, Ranges: ranges);
    }

    private readonly record struct Part(PartKind Kind, char Character = '\0', List<(char Low, char High)>? Ranges = null)
    {
        /// <summary>Whether it matches one character.</summary>
        public bool Matches(char c) => Kind switch
        {
            PartKind.Any => true,
            PartKind.One => c == Character,
            _ => Ranges!.Exists(r => c >= r.Low && c <= r.High) == (Kind == PartKind.OneOf),
        };
    }
}
