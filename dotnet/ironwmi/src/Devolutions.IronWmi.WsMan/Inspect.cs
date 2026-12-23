using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.WsMan;

/// <summary>
/// For a proxy or a gateway: rewriting a request, and the envelopes it answers with when it refuses one.
/// </summary>
public static class Inspect
{
    /// <summary>The <c>w:AccessDenied</c> fault (<c>ERROR_ACCESS_DENIED</c>) a refused request is answered with.</summary>
    public static Fault AccessDenied(string reason) => new()
    {
        Code = "s:Sender",
        Subcode = "w:AccessDenied",
        Reason = reason,
        WsManCode = 5,
    };

    /// <summary>The envelope of <paramref name="fault"/>, in reply to the request whose <c>a:MessageID</c> is
    /// <paramref name="relatesTo"/>.</summary>
    public static string FaultEnvelope(string relatesTo, Fault fault)
    {
        // The client of Windows takes no answer without a:To.
        var x = new StringBuilder();
        x.Append("<s:Envelope xmlns:s=\"").Append(Ns.Soap).Append("\" xmlns:a=\"").Append(Ns.Addressing)
            .Append("\" xmlns:w=\"").Append(Ns.WsMan)
            .Append("\"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action><a:MessageID>uuid:")
            .Append(MessageNumber(relatesTo)).Append("</a:MessageID><a:To>").Append(Ns.Anonymous).Append("</a:To><a:RelatesTo>").Append(Xml.Escape(relatesTo))
            .Append("</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>").Append(Xml.Escape(fault.Code))
            .Append("</s:Value>");
        if (fault.Subcode is not null)
        {
            x.Append("<s:Subcode><s:Value>").Append(Xml.Escape(fault.Subcode)).Append("</s:Value></s:Subcode>");
        }

        x.Append("</s:Code><s:Reason><s:Text xml:lang=\"en-US\">").Append(Xml.Escape(fault.Reason))
            .Append("</s:Text></s:Reason>");
        if (fault.WsManCode is { } code)
        {
            x.Append("<s:Detail><f:WSManFault xmlns:f=\"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault\" Code=\"")
                .Append(code.ToString(CultureInfo.InvariantCulture)).Append("\"><f:Message>")
                .Append(Xml.Escape(fault.Message ?? fault.Reason)).Append("</f:Message></f:WSManFault></s:Detail>");
        }

        x.Append("</s:Fault></s:Body></s:Envelope>");
        return x.ToString();
    }

    /// <summary>A message ID for a reply, derived from the request's (no randomness needed: it only has to differ from
    /// it).</summary>
    private static string MessageNumber(string relatesTo)
    {
        var hash = 0xcbf2_9ce4_8422_2325UL;
        foreach (var b in System.Text.Encoding.UTF8.GetBytes(relatesTo))
        {
            hash = unchecked((hash ^ b) * 0x0100_0000_01b3UL);
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{hash >> 32:X8}-{(hash >> 16) & 0xffff:X4}-{hash & 0xffff:X4}-{(hash >> 48) & 0xffff:X4}-{hash & 0xffff_ffff_ffffUL:X12}");
    }

    /// <summary>
    /// Replaces the text of the element at <paramref name="path"/> (local names below the envelope's root, such as
    /// <c>["Header", "To"]</c> or <c>["Body", "Enumerate", "Filter"]</c>) by <paramref name="text"/> (escaped), for a
    /// proxy that rewrites a request. At each step the first child of that name is taken, as
    /// <see cref="RequestInfo.Parse"/> reads it, so what was checked is what gets rewritten; comments and CDATA are not
    /// mistaken for elements. The element must hold text only. Null when there is no such element, or when the document
    /// is not well-formed up to it.
    /// </summary>
    public static string? ReplaceText(string envelope, IReadOnlyList<string> path, string text)
    {
        if (path.Count == 0)
        {
            return null;
        }

        var reader = new Tokenizer(envelope);

        // The depth below the root of the current element (0: the root), and how many steps of `path` the open elements
        // match.
        var depth = 0;
        var matched = 0;
        var rootSeen = false;
        while (true)
        {
            var before = reader.Position;
            var token = reader.Next();
            var after = reader.Position;
            switch (token.Kind)
            {
                case TokenKind.Error:
                case TokenKind.Eof:
                    return null;
                case TokenKind.Start when !rootSeen:
                    rootSeen = true;
                    break;
                case TokenKind.Empty when !rootSeen:
                    return null;
                case TokenKind.Start:
                    depth++;
                    if (depth == matched + 1 && Local(token.Name) == path[matched])
                    {
                        matched++;
                        if (matched == path.Count)
                        {
                            // The content runs to the end tag; refused if it holds an element.
                            while (true)
                            {
                                var end = reader.Position;
                                switch (reader.Next().Kind)
                                {
                                    case TokenKind.Start:
                                    case TokenKind.Empty:
                                    case TokenKind.Eof:
                                    case TokenKind.Error:
                                        return null;
                                    case TokenKind.End:
                                        return string.Concat(envelope.AsSpan(0, after), Xml.Escape(text), envelope.AsSpan(end));
                                    default:
                                        break;
                                }
                            }
                        }
                    }

                    break;
                case TokenKind.Empty:
                    if (depth == matched && Local(token.Name) == path[matched])
                    {
                        if (matched + 1 != path.Count)
                        {
                            // The first element of this step has no children.
                            return null;
                        }

                        var raw = envelope[before..after];
                        return string.Concat(
                            envelope.AsSpan(0, before),
                            raw.AsSpan(0, raw.Length - 2).TrimEnd(),
                            $">{Xml.Escape(text)}</{token.Name}>",
                            envelope.AsSpan(after));
                    }

                    break;
                case TokenKind.End:
                    // The first element of a step ended without the next step: as Parse reads it, there is none.
                    if (depth == 0 || depth == matched)
                    {
                        return null;
                    }

                    depth--;
                    break;
                default:
                    break;
            }
        }
    }

    internal static string Local(string name) => name[(name.LastIndexOf(':') + 1)..];

    internal enum TokenKind
    {
        Start,
        Empty,
        End,
        Other,
        Eof,
        Error,
    }

    internal readonly record struct Token(TokenKind Kind, string Name = "");

    /// <summary>
    /// A forward-only reader of XML markup that tells where each token starts and ends, as <see cref="ReplaceText"/>
    /// needs: start, empty and end tags (end tags checked against their start tag), with text, comments, CDATA and
    /// processing instructions skipped over. A document type declaration is refused, as <see cref="Xml.Parse"/> refuses
    /// it.
    /// </summary>
    internal sealed class Tokenizer
    {
        private readonly string _document;
        private readonly Stack<string> _open = new();

        public Tokenizer(string document)
        {
            _document = document;
        }

        public int Position { get; private set; }

        public Token Next()
        {
            var s = _document;
            var at = Position;
            if (at >= s.Length)
            {
                return new Token(TokenKind.Eof);
            }

            if (s[at] != '<')
            {
                // Text, up to the next markup; every reference must be closed.
                var lt = s.IndexOf('<', at);
                var end = lt < 0 ? s.Length : lt;
                for (var i = at; i < end; i++)
                {
                    if (s[i] == '&')
                    {
                        var semicolon = s.IndexOf(';', i, end - i);
                        if (semicolon < 0)
                        {
                            return Fail();
                        }

                        i = semicolon;
                    }
                }

                Position = end;
                return new Token(TokenKind.Other);
            }

            if (Starts(at, "<!--"))
            {
                return Skip(at + 4, "-->");
            }

            if (Starts(at, "<![CDATA["))
            {
                return Skip(at + 9, "]]>");
            }

            if (Starts(at, "<?"))
            {
                return Skip(at + 2, "?>");
            }

            if (Starts(at, "<!"))
            {
                return Fail();
            }

            if (Starts(at, "</"))
            {
                var close = s.IndexOf('>', at);
                if (close < 0)
                {
                    return Fail();
                }

                var name = s[(at + 2)..close].TrimEnd(' ', '\t', '\r', '\n');
                if (_open.Count == 0 || _open.Pop() != name)
                {
                    return Fail();
                }

                Position = close + 1;
                return new Token(TokenKind.End, name);
            }

            // A start or empty tag: the name runs to white space, `/` or `>`; the tag ends at the first `>` outside a
            // quoted attribute value.
            var nameEnd = at + 1;
            while (nameEnd < s.Length && s[nameEnd] is not (' ' or '\t' or '\r' or '\n' or '/' or '>'))
            {
                nameEnd++;
            }

            if (nameEnd == at + 1)
            {
                return Fail();
            }

            var tagName = s[(at + 1)..nameEnd];
            char? quote = null;
            for (var i = nameEnd; i < s.Length; i++)
            {
                var c = s[i];
                if (quote is not null)
                {
                    if (c == quote)
                    {
                        quote = null;
                    }
                }
                else if (c is '"' or '\'')
                {
                    quote = c;
                }
                else if (c == '>')
                {
                    Position = i + 1;
                    if (s[i - 1] == '/')
                    {
                        return new Token(TokenKind.Empty, tagName);
                    }

                    _open.Push(tagName);
                    return new Token(TokenKind.Start, tagName);
                }
            }

            return Fail();
        }

        private bool Starts(int at, string prefix) => string.CompareOrdinal(_document, at, prefix, 0, prefix.Length) == 0;

        private Token Skip(int from, string terminator)
        {
            var end = _document.IndexOf(terminator, from, StringComparison.Ordinal);
            if (end < 0)
            {
                return Fail();
            }

            Position = end + terminator.Length;
            return new Token(TokenKind.Other);
        }

        private Token Fail()
        {
            Position = _document.Length;
            return new Token(TokenKind.Error);
        }
    }
}
