using System.Text;

namespace Devolutions.IronWmi.WsMan;

/// <summary>The operation that the header of an envelope names.</summary>
/// <param name="Id">Its number, in upper case and without <c>uuid:</c>.</param>
/// <param name="IsRepeated">The client asks for the answer again (<c>mustUnderstand="true"</c>).</param>
public sealed record RobustOperation(string Id, bool IsRepeated);

/// <summary>The kinds of resources, whose support a server tells apart.</summary>
public enum ResourceKind
{
    /// <summary>WMI and other CIM classes.</summary>
    Management,

    /// <summary>Shells, those of PowerShell included.</summary>
    Shell,
}

/// <summary>What a client has to know of a request before it asks for its answer again.</summary>
/// <param name="Kind">What it is about.</param>
/// <param name="IsSaved">
/// Windows keeps the answers of such requests: those of a shell's <c>Command</c>, <c>Send</c> and <c>Receive</c>, and those of
/// WMI. It runs a <c>Create</c>, <c>Signal</c> or <c>Delete</c> of a shell again, and a <c>Release</c>.
/// </param>
public readonly record struct Repeatable(ResourceKind Kind, bool IsSaved);

/// <summary>
/// Robust connections ([MS-WSMV] 3.1.4.1.39): a client that lost its connection asks for the answer of the request that it had
/// sent, instead of having it run again.
/// </summary>
/// <remarks>
/// An <c>OperationID</c> in the header names the request. A server that knows of it puts it in its answer, and keeps the answer
/// for a while after the connection is lost. The client then sends the same request over another connection, with
/// <c>mustUnderstand="true"</c> on the <c>OperationID</c>, and gets an <c>Acknowledge</c> message and the answer.
/// </remarks>
public static class Robust
{
    /// <summary>How long a server keeps the answer of a request whose connection is lost: 3 minutes and 15 seconds.</summary>
    public static readonly TimeSpan Retention = TimeSpan.FromSeconds(195);

    /// <summary>
    /// How long a client may ask for the answer: less than <see cref="Retention"/>, after which the server would run the
    /// request again.
    /// </summary>
    public static readonly TimeSpan Retry = TimeSpan.FromSeconds(185);

    /// <summary>Where the actions of the messages about the connection itself begin.</summary>
    private const string Control = "http://schemas.microsoft.com/wbem/wsman/1/wsman/";

    private const string Shell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/";
    private const string WmiResource = "http://schemas.microsoft.com/wbem/wsman/1/wmi/";

    /// <summary>The resources of the CIM classes of any vendor.</summary>
    private const string CimResource = "http://schemas.dmtf.org/wbem/wscim/1/";

    /// <summary>The longest <c>OperationID</c> that is read: longer than a <c>uuid:</c>.</summary>
    private const int MaxId = 128;

    /// <summary>What <paramref name="envelope"/> asks for; null when it cannot be read.</summary>
    public static Repeatable? RepeatableOf(string envelope)
    {
        if (TryParse(envelope)?.Child("Header") is not { } header || header.Child("Action")?.Text.Trim() is not { } action)
        {
            return null;
        }

        var resource = header.Child("ResourceURI")?.Text.Trim() ?? "";
        if (resource.StartsWith(WmiResource, StringComparison.Ordinal) || resource.StartsWith(CimResource, StringComparison.Ordinal))
        {
            var isMethod = action.StartsWith(resource + "/", StringComparison.Ordinal);
            return new(
                ResourceKind.Management,
                isMethod || action is Actions.Get or Actions.Put or Actions.Create or Actions.Delete
                    or Actions.Enumerate or Actions.Pull);
        }

        return new(ResourceKind.Shell, action is Shell + "Command" or Shell + "Send" or Shell + "Receive");
    }

    /// <summary>
    /// Takes the operation out of the header of an envelope; null when it names none, or cannot be read.
    /// </summary>
    /// <param name="envelope">The envelope.</param>
    /// <param name="rest">The envelope without the operation.</param>
    /// <exception cref="WsManException">
    /// It names more than one operation, or is not the first message of the operation.
    /// </exception>
    public static RobustOperation? TakeOperation(string envelope, out string rest)
    {
        rest = envelope;
        if (ReadHeader(envelope) is not { Fields.Count: > 0 } header)
        {
            return null;
        }

        var text = new StringBuilder(envelope.Length);
        var at = 0;
        foreach (var (start, end) in header.Fields)
        {
            text.Append(envelope, at, start - at);
            at = end;
        }

        rest = text.Append(envelope, at, envelope.Length - at).ToString();
        if (header.Ids is not [var (id, isRepeated)])
        {
            throw WsManException.Protocol("not one OperationID");
        }

        if (header.Sequences is not ([] or ["1"]))
        {
            throw WsManException.Protocol("a SequenceId other than 1");
        }

        // Windows writes `uuid:` twice in some messages.
        while (id.StartsWith("uuid:", StringComparison.Ordinal))
        {
            id = id["uuid:".Length..];
        }

        if (id.Length is 0 or > MaxId || id.AsSpan().ContainsAnyExceptInRange('!', '~'))
        {
            throw WsManException.Protocol("not an OperationID");
        }

        return new(id.ToUpperInvariant(), isRepeated);
    }

    /// <summary>
    /// Names the operation in the header of an envelope that names none yet; null when it has no header.
    /// </summary>
    public static string? PutOperation(string envelope, RobustOperation operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        if (ReadHeader(envelope) is not { Fields.Count: 0, End: var end })
        {
            return null;
        }

        // With their namespaces: the envelope may be of anyone.
        const string Names = $"xmlns:p=\"{Ns.MsWsMan}\" xmlns:s=\"{Ns.Soap}\"";
        var must = operation.IsRepeated ? "true" : "false";
        return string.Concat(
            envelope.AsSpan(0, end),
            $"<p:OperationID {Names} s:mustUnderstand=\"{must}\">uuid:{Xml.Escape(operation.Id)}</p:OperationID>",
            $"<p:SequenceId {Names} s:mustUnderstand=\"false\">1</p:SequenceId>",
            envelope.AsSpan(end));
    }

    /// <summary>The message that comes before an answer that is sent again.</summary>
    public static string Acknowledge(RobustOperation operation, string messageId)
    {
        ArgumentNullException.ThrowIfNull(operation);
        return $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:a=\"{Ns.Addressing}\" xmlns:w=\"{Ns.WsMan}\" xmlns:p=\"{Ns.MsWsMan}\"><s:Header>"
            + $"<a:To>{Ns.Anonymous}</a:To>"
            + $"<w:ResourceURI s:mustUnderstand=\"true\">{Control}RobustConnection</w:ResourceURI>"
            + $"<a:Action s:mustUnderstand=\"true\">{Control}Acknowledge</a:Action>"
            + $"<a:MessageID>{Xml.Escape(messageId)}</a:MessageID><p:OperationID>uuid:{Xml.Escape(operation.Id)}</p:OperationID></s:Header>"
            + "<s:Body><p:LastSequenceIdReceived>1</p:LastSequenceIdReceived></s:Body></s:Envelope>";
    }

    /// <summary>
    /// The answer in the messages that a server sent, one after the other, without those that are about the connection.
    /// </summary>
    /// <exception cref="WsManException">There is not one answer.</exception>
    public static string Answer(string messages)
    {
        // Nearly always one message, which is read later.
        if (!messages.Contains(Control, StringComparison.Ordinal))
        {
            return messages;
        }

        var reader = new Inspect.Tokenizer(messages);
        var answers = new List<string>();
        var depth = 0;
        var start = 0;
        while (true)
        {
            switch (reader.Next().Kind)
            {
                case Inspect.TokenKind.Start:
                    depth++;
                    continue;
                case Inspect.TokenKind.End:
                    depth--;
                    break;
                case Inspect.TokenKind.Empty:
                    break;
                case Inspect.TokenKind.Other:
                    continue;
                case Inspect.TokenKind.Eof when depth == 0 && answers.Count == 1:
                    return answers[0];
                default:
                    throw WsManException.Protocol("not one answer from the server");
            }

            if (depth == 0)
            {
                var message = messages[start..reader.Position].TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
                start = reader.Position;
                if (!IsControl(message))
                {
                    answers.Add(message);
                }
            }
        }
    }

    /// <summary>Whether a server without robust connections refused to tell the answer of a request.</summary>
    public static bool IsNotUnderstood(string answer) =>
        TryParse(answer)?.Path("Body", "Fault", "Code", "Value")?.Text.Trim() is { } code
        && code[(code.LastIndexOf(':') + 1)..] == "MustUnderstand";

    /// <summary>Whether a message is about the connection, and answers nothing.</summary>
    private static bool IsControl(string message) =>
        TryParse(message)?.Path("Header", "Action")?.Text.Trim() is { } action
        && action.StartsWith(Control, StringComparison.Ordinal)
        && action[Control.Length..].ToUpperInvariant() is "ACKNOWLEDGE" or "ACKNOWLEDGEREQUEST" or "KEEPALIVE";

    private static Element? TryParse(string envelope)
    {
        try
        {
            return Xml.Parse(envelope);
        }
        catch (WsManException)
        {
            return null;
        }
    }

    /// <summary>Where things are in the header of an envelope.</summary>
    /// <param name="End">The end tag of the header.</param>
    /// <param name="Fields">Its <c>OperationID</c> and <c>SequenceId</c>, whole.</param>
    /// <param name="Ids">The texts of the first, and whether they must be understood.</param>
    /// <param name="Sequences">The texts of the second.</param>
    private sealed record Header(
        int End, List<(int Start, int End)> Fields, List<(string Id, bool Must)> Ids, List<string> Sequences);

    /// <summary>Reads the first header; null when there is none, or when it is not well-formed.</summary>
    private static Header? ReadHeader(string envelope)
    {
        var reader = new Inspect.Tokenizer(envelope);
        var found = new Header(0, [], [], []);

        // The open elements: the envelope, the header, a field.
        var depth = 0;
        var isInHeader = false;
        int? field = null;
        while (true)
        {
            var before = reader.Position;
            var token = reader.Next();
            switch (token.Kind)
            {
                case Inspect.TokenKind.Start:
                case Inspect.TokenKind.Empty:
                    var isEmpty = token.Kind == Inspect.TokenKind.Empty;
                    var name = Inspect.Local(token.Name);
                    if (depth == 1 && name == "Header")
                    {
                        if (isEmpty)
                        {
                            return null;
                        }

                        isInHeader = true;
                    }
                    else if (depth == 2 && isInHeader && name is "OperationID" or "SequenceId" or "SequenceID")
                    {
                        field = before;
                    }
                    else if (field is not null)
                    {
                        // Text only.
                        return null;
                    }

                    depth += isEmpty ? 0 : 1;
                    break;
                case Inspect.TokenKind.End:
                    depth--;
                    if (depth == 1 && isInHeader)
                    {
                        return found with { End = before };
                    }

                    break;
                case Inspect.TokenKind.Other:
                    continue;
                default:
                    return null;
            }

            if (depth == 2 && field is { } start)
            {
                field = null;
                found.Fields.Add((start, reader.Position));
                if (TryParse(envelope[start..reader.Position]) is not { } element)
                {
                    return null;
                }

                var text = element.Text.Trim();
                if (element.Name == "OperationID")
                {
                    found.Ids.Add((text, element.Attribute("mustUnderstand") is "true" or "1"));
                }
                else
                {
                    found.Sequences.Add(text);
                }
            }
        }
    }
}
