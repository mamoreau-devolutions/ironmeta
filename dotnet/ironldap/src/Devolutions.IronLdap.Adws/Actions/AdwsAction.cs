using System.Globalization;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>A request of a custom action (MS-ADCAP), for a client to send and for a server to read.</summary>
public abstract class AdwsAction : AdwsContract
{
    private protected AdwsAction()
    {
    }

    /// <summary>The service that has the action.</summary>
    public abstract AdwsService Service { get; }

    /// <summary>The last part of its URI.</summary>
    internal abstract string Name { get; }

    internal string Uri => $"{Namespace}/{Service}/{Name}";

    /// <summary>The message for a server.</summary>
    /// <param name="to">The address of the service.</param>
    /// <param name="messageId">The identifier of the message.</param>
    /// <param name="port">Which directory of the server it is for, by its LDAP port.</param>
    public SoapMessage ToMessage(string to, string messageId, int port)
    {
        var message = new SoapMessage(Uri, to) { MessageId = messageId };
        message.Headers.Add(new XElement(
            Namespace + "Server",
            new XAttribute(SoapMessage.Soap + "mustUnderstand", "1"),
            string.Create(CultureInfo.InvariantCulture, $"ldap:{port}")));
        message.Body.Add(Write());
        return message;
    }

    /// <summary>The LDAP port that says which directory of the server a message is for.</summary>
    /// <exception cref="WireFormatException">It does not say.</exception>
    public static int DirectoryPort(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var server = message.Headers.FirstOrDefault(header => header.Name == Namespace + "Server")?.Value.Trim();
        return server?.StartsWith("ldap:", StringComparison.Ordinal) == true
            && ushort.TryParse(server.AsSpan(5), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                ? port
                : throw new WireFormatException("the message does not say for which directory it is");
    }

    /// <summary>Reads the request of this kind; null when <paramref name="message"/> is another one.</summary>
    /// <exception cref="WireFormatException">It is not valid.</exception>
    public static T? TryRead<T>(SoapMessage message)
        where T : AdwsAction, new()
    {
        ArgumentNullException.ThrowIfNull(message);
        var kind = new T();
        if (message.Action != kind.Uri)
        {
            return null;
        }

        var body = message.Body.FirstOrDefault(element => element.Name == Namespace + kind.ElementName);
        return Read<T>(body ?? throw new WireFormatException($"the body has no {kind.ElementName}"));
    }

    /// <summary>The refusal of a server.</summary>
    public SoapFault Refuse(AdwsActionError error)
    {
        ArgumentNullException.ThrowIfNull(error);
        var argument = error.ParameterName is null ? null : new[]
        {
            AdwsFields.ToElement("Message", error.Message),
            AdwsFields.ToElement("ParameterName", error.ParameterName),
            AdwsFields.ToElement("ShortMessage", (object?)null),
        };
        var directory = error.DirectoryError is not { } details ? null : new[]
        {
            AdwsFields.ToElement("ErrorCode", details.ResultCode?.Value),
            AdwsFields.ToElement("ExtendedErrorMessage", details.DiagnosticMessage),
            AdwsFields.ToElement("MatchedDN", details.MatchedDn),
            AdwsFields.ToElement("Message", details.Message),
            AdwsFields.ToElement("Referral", details.Referrals),
            AdwsFields.ToElement("ShortMessage", (object?)null),
            AdwsFields.ToElement("Win32ErrorCode", details.Win32Error),
        };
        var fault = new XElement(
            Namespace + $"{Name}Fault",
            AdwsFields.ToElement("ArgumentError", (object?)argument),
            AdwsFields.ToElement("DirectoryError", (object?)directory),
            AdwsFields.ToElement("Error", argument is null && directory is null ? error.Message : (object?)null),
            AdwsFields.ToElement("ShortError", (object?)null));
        var reason = directory is null
            ? "The operation failed because of a bad parameter."
            : "Active Directory returned an error processing the operation.";
        return new SoapFault("Sender", $"{Name}Fault", reason) { Detail = new(SoapMessage.Soap + "Detail", fault) };
    }
}

/// <summary>A request of a custom action whose answer is a <typeparamref name="TResponse"/>.</summary>
public abstract class AdwsAction<TResponse> : AdwsAction
    where TResponse : AdwsContract, new()
{
    private protected AdwsAction()
    {
    }

    /// <summary>The answer to a request of this kind.</summary>
    public SoapMessage Respond(SoapMessage request, TResponse response)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(response);
        var message = SoapMessage.Response($"{request.Action}Response", request.MessageId);
        message.Body.Add(response.Write($"{Name}Response"));
        return message;
    }

    /// <summary>Reads the answer.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    /// <exception cref="WireFormatException">It is not valid.</exception>
    public TResponse ReadResponse(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var response = new TResponse();
        if (response is ChangedResponse)
        {
            // The change was made, whatever the name of the element that says so.
            message.Check();
            return response;
        }

        return Read<TResponse>(message.Result(Namespace + response.ElementName));
    }
}

/// <summary>Why a custom action was refused.</summary>
/// <param name="Message">For a person.</param>
public sealed record AdwsActionError(string Message)
{
    /// <summary>The value of the request that is not valid, for an error of one.</summary>
    public string? ParameterName { get; init; }

    /// <summary>For an operation that the directory refused.</summary>
    public AdwsDirectoryError? DirectoryError { get; init; }

    /// <summary>Reads the <c>Detail</c> of a fault; null when it is not of a custom action.</summary>
    internal static AdwsActionError? FromDetail(XElement detail)
    {
        foreach (var fault in detail.Elements())
        {
            if (AdwsFields.Find(fault, "DirectoryError") is { } directory)
            {
                string Text(string name) => AdwsFields.Find(directory, name)?.Value.Trim() ?? "";
                uint? Number(string name) =>
                    uint.TryParse(Text(name), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null;
                return new(Text("Message"))
                {
                    DirectoryError = new()
                    {
                        ResultCode = Number("ErrorCode") is { } code ? new ResultCode(code) : null,
                        Win32Error = Number("Win32ErrorCode"),
                        Message = Text("Message"),
                        DiagnosticMessage = Text("ExtendedErrorMessage"),
                        MatchedDn = Text("MatchedDN"),
                        Referrals = AdwsFields.Texts(directory, "Referral"),
                    },
                };
            }

            if (AdwsFields.Find(fault, "ArgumentError") is { } argument)
            {
                return new(AdwsFields.Find(argument, "Message")?.Value.Trim() ?? "")
                {
                    ParameterName = AdwsFields.Find(argument, "ParameterName")?.Value.Trim() ?? "",
                };
            }

            if (AdwsFields.Find(fault, "Error") is { } error)
            {
                return new(error.Value.Trim());
            }
        }

        return null;
    }
}
