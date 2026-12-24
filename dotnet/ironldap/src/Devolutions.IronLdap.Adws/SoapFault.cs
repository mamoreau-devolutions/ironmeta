using System.Globalization;
using System.Text;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Adws;

/// <summary>Why the server refused an operation.</summary>
/// <param name="Code"><c>Sender</c> or <c>Receiver</c>: who has to change something.</param>
/// <param name="Subcode">The error, without its prefix, such as <c>InvalidPropertyFault</c>.</param>
/// <param name="Reason">For a person, in the language of the server.</param>
public sealed record SoapFault(string Code, string Subcode, string Reason)
{
    private static readonly XNamespace Soap = SoapMessage.Soap;
    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;

    /// <summary>The <c>Detail</c> element.</summary>
    public XElement? Detail { get; init; }

    /// <summary>The error of the directory, when it is one (MS-ADDM 2.6, MS-ADCAP 2.2.4.7).</summary>
    public AdwsDirectoryError? DirectoryError
    {
        get
        {
            if (Detail?.Element(Ad + "FaultDetail")?.Element(Ad + "DirectoryError") is not { } error)
            {
                return ActionError?.DirectoryError;
            }

            string? Text(string name) => error.Element(Ad + name)?.Value.Trim();
            uint? Number(string name) =>
                uint.TryParse(Text(name), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null;
            return new AdwsDirectoryError
            {
                ResultCode = Number("ErrorCode") is { } code ? new ResultCode(code) : null,
                Win32Error = Number("Win32ErrorCode"),
                Message = Text("Message") ?? "",
                DiagnosticMessage = Text("ExtendedErrorMessage") ?? "",
                MatchedDn = Text("MatchedDN") ?? "",
                Referrals = [.. error.Elements(Ad + "Referral").Select(e => e.Value.Trim())],
            };
        }
    }

    /// <summary>Why a custom action was refused (MS-ADCAP 2.2.4.6); null for a fault of something else.</summary>
    public AdwsActionError? ActionError => Detail is null ? null : AdwsActionError.FromDetail(Detail);

    public static SoapFault FromElement(XElement fault)
    {
        ArgumentNullException.ThrowIfNull(fault);
        static string Local(XElement? value) => value is null ? "" : value.Value.Trim().Split(':')[^1];
        var code = fault.Element(Soap + "Code");
        return new(
            Local(code?.Element(Soap + "Value")),
            Local(code?.Element(Soap + "Subcode")?.Element(Soap + "Value")),
            fault.Element(Soap + "Reason")?.Element(Soap + "Text")?.Value.Trim() ?? "")
        {
            Detail = fault.Element(Soap + "Detail"),
        };
    }

    /// <param name="subcodeNamespace">The namespace of <see cref="Subcode"/>.</param>
    public XElement ToElement(XNamespace subcodeNamespace)
    {
        ArgumentNullException.ThrowIfNull(subcodeNamespace);
        return new(
            Soap + "Fault",
            new XAttribute(XNamespace.Xmlns + "s", Soap),
            new XElement(
                Soap + "Code",
                new XElement(Soap + "Value", $"s:{Code}"),
                new XElement(
                    Soap + "Subcode",
                    new XElement(
                        Soap + "Value",
                        new XAttribute(XNamespace.Xmlns + "e", subcodeNamespace),
                        $"e:{Subcode}"))),
            new XElement(
                Soap + "Reason",
                new XElement(Soap + "Text", new XAttribute(XNamespace.Xml + "lang", "en-US"), Reason)),
            Detail);
    }

    public override string ToString()
    {
        var text = new StringBuilder($"{(Subcode.Length == 0 ? Code : Subcode)}: {Reason}");
        if (DirectoryError is { } error)
        {
            text.Append(CultureInfo.InvariantCulture, $" ({error.Message})");
            if (error.DiagnosticMessage.TrimEnd('\0') is { Length: > 0 } diagnostic)
            {
                text.Append(CultureInfo.InvariantCulture, $" [{diagnostic}]");
            }
        }
        else
        {
            // Such as the name of the attribute that is not valid.
            foreach (var value in Detail?.DescendantNodes().OfType<XText>().Select(t => t.Value.Trim()) ?? [])
            {
                text.Append(value.Length == 0 ? "" : $" [{value}]");
            }
        }

        return text.ToString();
    }
}

/// <summary>An error of the directory, with what LDAP says of it.</summary>
public sealed record AdwsDirectoryError
{
    /// <summary>The <c>resultCode</c> of LDAP.</summary>
    public ResultCode? ResultCode { get; init; }

    public uint? Win32Error { get; init; }

    public string Message { get; init; } = "";

    /// <summary>The <c>diagnosticMessage</c> of LDAP.</summary>
    public string DiagnosticMessage { get; init; } = "";

    public string MatchedDn { get; init; } = "";

    public IReadOnlyList<string> Referrals { get; init; } = [];

    /// <summary>The <see cref="SoapFault.Detail"/> of a fault that has this error.</summary>
    public XElement ToDetail()
    {
        var ad = SoapMessage.ActiveDirectory;
        return new(
            SoapMessage.Soap + "Detail",
            new XElement(
                ad + "FaultDetail",
                new XElement(
                    ad + "DirectoryError",
                    new XElement(ad + "Message", Message),
                    ResultCode is { } code ? new XElement(ad + "ErrorCode", code.Value) : null,
                    new XElement(ad + "ExtendedErrorMessage", DiagnosticMessage),
                    new XElement(ad + "MatchedDN", MatchedDn),
                    Referrals.Select(referral => new XElement(ad + "Referral", referral)),
                    Win32Error is { } error ? new XElement(ad + "Win32ErrorCode", error) : null)));
    }
}
