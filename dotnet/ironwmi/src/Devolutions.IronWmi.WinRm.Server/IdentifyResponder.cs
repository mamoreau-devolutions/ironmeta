using System.Text;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>
/// Answers <c>Identify</c> (DSP0226 11). The server does it for clients that did not authenticate; the others ask the
/// service, which may answer with this.
/// </summary>
public static class IdentifyResponder
{
    /// <summary>The envelope that answers <paramref name="envelope"/>; null when it is not an <c>Identify</c>.</summary>
    /// <param name="envelope">The request.</param>
    /// <param name="isAuthenticated">
    /// Whether the client authenticated: as WinRM, only it learns the system's version and the security profiles.
    /// </param>
    public static string? Respond(string envelope, bool isAuthenticated)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        try
        {
            if (!envelope.Contains("Identify", StringComparison.Ordinal)
                || Xml.Parse(envelope).Child("Body")?.Child("Identify") is null)
            {
                return null;
            }
        }
        catch (WsManException)
        {
            return null;
        }

        var x = new StringBuilder();
        x.Append("<s:Envelope xmlns:s=\"").Append(Ns.Soap).Append("\" xmlns:wsmid=\"").Append(Ns.Identity)
            .Append("\"><s:Header/><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>").Append(Ns.WsMan)
            .Append("</wsmid:ProtocolVersion><wsmid:ProductVendor>ironwmi</wsmid:ProductVendor><wsmid:ProductVersion>")
            .Append(isAuthenticated ? "OS: 10.0.0 SP: 0.0 Stack: 3.0" : "OS: 0.0.0 SP: 0.0 Stack: 3.0")
            .Append("</wsmid:ProductVersion>");
        if (isAuthenticated)
        {
            x.Append("<wsmid:SecurityProfiles>");
            foreach (var scheme in new[] { "http", "https" })
            {
                x.Append("<wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/")
                    .Append(scheme).Append("/spnego-kerberos</wsmid:SecurityProfileName>");
            }

            x.Append("</wsmid:SecurityProfiles>");
        }

        return x.Append("</wsmid:IdentifyResponse></s:Body></s:Envelope>").ToString();
    }
}
