using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.KdcServer;

/// <summary>Ends an exchange with an error for the client (<c>KRB-ERROR</c>, RFC 4120 5.9.1).</summary>
/// <param name="code">A <see cref="KerberosErrorCode"/>.</param>
/// <param name="text">For the client, so without anything that it did not send, and in ASCII.</param>
internal sealed class KdcRefusal(int code, string text) : Exception(text)
{
    internal int Code => code;
}
