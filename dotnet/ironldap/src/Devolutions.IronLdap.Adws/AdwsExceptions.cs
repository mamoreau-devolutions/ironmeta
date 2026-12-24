using System.Security.Authentication;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>The server refused an operation. The session goes on.</summary>
public sealed class AdwsFaultException(SoapFault fault) : Exception(fault?.ToString())
{
    public SoapFault Fault { get; } = fault ?? throw new ArgumentNullException(nameof(fault));
}

/// <summary>The server refused the authentication.</summary>
public sealed class AdwsLogonException : AuthenticationException
{
    /// <param name="status">The HRESULT that the server gave.</param>
    public AdwsLogonException(uint status)
        : base($"the server refused the authentication: 0x{status:X8}") => Status = status;

    /// <param name="innerException">How the connection ended during the authentication.</param>
    public AdwsLogonException(Exception innerException)
        : base("the server closed the connection during the authentication", innerException)
    {
    }

    /// <summary>
    /// The HRESULT that the server gave, such as 0x8009030C (<c>SEC_E_LOGON_DENIED</c>); 0 when it closed the connection during
    /// the authentication and gave none. A domain controller closes it so fast that its answer may be lost.
    /// </summary>
    public uint Status { get; }
}

/// <summary>The server ended the session with an error of the framing.</summary>
public sealed class AdwsSessionException(string uri) : WireFormatException($"the server ended the session: {uri}")
{
    /// <summary>
    /// The error, such as <c>http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound</c>.
    /// </summary>
    public string Uri { get; } = uri;
}
