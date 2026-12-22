using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Connector;

/// <summary>The StartTLS extended operation (RFC 4511 section 4.14).</summary>
public static class StartTls
{
    /// <summary>
    /// Checks the response to <see cref="ExtendedRequest.StartTls"/>. When it returns, the client must start the TLS
    /// handshake.
    /// </summary>
    public static void CheckResponse(ExtendedResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.ResponseName is { } name && name != ExtendedOids.StartTls)
        {
            throw new LdapProtocolException($"StartTLS response named '{name}'");
        }

        if (!response.Result.IsSuccess)
        {
            throw new LdapResultException("StartTLS", response.Result);
        }
    }
}
