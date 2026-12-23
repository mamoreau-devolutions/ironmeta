using System.Net.Security;

namespace Devolutions.IronLdap;

/// <summary>
/// TLS that gives access to its transport: Windows decrypts nothing more once this side ended its writing. The test
/// server is built with this file too.
/// </summary>
internal sealed class TlsStream(Stream transport) : SslStream(transport, leaveInnerStreamOpen: false)
{
    public Stream Transport => InnerStream;
}
