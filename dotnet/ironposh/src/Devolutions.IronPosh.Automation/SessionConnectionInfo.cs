using System.Management.Automation;
using System.Management.Automation.Internal;
using System.Management.Automation.Remoting.Client;
using System.Management.Automation.Runspaces;

namespace Devolutions.IronPosh.Automation;

/// <summary>
/// One runspace over a transport of IronPosh, with nothing but what every PowerShell 7 has: see <see cref="RemoteSession"/>.
/// </summary>
/// <remarks>
/// Its types must load in a PowerShell that lacks the opening for transports of <see cref="TransportConnectionInfo"/>, which is
/// why neither derives from the other.
/// </remarks>
internal sealed class SessionConnectionInfo : RunspaceConnectionInfo
{
    private readonly IPsrpTransport _transport;

    public SessionConnectionInfo(string computerName, IPsrpTransport transport) => (ComputerName, _transport) = (computerName, transport);

    public override string ComputerName { get; set; }

    /// <summary>Not used, nor are the next two: the transport has them.</summary>
    public override PSCredential? Credential { get; set; }

    public override AuthenticationMechanism AuthenticationMechanism { get; set; }

    public override string CertificateThumbprint { get; set; } = "";

    /// <summary>PowerShell opens the copy, and never both.</summary>
    public override RunspaceConnectionInfo Clone() => new SessionConnectionInfo(ComputerName, _transport)
    {
        Culture = Culture,
        UICulture = UICulture,
        OpenTimeout = OpenTimeout,
        CancelTimeout = CancelTimeout,
        OperationTimeout = OperationTimeout,
        IdleTimeout = IdleTimeout,
    };

    public override BaseClientSessionTransportManager CreateClientSessionTransportManager(
        Guid instanceId, string sessionName, PSRemotingCryptoHelper cryptoHelper) =>
        new LineTransportManager(instanceId, _transport, cryptoHelper);
}
