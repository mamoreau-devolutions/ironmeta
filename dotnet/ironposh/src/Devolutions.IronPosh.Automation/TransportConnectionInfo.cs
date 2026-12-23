using System.Management.Automation;
using System.Management.Automation.Internal;
using System.Management.Automation.Remoting.Client;
using System.Management.Automation.Runspaces;

namespace Devolutions.IronPosh.Automation;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>
/// Runspaces and runspace pools of PowerShell itself over a transport of IronPosh: give it to
/// <see cref="RunspaceFactory.CreateRunspacePool(int, int, RunspaceConnectionInfo)"/> or
/// <see cref="RunspaceFactory.CreateRunspace(RunspaceConnectionInfo)"/>.
/// </summary>
/// <remarks>
/// <para>PowerShell runs event handlers, and what follows an <c>await</c> of its <c>BeginOpen</c> or <c>BeginInvoke</c>, on
/// the thread that handles what the server sends. Code there must not wait for the server, as
/// <see cref="RunspacePool.GetAvailableRunspaces"/> does, or it waits for ever. <see cref="RunspaceExtensions.OpenAsync(RunspacePool, CancellationToken)"/> goes on
/// elsewhere.</para>
/// <para>Sessions are not disconnected and connected again.</para>
/// </remarks>
public class TransportConnectionInfo : RunspaceConnectionInfo
{
    private readonly Func<IPsrpTransport>? _factory;

    /// <param name="computerName">The name of the server, for messages and the properties of the session.</param>
    /// <param name="factory">Creates the transport of a session, which is not open yet, and which the session disposes.</param>
    public TransportConnectionInfo(string computerName, Func<IPsrpTransport> factory)
        : this(computerName)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _factory = factory;
    }

    /// <summary>For classes that override <see cref="CreateTransport"/> and <see cref="Clone"/>.</summary>
    protected TransportConnectionInfo(string computerName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(computerName);
        ComputerName = computerName;
    }

    public sealed override string ComputerName { get; set; }

    /// <summary>The account. Whoever creates the transport decides whether it matters.</summary>
    public override PSCredential? Credential { get; set; }

    /// <inheritdoc cref="Credential"/>
    public override AuthenticationMechanism AuthenticationMechanism { get; set; }

    /// <summary>Not used.</summary>
    public override string CertificateThumbprint { get; set; } = "";

    protected sealed override bool CanCreateClientRemotingTransport => true;

    /// <summary>Whether the transport depends on the Windows user of the thread that opens the session.</summary>
    internal virtual bool IsOfWhoOpens => false;

    /// <summary>
    /// Creates the transport of a session. PowerShell asks for it when the runspace or the pool is created, before it is
    /// opened.
    /// </summary>
    protected internal virtual IPsrpTransport CreateTransport() => _factory!();

    public override RunspaceConnectionInfo Clone()
    {
        var copy = new TransportConnectionInfo(ComputerName, _factory!)
        {
            Credential = Credential,
            AuthenticationMechanism = AuthenticationMechanism,
            CertificateThumbprint = CertificateThumbprint,
        };
        CopyTo(copy);
        return copy;
    }

    /// <summary>Copies the time limits, the cultures and the options of PowerShell.</summary>
    protected void CopyTo(TransportConnectionInfo copy)
    {
        ArgumentNullException.ThrowIfNull(copy);
        copy.Culture = Culture;
        copy.UICulture = UICulture;
        copy.OpenTimeout = OpenTimeout;
        copy.CancelTimeout = CancelTimeout;
        copy.OperationTimeout = OperationTimeout;
        copy.IdleTimeout = IdleTimeout;
        CopyClientTransportOptionsTo(copy);
    }

    public sealed override BaseClientSessionTransportManager CreateClientSessionTransportManager(
        ClientRemotingTransportCreationContext context) => new SessionTransportManager(context, this);

    public sealed override BaseClientSessionTransportManager CreateClientSessionTransportManager(
        Guid instanceId, string sessionName, PSRemotingCryptoHelper cryptoHelper) =>
        CreateClientSessionTransportManager(new ClientRemotingTransportCreationContext(instanceId, sessionName, this, cryptoHelper));
}
