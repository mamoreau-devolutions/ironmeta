using System.Management.Automation;
using System.Management.Automation.Host;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;

namespace Devolutions.IronPosh.Automation;

/// <summary>
/// Makes the <see cref="PSSession"/> of <c>Enter-PSSession -Session</c>, <c>Invoke-Command -Session</c> and the other commands,
/// over a transport of IronPosh.
/// </summary>
/// <remarks>
/// It works in any <c>pwsh</c> of version 7.6 or later, and not only where <see cref="TransportConnectionInfo"/> does: PowerShell
/// loads it with <c>Add-Type -Path</c>.
/// </remarks>
public static class RemoteSession
{
    private static readonly TimeSpan Interval = TimeSpan.FromMilliseconds(100);

    /// <summary>Opens a session. <c>Remove-PSSession</c> ends it.</summary>
    /// <param name="transport">A transport that is not open yet; the session owns it, also when this fails.</param>
    /// <param name="computerName">The name to show for the server, in the prompt and with the output.</param>
    /// <param name="cmdlet">
    /// Whoever asks, <c>$PSCmdlet</c> in a script: <c>Get-PSSession</c> then lists the session, the host is that of the cmdlet, and
    /// Ctrl+C gives up opening it.
    /// </param>
    /// <param name="host">For what the scripts ask and write; null for that of the cmdlet, or for none.</param>
    /// <param name="name">The name of the session; null for one that PowerShell chooses.</param>
    /// <exception cref="PSRemotingTransportException">
    /// The session could not be opened; the inner exception says why.
    /// </exception>
    public static PSSession Open(
        IPsrpTransport transport, string computerName, PSCmdlet? cmdlet = null, PSHost? host = null, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentException.ThrowIfNullOrWhiteSpace(computerName);
        var runspace = RunspaceFactory.CreateRunspace(
            new SessionConnectionInfo(computerName, transport), host ?? cmdlet?.Host, TypeTable.LoadDefaultTypeFiles(), null, name);
        try
        {
            using var changed = new ManualResetEventSlim();
            runspace.StateChanged += (_, e) =>
            {
                if (e.RunspaceStateInfo.State is not RunspaceState.Opening)
                {
                    changed.Set();
                }
            };
            runspace.OpenAsync();
            while (!changed.Wait(Interval))
            {
                if (cmdlet?.Stopping == true)
                {
                    throw new System.Management.Automation.PipelineStoppedException();
                }
            }

            if (runspace.RunspaceStateInfo is { State: not RunspaceState.Opened } state)
            {
                throw state.Reason ?? new PSRemotingTransportException("the session has ended");
            }

            return PSSession.Create(runspace, "IronPosh", cmdlet);
        }
        catch
        {
            runspace.Dispose();
            throw;
        }
    }
}
