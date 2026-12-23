using System.Management.Automation.Remoting;
using System.Management.Automation.Remoting.Client;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Automation;

/// <summary>
/// Sends the fragments of a session or a pipeline one after the other. PowerShell either has one at once, or gives it later
/// by itself: there is never more than one under way.
/// </summary>
/// <param name="pipelineId">The pipeline; empty for the session.</param>
/// <param name="session">What sends them.</param>
/// <param name="next">The next fragment; null when PowerShell calls <see cref="Send"/> with it.</param>
/// <param name="report">Told of a failure.</param>
internal sealed class Outbox(
    Guid pipelineId,
    SessionTransportManager session,
    Func<(byte[]? Data, ClientRemotingDataPriority Priority)> next,
    Action<Exception, TransportMethodEnum> report)
{
    /// <summary>Sends what waits, without waiting for it.</summary>
    public void Continue() => _ = Task.Run(() => SendAllAsync(null, default));

    /// <summary>Sends a fragment, and what waits behind it, without waiting for them.</summary>
    public void Send(byte[] data, ClientRemotingDataPriority priority) => _ = Task.Run(() => SendAllAsync(data, priority));

    private async Task SendAllAsync(byte[]? data, ClientRemotingDataPriority priority)
    {
        try
        {
            while (true)
            {
                if (data is null)
                {
                    (data, priority) = next();
                    if (data is null)
                    {
                        return;
                    }
                }

                var stream = priority == ClientRemotingDataPriority.PromptResponse ? PsrpStream.PromptResponse : PsrpStream.Default;
                await session.SendAsync(pipelineId, stream, data).ConfigureAwait(false);
                data = null;
            }
        }
        catch (Exception e)
        {
            report(e, TransportMethodEnum.SendShellInputEx);
        }
    }
}
