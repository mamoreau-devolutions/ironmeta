using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronPosh.WinRm;

/// <summary>
/// WinRM refused a request for the session, or for a pipeline: the account may not use the configuration, there is no such
/// configuration, a quota is reached, the session is gone.
/// </summary>
public sealed class WinRmFaultException : PowerShellException
{
    public WinRmFaultException(WsManFaultException fault)
        : base(fault?.Fault.Message ?? fault?.Fault.Reason ?? "", fault)
    {
        ArgumentNullException.ThrowIfNull(fault);
        Fault = fault.Fault;
        if (Fault.WsManCode is { } code)
        {
            HResult = unchecked((int)code);
        }
    }

    public Fault Fault { get; }
}
