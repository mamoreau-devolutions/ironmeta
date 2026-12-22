using Devolutions.IronMeta.Core;

namespace Devolutions.IronPosh.Psrp;

/// <summary>What the peer sent does not follow MS-PSRP.</summary>
public class PsrpException : WireFormatException
{
    public PsrpException(string message)
        : base(message)
    {
    }

    public PsrpException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
