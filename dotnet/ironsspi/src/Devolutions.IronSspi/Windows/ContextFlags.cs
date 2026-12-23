using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Windows;

/// <summary>What <c>InitializeSecurityContext</c> is asked for (<c>ISC_REQ_</c>), and tells it gave.</summary>
internal static class ContextFlags
{
    internal const uint Delegate = 0x1;

    private const uint MutualAuthentication = 0x2;
    private const uint ReplayDetection = 0x4;
    private const uint SequenceDetection = 0x8;
    private const uint Confidentiality = 0x10;
    private const uint AllocateMemory = 0x100;
    private const uint DceStyle = 0x200;
    private const uint Integrity = 0x10000;

    /// <summary>Not to negotiate signatures that nobody asked for: a server may refuse them under TLS.</summary>
    private const uint NoIntegrity = 0x800000;

    internal static uint Of(ClientSecurityOptions options) => AllocateMemory | MutualAuthentication
        | (options.Delegate ? Delegate : 0)
        | (options.DceStyle ? DceStyle : 0)
        | (options.Encrypt ? Confidentiality : 0)
        | (options.Sign || options.Encrypt ? Integrity | ReplayDetection | SequenceDetection : NoIntegrity);

    /// <summary>
    /// Fails a login that Windows completed without what was asked for. Delegation is no part of it, as it is the
    /// domain's to give.
    /// </summary>
    /// <param name="asked">What <see cref="Of"/> returned.</param>
    /// <param name="granted">What Windows tells after the last step.</param>
    /// <param name="isNtlm">NTLM cannot prove the server's identity, whatever Windows tells.</param>
    internal static void CheckGranted(uint asked, uint granted, bool isNtlm)
    {
        var missing = asked & ~granted;
        if ((missing & (Integrity | Confidentiality | ReplayDetection | SequenceDetection)) != 0)
        {
            throw new SecurityContextException(SecurityError.Other, "the server does not protect messages as asked");
        }

        if (!isNtlm && (missing & MutualAuthentication) != 0)
        {
            throw new SecurityContextException(SecurityError.Other, "the server did not prove its identity");
        }
    }
}
