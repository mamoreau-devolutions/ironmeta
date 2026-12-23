namespace Devolutions.IronMeta.Security;

/// <summary>What a client asks <c>InitializeSecurityContext</c> for (<c>ISC_REQ_</c>), and is told it got.</summary>
internal static class ContextFlags
{
    internal const uint Confidentiality = 0x10;
    internal const uint Integrity = 0x10000;

    /// <summary>
    /// Asks Windows not to negotiate signatures that nobody asked for: a server may refuse them under TLS.
    /// </summary>
    internal const uint NoIntegrity = 0x800000;

    internal const uint Delegate = 0x1;
    private const uint MutualAuth = 0x2;
    private const uint ReplayDetect = 0x4;
    private const uint SequenceDetect = 0x8;
    private const uint AllocateMemory = 0x100;
    private const uint UseDceStyle = 0x200;

    internal static uint Of(ClientSecurityOptions options)
    {
        var flags = AllocateMemory | MutualAuth;
        if (options.Delegate)
        {
            flags |= Delegate;
        }

        if (options.Sign || options.Encrypt)
        {
            flags |= Integrity | ReplayDetect | SequenceDetect;
        }

        if (options.Encrypt)
        {
            flags |= Confidentiality;
        }

        if (options.DceStyle)
        {
            flags |= UseDceStyle;
        }

        return flags;
    }

    /// <summary>
    /// Fails a login that Windows completed without what was asked for. Delegation is not part of it: it is the domain's to give.
    /// </summary>
    /// <param name="isNtlm">NTLM cannot prove the server's identity, whatever it reports.</param>
    internal static void CheckGranted(uint asked, uint granted, bool isNtlm)
    {
        var missing = asked & ~granted;
        if ((missing & (Integrity | Confidentiality | ReplayDetect | SequenceDetect)) != 0)
        {
            throw new SecurityContextException(SecurityError.Other, "the server does not protect messages as asked");
        }

        if (!isNtlm && (missing & MutualAuth) != 0)
        {
            throw new SecurityContextException(SecurityError.Other, "the server did not prove its identity");
        }
    }
}
