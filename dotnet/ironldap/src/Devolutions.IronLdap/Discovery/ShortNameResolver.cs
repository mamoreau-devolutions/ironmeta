using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>
/// Finds the DNS name of a domain from its short one (NetBIOS). An application can supply its own, such as a list that it
/// keeps.
/// </summary>
public interface IShortNameResolver
{
    /// <summary>
    /// The DNS name of the domain with this short name, such as <c>corp.example.com</c> for <c>CORP</c>; null when it is not
    /// known. Throws <see cref="IOException"/> when nothing could tell.
    /// </summary>
    ValueTask<string?> ResolveAsync(string shortName, CancellationToken cancellationToken = default);
}

/// <summary>
/// Asks Windows (<c>DsGetDcName</c>), which knows the domain of the computer, those of its forest and those they trust: a
/// computer outside of any domain knows none, unless its network still has NetBIOS.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsShortNameResolver : IShortNameResolver
{
    private const uint ForceRediscovery = 0x1;
    private const uint IsFlatName = 0x10000;
    private const uint ReturnDnsName = 0x40000000;
    private const int NoSuchDomain = 1355;
    private const int InvalidDomainName = 1212;

    /// <inheritdoc/>
    public async ValueTask<string?> ResolveAsync(string shortName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(shortName);

        // It blocks, for as long as the network, and refuses a user who is only identified.
        return await ProcessUser.RunAsync(() => Task.Run(() => Find(shortName), CancellationToken.None))
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private static string? Find(string shortName)
    {
        // Windows also remembers for a while that it found nothing.
        var error = Ask(shortName, IsFlatName | ReturnDnsName, out var domain);
        if (error == NoSuchDomain)
        {
            error = Ask(shortName, IsFlatName | ReturnDnsName | ForceRediscovery, out domain);
        }

        return error switch
        {
            0 => domain,
            NoSuchDomain or InvalidDomainName => null,
            _ => throw new IOException(
                $"Windows could not look for the domain {shortName}: {new Win32Exception(error).Message}"),
        };
    }

    private static int Ask(string shortName, uint flags, out string? domain)
    {
        domain = null;
        var error = DsGetDcNameW(null, shortName, 0, null, flags, out var info);
        if (error != 0)
        {
            return error;
        }

        try
        {
            domain = Marshal.PtrToStringUni(Marshal.PtrToStructure<DomainControllerInfo>(info).DomainName)?.TrimEnd('.');
            return 0;
        }
        finally
        {
            _ = NetApiBufferFree(info);
        }
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DsGetDcNameW(
        string? computerName, string domainName, nint domainGuid, string? siteName, uint flags, out nint info);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetApiBufferFree(nint buffer);

    /// <summary><c>DOMAIN_CONTROLLER_INFOW</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DomainControllerInfo
    {
        public readonly nint DomainControllerName;
        public readonly nint DomainControllerAddress;
        public readonly uint DomainControllerAddressType;
        public readonly Guid DomainGuid;
        public readonly nint DomainName;
        public readonly nint DnsForestName;
        public readonly uint Flags;
        public readonly nint DcSiteName;
        public readonly nint ClientSiteName;
    }
}
