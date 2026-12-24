namespace Devolutions.IronSspi.Windows;

/// <summary>The KDC proxy (MS-KKDCP) of credentials with Windows' packages.</summary>
internal static class WindowsKdcProxy
{
    /// <summary>What Windows takes at most, so that the name and its header fit the 16 bits of their lengths.</summary>
    private const int MaxLength = 32_000;

    /// <summary>
    /// The name that Windows knows the proxy at this URL by, <c>host:port:path</c>. What the name cannot say is an error:
    /// Windows would ask somewhere else.
    /// </summary>
    internal static string NameOf(Uri url)
    {
        // It has a default path of its own, which is not that of such a URL.
        var path = url.AbsolutePath.TrimStart('/');
        if (path.Length == 0)
        {
            throw new ArgumentException("the URL of the KDC proxy has no path, such as /KdcProxy");
        }

        if (url.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4)
            || url.UserInfo.Length != 0
            || url.Query.Length != 0
            || url.Fragment.Length != 0)
        {
            throw new NotSupportedException(
                "the SSPI of Windows takes only the host, the port and the path of a KDC proxy, and no IPv6 address");
        }

        var name = $"{url.IdnHost}:{url.Port}:{path}";
        return name.Length <= MaxLength ? name : throw new ArgumentException("the URL of the KDC proxy is too long");
    }
}
