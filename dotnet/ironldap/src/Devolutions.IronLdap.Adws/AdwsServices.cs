namespace Devolutions.IronLdap.Adws;

/// <summary>The services of a server. Each has its own address and its own session.</summary>
public enum AdwsService
{
    /// <summary>Get, Put and Delete.</summary>
    Resource,

    /// <summary>Create.</summary>
    ResourceFactory,

    /// <summary>Enumerate, Pull and Release.</summary>
    Enumeration,

    /// <summary>Passwords, groups and names.</summary>
    AccountManagement,

    /// <summary>The domain, the forest and their domain controllers.</summary>
    TopologyManagement,
}

/// <summary>The addresses of the services.</summary>
public static class AdwsServices
{
    private const string Scheme = "net.tcp://";
    private const string Path = "/ActiveDirectoryWebServices/Windows/";

    /// <summary>The address for a client that authenticates with NTLM or Kerberos.</summary>
    public static string GetAddress(this AdwsService service, string host, int port)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        if (host.Contains(':', StringComparison.Ordinal) && host[0] != '[')
        {
            host = $"[{host}]";
        }

        return $"{Scheme}{host}:{port}{Path}{service}";
    }

    /// <summary>The service at an address, whatever the name of the server is; null when it is another one.</summary>
    public static AdwsService? OfAddress(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!address.StartsWith(Scheme, StringComparison.Ordinal)
            || address.IndexOf('/', Scheme.Length) is not (> 0 and var end)
            || !address.AsSpan(end).StartsWith(Path, StringComparison.Ordinal))
        {
            return null;
        }

        var name = address[(end + Path.Length)..];
        foreach (var service in Enum.GetValues<AdwsService>())
        {
            if (service.ToString() == name)
            {
                return service;
            }
        }

        return null;
    }
}
