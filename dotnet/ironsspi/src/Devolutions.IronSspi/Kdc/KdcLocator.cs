using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using Devolutions.IronSspi.Ntlm;
using Microsoft.Win32;

namespace Devolutions.IronSspi.Kdc;

/// <summary>
/// Finds the KDCs of a realm: in the variable <c>SSPI_KDC_URL_REALM</c> or <c>SSPI_KDC_URL</c>, then in what the system
/// is configured with (the registry of Windows, <c>krb5.conf</c> elsewhere), then in DNS.
/// </summary>
internal sealed class KdcLocator : IKdcLocator
{
    private const string Variable = "SSPI_KDC_URL";
    private const string DomainsKey = @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains";
    private const int MaxNameLength = 253;

    private KdcLocator()
    {
    }

    internal static KdcLocator Instance { get; } = new();

    public string GetRealm(string domain) => Krb5Config.FindRealm(domain) ?? WindowsCapitals.ToUpper(domain);

    public async ValueTask<IReadOnlyList<Uri>> FindAsync(string realm, CancellationToken cancellationToken)
    {
        // The name may come from a KDC, and becomes part of others.
        if (realm.Length is 0 or > MaxNameLength
            || realm.AsSpan().ContainsAnyExcept(DnsMessage.NameCharacters))
        {
            return [];
        }

        var configured = Environment.GetEnvironmentVariable($"{Variable}_{realm}")
            ?? Environment.GetEnvironmentVariable(Variable);
        if (!string.IsNullOrEmpty(configured))
        {
            return Parse([configured]);
        }

        var known = Parse(OperatingSystem.IsWindows()
            ? ReadRegistry(realm)
            : Krb5Config.FindKdcs(realm));
        if (known.Count != 0)
        {
            return known;
        }

        foreach (var protocol in new[] { "tcp", "udp" })
        {
            var records = await DnsClient.QueryServicesAsync($"_kerberos._{protocol}.{realm}", cancellationToken)
                .ConfigureAwait(false);
            if (records.Count != 0)
            {
                return Parse(Order(records, RandomNumberGenerator.GetInt32)
                    .Select(record => $"{protocol}://{record.Host}:{record.Port}"));
            }
        }

        return [];
    }

    /// <summary>
    /// The lowest priority first, and among equals a draw by weight (RFC 2782), which spreads the clients.
    /// </summary>
    /// <param name="draw">A random number from 0 up to, but not including, its parameter.</param>
    internal static List<ServiceRecord> Order(IEnumerable<ServiceRecord> records, Func<int, int> draw)
    {
        var ordered = new List<ServiceRecord>();
        foreach (var group in records.GroupBy(static record => record.Priority).OrderBy(static group => group.Key))
        {
            // Those without a weight first, so that they have a small chance.
            var left = group.OrderBy(static record => record.Weight).ToList();
            while (left.Count != 0)
            {
                var number = draw(left.Sum(static record => record.Weight) + 1);
                var index = 0;
                for (var sum = left[0].Weight; sum < number; sum += left[index].Weight)
                {
                    index++;
                }

                ordered.Add(left[index]);
                left.RemoveAt(index);
            }
        }

        return ordered;
    }

    /// <summary>URLs, or names of hosts that may have a port.</summary>
    internal static List<Uri> Parse(IEnumerable<string> kdcs)
    {
        var urls = new List<Uri>();
        foreach (var kdc in kdcs)
        {
            var text = kdc.Contains("://", StringComparison.Ordinal) ? kdc : $"tcp://{kdc}";
            if (Uri.TryCreate(text, UriKind.Absolute, out var url) && KdcTransport.IsSupported(url) && !urls.Contains(url))
            {
                urls.Add(url);
            }
        }

        return urls;
    }

    /// <summary>What <c>ksetup /addkdc</c> writes.</summary>
    [SupportedOSPlatform("windows")]
    private static string[] ReadRegistry(string realm)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{DomainsKey}\{realm}");
            return key?.GetValue("KdcNames") as string[] ?? [];
        }
        catch (Exception e) when (e is SecurityException or IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }
}
