using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Identities;

/// <summary>An account, with every way in which a configuration may write it.</summary>
public sealed class Account
{
    private readonly HashSet<string> _spellings = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>An account of a domain, or of the machine itself, whose name is the domain then.</summary>
    /// <param name="domain">The NetBIOS name of the domain.</param>
    /// <param name="name">The name of the account.</param>
    /// <param name="sid">Its SID.</param>
    /// <param name="dnsDomain">
    /// The DNS name of the domain: <c>user@example.com</c> and <c>example.com\user</c> are the account too.
    /// </param>
    /// <param name="isLocal">
    /// Whether it is an account of the machine: <c>.\user</c> and <c>user</c> are the account too.
    /// </param>
    /// <param name="otherSpellings">
    /// Other names, such as a user principal name that is not its name and its domain.
    /// </param>
    public Account(
        string domain,
        string name,
        RpcSid? sid = null,
        string? dnsDomain = null,
        bool isLocal = false,
        IEnumerable<string>? otherSpellings = null)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(name);
        Domain = domain;
        Name = name;
        Sid = sid;
        _spellings.Add(LogonName);
        if (isLocal)
        {
            // Windows looks for a name without a domain among the accounts of the machine first.
            _spellings.Add($@".\{name}");
            _spellings.Add(name);
        }

        if (!string.IsNullOrEmpty(dnsDomain))
        {
            _spellings.Add($"{name}@{dnsDomain}");
            _spellings.Add($@"{dnsDomain}\{name}");
        }

        _spellings.UnionWith(otherSpellings ?? []);
    }

    public string Domain { get; }

    public string Name { get; }

    public RpcSid? Sid { get; }

    /// <summary><c>DOMAIN\name</c>, which Windows takes everywhere.</summary>
    public string LogonName => $@"{Domain}\{Name}";

    /// <summary>
    /// Whether <paramref name="written"/> is a known spelling of the account, or its SID. Another one may still be the
    /// account: <see cref="AccountUse.FindAsync"/> asks the machine.
    /// </summary>
    public bool Is(string written)
    {
        ArgumentNullException.ThrowIfNull(written);
        written = written.Trim();
        return _spellings.Contains(written)
            || string.Equals(Sid?.ToString(), written, StringComparison.OrdinalIgnoreCase);
    }

    public override string ToString() => LogonName;

    /// <summary>
    /// The account that a machine knows under a name (in any spelling) or a SID (<c>S-1-...</c>); null if it knows none.
    /// </summary>
    public static async Task<Account?> FindAsync(
        LsaClient policy, string written, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(written);
        written = written.Trim();
        await using var handle = await policy.OpenPolicyAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        var computer = await policy.GetAccountDomainAsync(handle, cancellationToken).ConfigureAwait(false);
        var sid = WindowsTypes.ParseSid(written);
        if (sid is null)
        {
            var named = await policy
                .LookupNamesAsync(handle, [Qualify(written, computer)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            sid = named is [{ IsMapped: true } one] ? one.Sid : null;
        }

        if (sid is null)
        {
            return null;
        }

        // The names as the account has them, and not as they were written.
        var found = await policy.LookupSidsAsync(handle, [sid], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        if (found is not [{ IsMapped: true } account])
        {
            return null;
        }

        var domain = account.Domain ?? "";
        string? dnsDomain = null;
        try
        {
            var member = await policy.GetDnsDomainAsync(handle, cancellationToken).ConfigureAwait(false);
            dnsDomain = string.Equals(member.Name, domain, StringComparison.OrdinalIgnoreCase)
                ? member.DnsDomainName
                : null;
        }
        catch (Connector.RpcException e) when (e.Error is Connector.RpcError.Status or Connector.RpcError.Fault)
        {
            // Without it, the machine is asked about the names that have it.
        }

        var text = sid.ToString();
        var isLocal = computer.Sid is { } own
            && text.LastIndexOf('-') is var end
            && text[..end] == own.ToString();
        IEnumerable<string> others = SystemNames(text);
        return new Account(
            domain, account.Name, sid, dnsDomain, isLocal, written.Contains('@') ? others.Append(written) : others);
    }

    /// <summary>The SIDs of names, in their order; null for one that the machine does not know.</summary>
    internal static async Task<IReadOnlyList<RpcSid?>> FindSidsAsync(
        LsaClient policy, IReadOnlyCollection<string> names, CancellationToken cancellationToken)
    {
        await using var handle = await policy.OpenPolicyAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        var computer = await policy.GetAccountDomainAsync(handle, cancellationToken).ConfigureAwait(false);
        var found = await policy.LookupNamesAsync(
                handle, [.. names.Select(name => Qualify(name, computer))], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return [.. found.Select(translation => translation.IsMapped ? translation.Sid : null)];
    }

    /// <summary>A name as <c>LsarLookupNames3</c> takes it: it does not know <c>.\user</c>.</summary>
    private static string Qualify(string written, PolicyDomain computer)
    {
        written = written.Trim();
        return written.StartsWith(@".\", StringComparison.Ordinal) ? computer.Name + written[1..] : written;
    }

    /// <summary>
    /// What services and tasks call the accounts of the system, in every language of Windows.
    /// </summary>
    private static string[] SystemNames(string sid) => sid switch
    {
        "S-1-5-18" => ["LocalSystem", @".\LocalSystem", "SYSTEM", @"NT AUTHORITY\SYSTEM", "LOCAL SYSTEM"],
        "S-1-5-19" => ["LOCAL SERVICE", @"NT AUTHORITY\LocalService", @"NT AUTHORITY\LOCAL SERVICE"],
        "S-1-5-20" => ["NETWORK SERVICE", @"NT AUTHORITY\NetworkService", @"NT AUTHORITY\NETWORK SERVICE"],
        _ => [],
    };
}
