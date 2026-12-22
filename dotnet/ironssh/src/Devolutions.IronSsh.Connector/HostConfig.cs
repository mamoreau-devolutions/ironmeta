using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>The options of one host, as <see cref="SshConfig.Resolve"/> gives them. Null, or empty, means not set.</summary>
public sealed record HostConfig
{
    /// <summary>The name to connect to (<c>HostName</c>, or the host as given), in lower case.</summary>
    public required string HostName { get; init; }

    public int? Port { get; init; }

    public string? User { get; init; }

    /// <summary><c>none</c> alone stands for no file: not even the default ones, which an empty list leaves to the caller.</summary>
    public IReadOnlyList<string> IdentityFiles { get; init; } = [];

    public IReadOnlyList<string> CertificateFiles { get; init; } = [];

    public bool? IdentitiesOnly { get; init; }

    /// <summary>
    /// The jump hosts in order (<c>[user@]host[:port]</c>, without the <c>ssh://</c> they may have), or empty, also for
    /// <c>none</c> and when a <c>ProxyCommand</c> comes first.
    /// </summary>
    public IReadOnlyList<string> ProxyJump { get; init; } = [];

    /// <summary>As written: <c>none</c> alone stands for no file.</summary>
    public IReadOnlyList<string> UserKnownHostsFiles { get; init; } = [];

    /// <summary><c>yes</c>, <c>no</c>, <c>ask</c>, <c>accept-new</c> or <c>off</c>, as written.</summary>
    public string? StrictHostKeyChecking { get; init; }

    /// <summary>In seconds; 0 disables.</summary>
    public ulong? ServerAliveInterval { get; init; }

    public uint? ServerAliveCountMax { get; init; }

    /// <summary>As the other algorithm lists, as written, with OpenSSH's <c>+</c>, <c>-</c> and <c>^</c>.</summary>
    public string? Ciphers { get; init; }

    public string? Macs { get; init; }

    public string? KexAlgorithms { get; init; }

    public string? HostKeyAlgorithms { get; init; }

    public IReadOnlyList<string>? PreferredAuthentications { get; init; }

    public bool? ForwardAgent { get; init; }

    public bool? GssapiAuthentication { get; init; }

    /// <summary>Whether to ask for <c>zlib@openssh.com</c>.</summary>
    public bool? Compression { get; init; }

    /// <summary>In bytes; null for <c>default</c> too.</summary>
    public long? RekeyLimit { get; init; }

    /// <summary>In seconds.</summary>
    public ulong? ConnectTimeout { get; init; }

    /// <summary>
    /// Applies the options that a <see cref="ClientConfig"/> has: the algorithms, <c>PreferredAuthentications</c> and
    /// <c>GSSAPIAuthentication</c>, the keepalives, <c>RekeyLimit</c> and <c>Compression</c>. The names, keys, files and jump
    /// hosts are for the caller, which does the I/O.
    /// </summary>
    /// <param name="config">The configuration to start from.</param>
    /// <param name="supported">The algorithms that the lists may add; null for those of <paramref name="config"/>.</param>
    /// <exception cref="SshConnectionException">A list leaves no supported algorithm.</exception>
    public ClientConfig Apply(ClientConfig config, SshAlgorithms? supported = null)
    {
        var current = config.Algorithms;
        supported ??= current;
        var algorithms = current with
        {
            Ciphers = Update(
                "Ciphers", Ciphers, current.Ciphers, supported.Ciphers, cipher => cipher.Name),
            Macs = Update("MACs", Macs, current.Macs, supported.Macs, mac => mac.Name),
            KexMethods = Update(
                "KexAlgorithms", KexAlgorithms, current.KexMethods, supported.KexMethods, method => method.Name),
        };
        var hostKeys = config.HostKeyAlgorithms;
        if (HostKeyAlgorithms is not null)
        {
            hostKeys = NameList.Create(Update(
                "HostKeyAlgorithms",
                HostKeyAlgorithms,
                hostKeys ?? current.SignatureAlgorithms,
                [.. supported.SignatureAlgorithms, .. supported.CertificateAlgorithms],
                name => name));
        }

        return config with
        {
            Algorithms = algorithms,
            HostKeyAlgorithms = hostKeys,
            Compression = Compression switch
            {
                true => CompressionExtensions.Preferred,
                false => [Connector.Compression.None],
                null => config.Compression,
            },
            AuthMethods = GetAuthMethods(config.AuthMethods),
            KeepaliveInterval = ServerAliveInterval switch
            {
                null => config.KeepaliveInterval,
                0 => null,
                var seconds => TimeSpan.FromSeconds(Math.Min(seconds.Value, int.MaxValue)),
            },
            KeepaliveCountMax = ServerAliveCountMax ?? config.KeepaliveCountMax,
            RekeyAfterBytes = RekeyLimit ?? config.RekeyAfterBytes,
        };
    }

    private IReadOnlyList<AuthMethodKind> GetAuthMethods(IReadOnlyList<AuthMethodKind> current)
    {
        var methods = PreferredAuthentications is null
            ? current
            :
            [
                .. PreferredAuthentications.SelectMany(name =>
                    Enum.GetValues<AuthMethodKind>().Where(method => method.GetName() == name)),
            ];
        return GssapiAuthentication switch
        {
            false => [.. methods.Where(method => method != AuthMethodKind.GssapiWithMic)],

            // OpenSSH tries it first when it is enabled.
            true when PreferredAuthentications is null && !methods.Contains(AuthMethodKind.GssapiWithMic) =>
                [AuthMethodKind.GssapiWithMic, .. methods],
            _ => methods,
        };
    }

    /// <summary>
    /// OpenSSH's syntax: <c>+a,b</c> appends to the current list, <c>-a,b</c> removes, <c>^a,b</c> puts first, anything else
    /// replaces. Wildcards stand for the supported names they match; unsupported names are dropped.
    /// </summary>
    private static IReadOnlyList<T> Update<T>(
        string option, string? value, IReadOnlyList<T> current, IReadOnlyList<T> supported, Func<T, string> getName)
    {
        if (value is null)
        {
            return current;
        }

        var modifier = value is ['+' or '-' or '^', ..] ? value[0] : ' ';
        var patterns = (modifier == ' ' ? value : value[1..]).Split(',', StringSplitOptions.RemoveEmptyEntries);
        var named = patterns
            .SelectMany(pattern => supported.Where(item => KnownHosts.WildcardMatch(pattern, getName(item))))
            .DistinctBy(getName);
        IReadOnlyList<T> updated = modifier switch
        {
            '+' => [.. current.Concat(named).DistinctBy(getName)],
            '-' => [.. current.Where(item => !patterns.Any(pattern => KnownHosts.WildcardMatch(pattern, getName(item))))],
            '^' => [.. named.Concat(current).DistinctBy(getName)],
            _ => [.. named],
        };
        return updated.Count != 0
            ? updated
            : throw new SshConnectionException(
                SshConnectionError.NoCommonAlgorithm, $"{option} `{value}` leaves no supported algorithm");
    }
}
