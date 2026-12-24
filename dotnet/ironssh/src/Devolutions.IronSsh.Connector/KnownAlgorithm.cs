using Devolutions.IronSsh.Crypto;

namespace Devolutions.IronSsh.Connector;

/// <summary>What an algorithm is for.</summary>
public enum AlgorithmKind
{
    Kex,
    HostKey,
    Cipher,
    Mac,
    Compression,
}

/// <summary>An algorithm that this library has, for a list to choose from.</summary>
/// <param name="Kind">What it is for.</param>
/// <param name="Name">Its name in the protocol.</param>
/// <param name="IsDefault">Whether it is offered without <see cref="SshAlgorithms.WithLegacy"/>.</param>
/// <param name="IsWeak">Whether it is broken or close to it: SHA-1, CBC and groups of 1024 bits.</param>
public sealed record KnownAlgorithm(AlgorithmKind Kind, string Name, bool IsDefault, bool IsWeak)
{
    /// <summary>
    /// Every algorithm that <paramref name="algorithms"/>, such as <c>NativeAlgorithms.Default</c>, can have on this system, by
    /// kind and then in order of preference. The host key algorithms with certificates are not listed: they are offered by
    /// themselves, when an authority is trusted for the host.
    /// </summary>
    public static IReadOnlyList<KnownAlgorithm> List(SshAlgorithms algorithms)
    {
        ArgumentNullException.ThrowIfNull(algorithms);
        var all = algorithms.WithLegacy();
        return
        [
            .. List(AlgorithmKind.Kex, all.KexMethods.Select(method => method.Name), algorithms.KexMethods.Select(method => method.Name)),
            .. List(AlgorithmKind.HostKey, all.SignatureAlgorithms, algorithms.SignatureAlgorithms),
            .. List(AlgorithmKind.Cipher, all.Ciphers.Select(cipher => cipher.Name), algorithms.Ciphers.Select(cipher => cipher.Name)),
            .. List(AlgorithmKind.Mac, all.Macs.Select(mac => mac.Name), algorithms.Macs.Select(mac => mac.Name)),
            .. List(
                AlgorithmKind.Compression,
                [.. CompressionExtensions.Default.Select(compression => compression.GetName()), Compression.Zlib.GetName()],
                CompressionExtensions.Default.Select(compression => compression.GetName())),
        ];
    }

    private static IEnumerable<KnownAlgorithm> List(AlgorithmKind kind, IEnumerable<string> names, IEnumerable<string> defaults) =>
        names.Select(name => new KnownAlgorithm(kind, name, defaults.Contains(name), IsWeakName(name)));

    private static bool IsWeakName(string name) =>
        name == "ssh-rsa"
        || name.Contains("sha1", StringComparison.Ordinal)
        || name.EndsWith("-cbc", StringComparison.Ordinal);
}
