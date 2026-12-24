using System.Buffers;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The files of a policy, below its folder or below the one of a side.</summary>
public static class GpoFiles
{
    /// <summary>Below the folder of the policy.</summary>
    public const string GptIni = "gpt.ini";

    /// <summary>Below the folder of a side.</summary>
    public const string RegistryPolicy = "registry.pol";

    /// <summary>Below the folder of the computer.</summary>
    public const string SecurityTemplate = @"Microsoft\Windows NT\SecEdit\GptTmpl.inf";

    /// <summary>Below the folder of a side.</summary>
    public const string Scripts = @"Scripts\scripts.ini";

    /// <summary>Below the folder of a side.</summary>
    public const string PowerShellScripts = @"Scripts\psscripts.ini";
}

/// <summary>
/// <c>gPCFileSysPath</c>: the folder of a policy, <c>\\domain\sysvol\domain\Policies\{GUID}</c>. Whoever may change the policy
/// in the directory chooses this path. Before reading from it with an account that matters, see <see cref="IsInDomain"/>.
/// </summary>
public sealed class GpoPath
{
    private static readonly SearchValues<char> Refused = SearchValues.Create(
        [.. "<>:\"|?*", .. Enumerable.Range(0, 32).Select(c => (char)c)]);

    private readonly string[] _names;

    private GpoPath(string server, string[] names)
    {
        Server = server;
        _names = names;
    }

    public string Server { get; }

    public string Share => _names[0];

    /// <summary>The path below the share.</summary>
    public string Folder => string.Join('\\', _names.Skip(1));

    /// <summary>Where the policies of a domain are.</summary>
    /// <exception cref="ArgumentException">The domain is not a name.</exception>
    public static GpoPath Create(string domain, Guid id)
    {
        try
        {
            return Parse($@"\\{domain}\sysvol\{domain}\Policies\{FileText.Format(id)}");
        }
        catch (WireFormatException e)
        {
            throw new ArgumentException("The domain is not a name.", nameof(domain), e);
        }
    }

    /// <exception cref="WireFormatException">It is not a path to a folder of a share, or leads out of it.</exception>
    public static GpoPath Parse(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal) && Names(path[2..]) is [var server, .. { Length: > 1 } names])
        {
            return new GpoPath(server, names);
        }

        throw new WireFormatException($"'{path}' is not the path of a policy.");
    }

    /// <summary>
    /// Whether this is where the policy <paramref name="id"/> of this domain is: another place may be a trap for the account
    /// that reads it.
    /// </summary>
    public bool IsInDomain(string domain, Guid id) => Names(domain) is [_] && FileText.Same(Create(domain, id).ToString(), ToString());

    /// <summary>The path below the share of a file of the policy, such as <see cref="GpoFiles.GptIni"/>.</summary>
    /// <exception cref="ArgumentException">The path leads out of the policy, or is not one of a file.</exception>
    public string Join(string path) => Names(path) is { } names
        ? $@"{Folder}\{string.Join('\\', names)}"
        : throw new ArgumentException($"'{path}' is not the path of a file in a policy.", nameof(path));

    /// <summary>The path below the share of a file of one side, such as <see cref="GpoFiles.RegistryPolicy"/>.</summary>
    /// <exception cref="ArgumentException">The path leads out of the policy, or is not one of a file.</exception>
    public string Join(PolicySides side, string path) => side switch
    {
        PolicySides.Machine => Join(@"Machine\" + path),
        PolicySides.User => Join(@"User\" + path),
        _ => throw new ArgumentException("One side is needed.", nameof(side)),
    };

    public override string ToString() => $@"\\{Server}\{string.Join('\\', _names)}";

    /// <summary>
    /// The names of a relative path, or null. None of them can lead out of the folder that it is relative to, or to something
    /// that is not a file: <c>..</c> in all its forms, drives, streams and devices are refused.
    /// </summary>
    internal static string[]? Names(string path)
    {
        var names = path.Split('\\', '/');

        // Windows takes spaces and dots off the end of a name, which makes "..  " and "a." other names than they look.
        return names.Any(name => name.Length == 0 || name[^1] is '.' or ' ' || name.AsSpan().ContainsAny(Refused) || IsDevice(name))
            ? null
            : names;
    }

    private static bool IsDevice(string name)
    {
        var stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || (stem.Length == 4
                && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                && stem[3] is (>= '0' and <= '9') or '\u00B9' or '\u00B2' or '\u00B3');
    }
}
