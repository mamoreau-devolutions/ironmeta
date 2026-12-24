using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>A file of a policy or of a backup.</summary>
/// <param name="Path">Below the folder of the policy, such as <c>Machine\registry.pol</c>.</param>
public sealed record PolicyFile(string Path, byte[] Data);

/// <summary>All that a policy has in SYSVOL, also files that are not known here.</summary>
public sealed class PolicyFiles
{
    /// <summary>
    /// Takes files and folders whose paths stay in the folder of the policy, and of which no two are the same for Windows.
    /// </summary>
    /// <exception cref="WireFormatException">A path leads elsewhere, or is there twice.</exception>
    public PolicyFiles(IReadOnlyList<PolicyFile> files, IReadOnlyList<string> folders)
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in files.Select(file => file.Path).Concat(folders))
        {
            if (GpoPath.Names(path) is not { } names || !known.Add(string.Join('\\', names)))
            {
                throw new WireFormatException($"'{path}' is no path of a policy, or is there twice.");
            }
        }

        Files = files;
        Folders = folders;
    }

    public IReadOnlyList<PolicyFile> Files { get; }

    /// <summary>The folders, also those without files.</summary>
    public IReadOnlyList<string> Folders { get; }

    /// <summary>The data of a file, whatever the case of its path, or null.</summary>
    public byte[]? this[string path] =>
        Files.FirstOrDefault(file => string.Equals(file.Path, path, StringComparison.OrdinalIgnoreCase))?.Data;

    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public GptIni? GptIni => this[GpoFiles.GptIni] is { } data ? Pdu.GptIni.Parse(data) : null;

    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public SecurityTemplate? SecurityTemplate =>
        this[Path(PolicySides.Machine, GpoFiles.SecurityTemplate)] is { } data ? Pdu.SecurityTemplate.Parse(data) : null;

    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public RegistryPolicy? Registry(PolicySides side) =>
        this[Path(side, GpoFiles.RegistryPolicy)] is { } data ? RegistryPolicy.Parse(data) : null;

    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public PolicyScripts? Scripts(PolicySides side) =>
        this[Path(side, GpoFiles.Scripts)] is { } data ? PolicyScripts.Parse(data) : null;

    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public PolicyScripts? PowerShellScripts(PolicySides side) =>
        this[Path(side, GpoFiles.PowerShellScripts)] is { } data ? PolicyScripts.Parse(data) : null;

    /// <summary>The path below the folder of the policy of a file of one side.</summary>
    /// <exception cref="ArgumentException">That is not one side.</exception>
    public static string Path(PolicySides side, string path) => side switch
    {
        PolicySides.Machine => @"Machine\" + path,
        PolicySides.User => @"User\" + path,
        _ => throw new ArgumentException("One side is needed.", nameof(side)),
    };
}
