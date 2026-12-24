namespace Devolutions.IronPosh.Ssh;

/// <summary>How a <see cref="SshShellTransport"/> starts PowerShell on the server.</summary>
public sealed record SshShellOptions
{
    /// <summary>
    /// A <see cref="Command"/> for servers without the subsystem: PowerShell 7 in server mode. Another program goes in front of
    /// <c>-sshs</c>; Windows PowerShell 5 has <c>-s</c> instead.
    /// </summary>
    public const string PowerShellCommand = "pwsh -sshs -NoLogo -NoProfile";

    /// <summary>The subsystem of the server that is PowerShell, <c>powershell</c> by convention.</summary>
    public string Subsystem { get; init; } = "powershell";

    /// <summary>
    /// The command to run instead of the <see cref="Subsystem"/>, by the shell of the user on the server: nothing that this one
    /// does at its start may print.
    /// </summary>
    public string? Command { get; init; }
}
