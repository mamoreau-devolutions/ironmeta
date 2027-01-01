namespace Devolutions.HvManager.Core;

// What the console of a virtual machine needs of its host: the Rust client/console.rs.
// TODO(wave2): rest of client/console.rs.
public sealed partial class HyperVClient
{
    /// <summary><c>JobType</c>s of the move of a virtual machine to another host, without and with its storage.</summary>
    internal static readonly ushort[] MoveJobs = [305, 306];
}
