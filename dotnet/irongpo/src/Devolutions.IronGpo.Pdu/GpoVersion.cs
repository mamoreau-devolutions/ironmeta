using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The halves of a policy.</summary>
[Flags]
public enum PolicySides
{
    None = 0,

    /// <summary>The settings of the computer, in the folder <c>Machine</c>.</summary>
    Machine = 1,

    /// <summary>The settings of the user, in the folder <c>User</c>.</summary>
    User = 2,

    Both = Machine | User,
}

/// <summary>
/// The version of a policy: <c>versionNumber</c> in the directory, and <c>Version</c> in <c>gpt.ini</c>. Each half counts the
/// changes of its side. A computer applies a side again when its version is another one than the last time.
/// </summary>
public readonly record struct GpoVersion(ushort Machine, ushort User)
{
    /// <summary>The user has the upper half.</summary>
    public static GpoVersion FromUInt32(uint version) => new((ushort)version, (ushort)(version >> 16));

    public uint ToUInt32() => ((uint)User << 16) | Machine;

    /// <summary>
    /// Reads the decimal text of both places. The directory has a signed number: it is negative after 32767 changes for users.
    /// </summary>
    /// <exception cref="WireFormatException">It is not a number of 32 bits.</exception>
    public static GpoVersion Parse(string text) => FromUInt32(ParseNumber(text));

    /// <summary>The text for <c>versionNumber</c>, which is a signed number.</summary>
    public string ToAttribute() => ((int)ToUInt32()).ToString(CultureInfo.InvariantCulture);

    /// <summary>The version of one side.</summary>
    public ushort Side(PolicySides side) => side switch
    {
        PolicySides.Machine => Machine,
        PolicySides.User => User,
        _ => throw new ArgumentException("One side is needed.", nameof(side)),
    };

    /// <summary>The bits of a number that may be signed.</summary>
    internal static uint ParseNumber(string text)
    {
        if (uint.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number))
        {
            return number;
        }

        return int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var signed)
            ? (uint)signed
            : throw new WireFormatException($"'{text}' is not a number of 32 bits.");
    }
}

/// <summary>A version before and after a change.</summary>
public readonly record struct VersionStep(GpoVersion From, GpoVersion To);

/// <summary>
/// What to do for a change of a policy, in this order:
/// <list type="number">
/// <item>In the directory, in one modification: delete the value <c>Directory.From</c> of <c>versionNumber</c> and add
/// <c>Directory.To</c>, with the new lists of extensions. If somebody else changed the policy since it was read, the server
/// refuses this, and nothing has happened yet: read it again.</item>
/// <item>In SYSVOL, write the files of the change.</item>
/// <item>In SYSVOL, write <c>Sysvol.To</c> to <c>gpt.ini</c>.</item>
/// </list>
/// Whatever interrupts this, the versions are apart from the first step to the last, which <see cref="GpoVersions.Apart"/>
/// shows. To write the files first would leave, after an interruption, a changed policy with versions that agree, and
/// computers that never apply it. Between two domain controllers the versions are also apart while one of them has not
/// replicated yet: use one for all steps.
/// </summary>
public readonly record struct VersionChange(VersionStep Directory, VersionStep Sysvol);

/// <summary>The version of one policy in both places, read at the same time from the same domain controller.</summary>
/// <param name="Directory"><c>versionNumber</c>.</param>
/// <param name="Sysvol">That of <c>gpt.ini</c>.</param>
public readonly record struct GpoVersions(GpoVersion Directory, GpoVersion Sysvol)
{
    /// <summary>The sides whose versions differ: a change was interrupted, or has not replicated yet.</summary>
    public PolicySides Apart =>
        (Directory.Machine != Sysvol.Machine ? PolicySides.Machine : PolicySides.None)
        | (Directory.User != Sysvol.User ? PolicySides.User : PolicySides.None);

    /// <summary>
    /// The change of the versions for a change of these sides. The other side stays as it is in both places, also when it was
    /// apart: see <see cref="Repair"/>.
    /// </summary>
    public VersionChange Raise(PolicySides sides)
    {
        var (directory, sysvol) = (Directory, Sysvol);
        if (sides.HasFlag(PolicySides.Machine))
        {
            var next = Next(directory.Machine, sysvol.Machine);
            (directory, sysvol) = (directory with { Machine = next }, sysvol with { Machine = next });
        }

        if (sides.HasFlag(PolicySides.User))
        {
            var next = Next(directory.User, sysvol.User);
            (directory, sysvol) = (directory with { User = next }, sysvol with { User = next });
        }

        return new VersionChange(new VersionStep(Directory, directory), new VersionStep(Sysvol, sysvol));
    }

    /// <summary>
    /// Brings the versions together after an interrupted change, with versions that no computer has seen, so that all apply
    /// the policy again. It says nothing about the files, which may be those of before the change.
    /// </summary>
    public VersionChange Repair() => Raise(Apart);

    /// <summary>The next version, which is new in both places. It is never 0, which stands for a side without settings.</summary>
    private static ushort Next(ushort directory, ushort sysvol)
    {
        var next = Math.Max(directory, sysvol);
        do
        {
            next = next == ushort.MaxValue ? (ushort)1 : (ushort)(next + 1);
        }
        while (next == directory || next == sysvol);

        return next;
    }
}
