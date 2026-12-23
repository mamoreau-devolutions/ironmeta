using Xunit;

namespace Devolutions.IronPosh.Tests;

/// <summary>
/// The tests that start a real <c>pwsh</c>. It takes a second or two of a processor to start and to load its modules, and many
/// times that on a busy computer: these tests run one after the other, when the others are done.
/// </summary>
[CollectionDefinition(Collection, DisableParallelization = true)]
public class RealPowerShell
{
    public const string Collection = "Real PowerShell";

    /// <summary>For a test with a few processes. What takes longer hangs.</summary>
    public static TimeSpan Limit { get; } = TimeSpan.FromMinutes(3);
}
