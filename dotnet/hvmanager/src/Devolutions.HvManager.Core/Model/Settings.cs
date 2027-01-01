namespace Devolutions.HvManager.Core;

// TODO(wave2): rest of model/settings.rs.

/// <summary>A disk or DVD drive of the host that a virtual machine can use.</summary>
public sealed record HostDevice
{
    public string Id { get; init; } = "";

    public string Name { get; init; } = "";
}
