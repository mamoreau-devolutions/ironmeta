namespace Devolutions.HvManager.Core;

// TODO(wave2): rest of model/import.rs (ExportSpec.ResultFolder, import kinds, definitions, planned virtual machines...).

/// <summary>The checkpoints that an export takes along.</summary>
public abstract record ExportContent
{
    private ExportContent()
    {
    }

    /// <summary>The virtual machine with all its checkpoints.</summary>
    public static ExportContent Everything { get; } = new EverythingContent();

    /// <summary>The virtual machine as it is now, directly in the folder.</summary>
    public static ExportContent MachineOnly { get; } = new MachineOnlyContent();

    /// <summary>A checkpoint alone, as a virtual machine.</summary>
    public static ExportContent Checkpoint(string id) => new CheckpointContent(id);

    public sealed record EverythingContent : ExportContent;

    public sealed record MachineOnlyContent : ExportContent;

    /// <param name="Id">The <c>InstanceID</c> of the checkpoint.</param>
    public sealed record CheckpointContent(string Id) : ExportContent;
}

/// <summary>An export. It gets a folder with the name of the virtual machine, except for <see cref="ExportContent.MachineOnly"/>.</summary>
public sealed record ExportSpec(string VmId, string Folder, ExportContent Content);
