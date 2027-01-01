namespace Devolutions.HvManager.Core;

// Exporting and importing virtual machines: the Rust client/import.rs.
// TODO(wave2): rest of client/import.rs (only ExportVmAsync is here).
public sealed partial class HyperVClient
{
    /// <summary><c>CopySnapshotConfiguration</c> of an export: all the checkpoints.</summary>
    private const byte AllCheckpoints = 0;

    /// <summary><c>CopySnapshotConfiguration</c> of an export: no checkpoint.</summary>
    private const byte NoCheckpoint = 1;

    /// <summary><c>CopySnapshotConfiguration</c> of an export: one checkpoint.</summary>
    private const byte OneCheckpoint = 2;

    /// <summary>Export a virtual machine, or one of its checkpoints, to a folder of the host.</summary>
    public async Task ExportVmAsync(ExportSpec spec, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(follower);
        var folder = spec.Folder.Trim();
        if (folder.Length == 0)
        {
            throw HvException.InvalidInput("Enter the folder of the export.");
        }

        var vm = await RequireVmAsync(spec.VmId, cancellationToken).ConfigureAwait(false);
        var settings = new List<(string Name, object? Value)>
        {
            ("CopyVmRuntimeInformation", true),
            ("CopyVmStorage", true),
            ("CreateVmExportSubdirectory", spec.Content is not ExportContent.MachineOnlyContent),
        };
        switch (spec.Content)
        {
            case ExportContent.CheckpointContent { Id: var id }:
                var checkpoint = await FindCheckpointAsync(spec.VmId, id, cancellationToken).ConfigureAwait(false);
                var row = await _wmi.GetAsync(checkpoint.Path, cancellationToken).ConfigureAwait(false);
                settings.Add(("CopySnapshotConfiguration", OneCheckpoint));
                settings.Add(("SnapshotVirtualSystem", FullObjectPath(row) ?? checkpoint.Path));
                break;
            case ExportContent.MachineOnlyContent:
                settings.Add(("CopySnapshotConfiguration", NoCheckpoint));
                break;
            default:
                settings.Add(("CopySnapshotConfiguration", AllCheckpoints));
                break;
        }

        var xml = await _wmi.ToCimXmlAsync("Msvm_VirtualSystemExportSettingData", settings, cancellationToken)
            .ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var job = await FollowJobAsync(
            service,
            "ExportSystemDefinition",
            [("ComputerSystem", vm.Path), ("ExportDirectory", folder), ("ExportSettingData", xml)],
            "Exporting",
            follower,
            cancellationToken).ConfigureAwait(false);
        job.IntoResult();
    }
}
