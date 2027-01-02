using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.VmConsole;

namespace Devolutions.HvManager.Desktop.Dialogs;

// The seam between the main window and the dialogs that are ported one by one.
//
// Every dialog that the commands open is declared below as a partial method. Its body is in one file per dialog:
// `Dialogs\NotPorted\<Dialog>.cs` until the dialog is ported, which only says so. To port a dialog, delete its file in
// `NotPorted\`, and implement the same partial methods, with the same signatures, in the new file of the dialog
// (`public static partial class DialogLauncher` in it), next to the port of the Rust module. No other file changes.

/// <summary>What a new disk is made for, which limits its format.</summary>
public enum NewDiskUse
{
    Any,
    HardDrive,
    SharedDrive,
}

/// <summary>How a console opens.</summary>
public sealed record ConsoleOpening
{
    /// <summary>Ask for the settings of the enhanced session also when some are saved.</summary>
    public bool EditsOptions { get; init; }

    /// <summary>How many windows were opened before this one, for its place.</summary>
    public ushort? Number { get; init; }
}

/// <summary>Opens the dialogs that have a file of their own.</summary>
public static partial class DialogLauncher
{
    /// <summary>dialogs/vm_settings: <c>open_vm_settings_dialog</c>.</summary>
    public static partial void OpenVmSettings(AppState state, string serverKey, string vmId);

    /// <summary>dialogs/vm_settings: <c>open_checkpoint_settings_dialog</c>.</summary>
    public static partial void OpenCheckpointSettings(AppState state, string serverKey, string vmId, string checkpointId);

    /// <summary>dialogs/host_settings.rs.</summary>
    public static partial void OpenHostSettings(AppState state, string serverKey);

    /// <summary>dialogs/switch_manager.rs.</summary>
    public static partial void OpenSwitchManager(AppState state, string serverKey);

    /// <summary>dialogs/san_manager.rs.</summary>
    public static partial void OpenSanManager(AppState state, string serverKey);

    /// <summary>dialogs/replication.rs, which opens replication_health.rs and the replication wizards.</summary>
    public static partial void OpenReplicationAction(AppState state, string serverKey, VmSummary vm, ReplicationAction action);

    /// <summary>dialogs/export_import.rs: <c>open_export_vms_dialog</c>.</summary>
    public static partial void OpenExportVms(AppState state, string serverKey, IReadOnlyList<VmSummary> vms);

    /// <summary>dialogs/export_import.rs: <c>open_export_checkpoint_dialog</c>.</summary>
    public static partial void OpenExportCheckpoint(AppState state, string serverKey, VmSummary vm, CheckpointNode checkpoint);

    /// <summary>dialogs/export_import.rs: <c>open_import_vm_wizard</c>.</summary>
    public static partial void OpenImportVmWizard(AppState state, string serverKey);

    /// <summary>dialogs/move_wizard.rs.</summary>
    public static partial void OpenMoveVmWizard(AppState state, string serverKey, string vmId, string vmName);

    /// <summary>dialogs/new_vm_wizard.rs.</summary>
    public static partial void OpenNewVmWizard(AppState state, string serverKey);

    /// <summary>dialogs/quick_create.rs.</summary>
    public static partial void OpenQuickCreate(AppState state, string serverKey);

    /// <summary>dialogs/new_vhd_wizard.rs. <paramref name="created"/> gets the path of the new disk.</summary>
    public static partial void OpenNewVhdWizard(AppState state, string serverKey, NewDiskUse use, Action<string> created);

    /// <summary>dialogs/edit_vhd_wizard.rs. An empty path asks for one.</summary>
    public static partial void OpenEditVhdWizard(AppState state, string serverKey, string path);

    /// <summary>dialogs/inspect_vhd.rs. An empty path asks for one.</summary>
    public static partial void OpenInspectVhd(AppState state, string serverKey, string path);

    /// <summary>dialogs/new_floppy.rs.</summary>
    public static partial void OpenNewFloppy(AppState state, string serverKey);

    /// <summary>console/mod.rs: <c>open</c>.</summary>
    public static partial void OpenConsole(AppState state, string serverKey, string vmId, ConsoleOpening opening);

    /// <summary>console/launch.rs: <c>launch</c>, the console that the command line asks for, without the main window.</summary>
    public static partial void LaunchConsole(AppState state, ConsoleTarget target);

    /// <summary>What the stubs in <c>NotPorted\</c> show.</summary>
    internal static void NotPorted(AppState state, string title) =>
        Questions.OpenQuestion(state, title, $"\u201c{title}\u201d is not available in this version yet.", null, []);
}
