using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Not ported yet: delete this file when the dialog is, see DialogLauncher.cs.
public static partial class DialogLauncher
{
    public static partial void OpenExportVms(AppState state, string serverKey, IReadOnlyList<VmSummary> vms) => NotPorted(state, "Export");

    public static partial void OpenExportCheckpoint(AppState state, string serverKey, VmSummary vm, CheckpointNode checkpoint) => NotPorted(state, "Export");

    public static partial void OpenImportVmWizard(AppState state, string serverKey) => NotPorted(state, "Import Virtual Machine");
}
