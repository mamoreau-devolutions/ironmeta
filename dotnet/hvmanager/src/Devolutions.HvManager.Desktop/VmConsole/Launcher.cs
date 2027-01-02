using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.VmConsole;

namespace Devolutions.HvManager.Desktop.Dialogs;

public static partial class DialogLauncher
{
    public static partial void OpenConsole(AppState state, string serverKey, string vmId, ConsoleOpening opening) =>
        state.ReportFailure(() => ConsoleWindow.Open(state, serverKey, vmId, opening));

    public static partial void LaunchConsole(AppState state, ConsoleTarget target) =>
        state.ReportFailure(() => Launch.Open(state, target));
}
