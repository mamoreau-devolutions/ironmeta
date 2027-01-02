using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>What the application is.</summary>
public static class AboutDialog
{
    public static void Open(AppState state)
    {
        var version = typeof(AboutDialog).Assembly.GetName().Version?.ToString(3) ?? "";
        var dialog = new Dialog<object>
        {
            Title = "About Hyper-V Manager",
            Size = (480, 300),
            Accept = "Close",
            Pages =
            [
                new Page<object>("About", form =>
                {
                    form.Title("Hyper-V Manager");
                    form.Fact("Version:", version);
                    form.Paragraph("Manages the virtual machines of Hyper-V hosts, from any operating system.");
                    form.Note("Made with Avalonia, IronWmi and IronRDP.");
                }),
            ],
            Submit = form => form.Close(),
        };
        Forms.OpenDialog(state, "", dialog, new object());
    }
}
