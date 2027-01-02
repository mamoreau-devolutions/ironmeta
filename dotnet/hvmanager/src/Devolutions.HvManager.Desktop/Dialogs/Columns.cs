using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Chooses the columns of the list of virtual machines, and their order.</summary>
public static class ColumnsDialog
{
    public static void Open(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var dialog = new Dialog<List<VmColumn>>
        {
            Title = "Add/Remove Columns",
            Size = (520, 620),
            Accept = "OK",
            Pages = [new Page<List<VmColumn>>("Columns", Render)],
            Submit = form =>
            {
                form.State.SetColumns([.. form.Draft]);
                form.Close();
            },
        };
        Forms.OpenDialog(state, "", dialog, state.Columns.GetUntracked().ToList());
    }

    private static void Render(Form<List<VmColumn>> form)
    {
        var shown = form.Draft.ToList();
        form.Heading("Shown, from left to right");
        for (var index = 0; index < shown.Count; index++)
        {
            var column = shown[index];
            var buttons = new List<FormCommand<List<VmColumn>>>();
            if (index > 0)
            {
                buttons.Add(new("Move Up", form => form.Change(columns => MoveColumn(columns, column, -1))));
            }

            if (index + 1 < shown.Count)
            {
                buttons.Add(new("Move Down", form => form.Change(columns => MoveColumn(columns, column, 1))));
            }

            // The list makes no sense without it.
            if (column != VmColumn.Name)
            {
                buttons.Add(new("Remove", form => form.Change(columns => columns.Remove(column))));
            }

            form.Item(column.Label(), buttons);
        }

        form.Heading("Available");
        var available = VmColumns.All.Where(column => !shown.Contains(column)).ToList();
        if (available.Count == 0)
        {
            form.Note("All columns are shown.");
        }

        foreach (var column in available)
        {
            form.Item(column.Label(), [new("Add", form => form.Change(columns => columns.Add(column)))]);
        }

        form.Buttons(
        [
            new("Restore Defaults", form => form.Change(columns =>
            {
                columns.Clear();
                columns.AddRange(VmColumns.Default);
            })),
        ]);
    }

    internal static void MoveColumn(List<VmColumn> columns, VmColumn column, int by)
    {
        var from = columns.IndexOf(column);
        var to = from + by;
        if (from >= 0 && to >= 0 && to < columns.Count)
        {
            (columns[from], columns[to]) = (columns[to], columns[from]);
        }
    }
}
