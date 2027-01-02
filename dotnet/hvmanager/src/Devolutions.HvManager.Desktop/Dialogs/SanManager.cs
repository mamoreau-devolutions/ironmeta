using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Virtual SAN Manager: the virtual Fibre Channel SANs of a host, and the World Wide Names that it gives.

public static partial class DialogLauncher
{
    public static partial void OpenSanManager(AppState state, string serverKey) => SanManager.Open(state, serverKey);
}

internal enum SanPage
{
    NewSan,
    San,
    WorldWideNames,
}

/// <summary>A section of the dialog; <paramref name="Id"/> is that of the SAN of the page.</summary>
internal sealed record SanKey(SanPage Page, string Id = "");

internal sealed class SanDraft
{
    /// <summary>As read from the host, to know what changed.</summary>
    public required SanSettings Saved { get; set; }

    public required SanSettings Wanted { get; set; }

    public required IReadOnlyList<FibreChannelHostPort> Ports { get; set; }

    public uint Created { get; set; }

    public Signal<SanKey>? Selected { get; set; }

    /// <summary>Add a SAN to create, with a name that no other has; it is made when the settings are saved.</summary>
    public string AddSan()
    {
        Created++;
        var id = $"\0new-{Created}";
        bool IsTaken(string name) => Wanted.Sans.Any(san => san.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        var name = SanManager.NewName;
        var number = 1;
        while (IsTaken(name))
        {
            number++;
            name = $"{SanManager.NewName} ({number})";
        }

        Wanted.Sans.Add(new VirtualSan { Id = id, Name = name });
        return id;
    }
}

internal static class SanManager
{
    public const string NewName = "New Fibre Channel SAN";

    private const string Done = "The virtual SANs are saved.";

    /// <summary>Read the virtual SANs of a host and open their dialog.</summary>
    public static void Open(AppState state, string serverKey)
    {
        ArgumentNullException.ThrowIfNull(state);
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading the virtual SANs\u2026",
            client => client.SanSettingsAsync(),
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => Show(state, serverKey, result.Value.Settings, result.Value.Ports));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });
    }

    private static void Show(AppState state, string serverKey, SanSettings settings, IReadOnlyList<FibreChannelHostPort> ports)
    {
        var initial = settings.Sans.Count > 0 ? new SanKey(SanPage.San, settings.Sans[0].Id) : new SanKey(SanPage.NewSan);
        var draft = new SanDraft { Saved = settings, Wanted = settings.Copy(), Ports = ports };
        var dialog = new SectionDialog<SanDraft, SanKey>
        {
            Title = "Virtual SAN Manager",
            Size = (880, 600),
            Sections = SectionsOf,
            Render = Render,
            Problem = Problem,
            Save = Save,
        };
        var (form, selected) = Sections.OpenSections(state, serverKey, dialog, draft, initial);
        form.Draft.Selected = selected;
    }

    private static IReadOnlyList<SettingsSection<SanKey>> SectionsOf(SanDraft draft)
    {
        var lines = new List<SettingsSection<SanKey>>
        {
            SettingsSection<SanKey>.Group("Virtual Fibre Channel SANs"),
            SettingsSection<SanKey>.New(new(SanPage.NewSan), Icons.Plus, "New Fibre Channel SAN"),
        };
        foreach (var san in draft.Wanted.Sans)
        {
            var summary = san.Ports.Count switch
            {
                0 => "No port",
                1 => "1 port",
                var count => $"{count} ports",
            };
            lines.Add(SettingsSection<SanKey>.New(new(SanPage.San, san.Id), Icons.Switch, san.Name).WithSummary(summary));
        }

        var wanted = draft.Wanted;
        var range = $"{wanted.MinPortName} to {wanted.MaxPortName}";
        lines.Add(SettingsSection<SanKey>.Group("All virtual SANs"));
        lines.Add(SettingsSection<SanKey>.New(new(SanPage.WorldWideNames), Icons.Settings, "World Wide Names").WithSummary(range));
        return lines;
    }

    private static void Render(Form<SanDraft> form, SanKey key)
    {
        switch (key.Page)
        {
            case SanPage.NewSan:
                NewSan(form);
                break;
            case SanPage.San:
                SanPageOf(form, key.Id);
                break;
            case SanPage.WorldWideNames:
                WorldWideNames(form);
                break;
        }
    }

    private static (SanKey Section, string Text)? Problem(SanDraft draft) => draft.Wanted.Problem() switch
    {
        SanProblem.San problem => (new(SanPage.San, problem.Id), problem.Text),
        SanProblem.WorldWideNames problem => (new(SanPage.WorldWideNames), problem.Text),
        _ => null,
    };

    private static void NewSan(Form<SanDraft> form)
    {
        form.Title("New Fibre Channel SAN");
        form.Paragraph(
            "A virtual SAN is a group of Fibre Channel ports of the host. The Fibre Channel adapters of the virtual machines "
            + "are connected to the storage through it.");
        form.Buttons([new("Create Virtual SAN", form =>
        {
            var id = form.Draft.AddSan();
            form.Draft.Selected?.Set(new(SanPage.San, id));
        })]);
    }

    private static void SanPageOf(Form<SanDraft> form, string id)
    {
        var wanted = form.Draft.Wanted.Copy();
        var ports = form.Draft.Ports;
        if (wanted.San(id) is not { } san)
        {
            return;
        }

        form.Title(san.Name);
        form.Text("Name:", san.Name, (draft, name) =>
        {
            if (draft.Wanted.San(id) is { } found)
            {
                found.Name = name;
            }
        });
        form.Multiline("Notes:", san.Notes, (draft, notes) =>
        {
            if (draft.Wanted.San(id) is { } found)
            {
                found.Notes = notes;
            }
        });

        form.Heading("Ports");
        if (ports.Count == 0)
        {
            form.Warning("The host has no Fibre Channel port that Hyper-V can use.");
        }

        foreach (var port in ports)
        {
            var owner = wanted.Owner(port.Switch);
            var isOurs = owner is not null && owner.Id == san.Id;
            var status = owner switch
            {
                not null when !isOurs => $"used by {owner.Name}",
                _ when !port.IsPresent => "not in the host any more",
                _ when !port.IsSupported => "not usable by virtual machines",
                not null => "used by this SAN",
                null => "available",
            };
            var canAdd = owner is null && port.IsPresent && port.IsSupported;
            form.SetEditable(isOurs || canAdd);
            var sanId = san.Id;
            var portSwitch = port.Switch;
            form.Toggle(
                $"Node {port.NodeName}, port {port.PortName}: {status}",
                isOurs,
                (draft, value) => draft.Wanted.AssignPort(sanId, portSwitch, value));
            form.SetEditable(true);
        }

        form.Buttons([new("Remove", form => form.Change(draft => draft.Wanted.Sans.RemoveAll(other => other.Id == id)))]);
    }

    private static void WorldWideNames(Form<SanDraft> form)
    {
        var wanted = form.Draft.Wanted;
        form.Title("World Wide Names");
        form.Paragraph("The host gives the Fibre Channel adapters of the virtual machines their World Wide Names.");
        form.Heading("Port names");
        form.Text("First port name:", wanted.MinPortName, (draft, value) => draft.Wanted.MinPortName = value);
        form.Text("Last port name:", wanted.MaxPortName, (draft, value) => draft.Wanted.MaxPortName = value);
        form.Heading("Node name");
        form.Text("Node name of new adapters:", wanted.NodeName, (draft, value) => draft.Wanted.NodeName = value);
        form.Note("The adapters that have names already keep them.");
    }

    private static void Save(Form<SanDraft> form, bool closes)
    {
        var draft = form.Draft;
        var removed = draft.Saved.Sans.Where(san => draft.Wanted.San(san.Id) is null).Select(san => san.Name).ToList();
        if (removed.Count == 0)
        {
            Submit(form, closes);
            return;
        }

        var warning = $"The virtual machines that use {string.Join(", ", removed)} lose their Fibre Channel storage. Continue?";
        form.State.ReportFailure(() =>
            Questions.OpenConfirm(form.State, "Remove Virtual SANs", warning, "Continue", true, () => Submit(form, closes)));
    }

    private static void Submit(Form<SanDraft> form, bool closes)
    {
        var saved = form.Draft.Saved;
        var wanted = form.Draft.Wanted.Copy();
        if (saved.Equals(wanted))
        {
            if (closes)
            {
                form.Close();
            }
            else
            {
                form.ShowMessage(Done);
            }

            return;
        }

        var state = form.State;
        form.SubmitThen(
            Lane.Shared,
            "Saving the virtual SANs\u2026",
            Done,
            async client =>
            {
                // What was saved before an error is kept, with the new identifiers.
                string? error = null;
                try
                {
                    await client.SaveSanSettingsAsync(saved, wanted).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    error = AppState.ErrorText(e);
                }

                (SanSettings Settings, IReadOnlyList<FibreChannelHostPort> Ports)? current =
                    error is null ? await client.SanSettingsAsync().ConfigureAwait(false) : null;
                return (Wanted: wanted, Current: current, Error: error);
            },
            (form, result) =>
            {
                if (result.Error is { } error)
                {
                    KeepSelection(form, result.Wanted);
                    form.Change(draft => draft.Wanted = result.Wanted);
                    form.ShowError(error);
                }
                else if (closes)
                {
                    form.Close();
                    state.StatusText.Set(Done);
                }
                else if (result.Current is { } current)
                {
                    KeepSelection(form, result.Wanted);
                    form.Change(draft =>
                    {
                        draft.Saved = current.Settings;
                        draft.Wanted = current.Settings.Copy();
                        draft.Ports = current.Ports;
                    });
                }
            });
    }

    /// <summary>Select the same SAN when it got its identifier.</summary>
    private static void KeepSelection(Form<SanDraft> form, SanSettings saved)
    {
        if (form.Draft.Selected is not { } selected || selected.GetUntracked() is not { Page: SanPage.San, Id: var id })
        {
            return;
        }

        var position = form.Draft.Wanted.Sans.FindIndex(san => san.Id == id);
        if (position >= 0 && position < saved.Sans.Count)
        {
            // The list is drawn with the new SANs after this.
            form.Draft.Wanted = saved;
            selected.Set(new(SanPage.San, saved.Sans[position].Id));
        }
    }
}
