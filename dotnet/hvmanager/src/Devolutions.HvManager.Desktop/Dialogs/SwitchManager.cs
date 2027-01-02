using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Virtual Switch Manager: the virtual switches of a host, their extensions, and the range of MAC addresses.

public static partial class DialogLauncher
{
    public static partial void OpenSwitchManager(AppState state, string serverKey) => SwitchManager.Open(state, serverKey);
}

internal enum SwitchPage
{
    NewSwitch,
    Switch,
    Extensions,
    MacAddresses,
}

/// <summary>A section of the dialog; <paramref name="Id"/> is that of the switch of the page.</summary>
internal sealed record SwitchKey(SwitchPage Page, string Id = "");

internal sealed class SwitchDraft
{
    /// <summary>As read from the host, to know what changed.</summary>
    public required SwitchSettings Saved { get; set; }

    public required SwitchSettings Wanted { get; set; }

    public required SwitchHost Host { get; set; }

    /// <summary>Type of the switch to create.</summary>
    public VirtualSwitchType NewType { get; set; } = VirtualSwitchType.External;

    public uint Created { get; set; }

    public Signal<SwitchKey>? Selected { get; set; }

    /// <summary>The network adapters that a switch can be given, and the one that it has.</summary>
    public List<PhysicalNetworkAdapter> Adapters(string id)
    {
        var current = Wanted.Switch(id)?.Adapter;
        return [.. Host.Adapters.Where(adapter => adapter.IsEnabled || adapter.Id == current)];
    }

    /// <summary>The first adapter that no other switch has, or else the first one.</summary>
    public string? FreeAdapter(string id)
    {
        var adapters = Adapters(id);
        var free = adapters.FirstOrDefault(adapter => !Wanted.Switches.Any(other => other.Id != id && other.Adapter == adapter.Id));
        return (free ?? adapters.FirstOrDefault())?.Id;
    }

    /// <summary>Add a switch to create; it is made when the settings are saved.</summary>
    public string AddSwitch()
    {
        Created++;
        var id = $"new-{Created}";
        Wanted.Switches.Add(new VirtualSwitch { Id = id, Name = SwitchManager.NewName });
        SetType(id, NewType);
        return id;
    }

    public void SetType(string id, VirtualSwitchType type)
    {
        var adapter = FreeAdapter(id) ?? "";

        // Going back to the type that the switch has now gives it its connection again.
        var saved = Saved.Switch(id) is { } old && old.SwitchType == type ? old : null;
        if (Wanted.Switch(id) is not { } wanted)
        {
            return;
        }

        wanted.SwitchType = type;
        if (saved is not null)
        {
            wanted.Adapter = saved.Adapter;
            wanted.IsShared = saved.IsShared;
            wanted.VlanId = saved.VlanId;
            return;
        }

        var isExternal = type == VirtualSwitchType.External;
        wanted.Adapter = isExternal ? adapter : "";
        wanted.IsShared = isExternal;
        wanted.HasSriov &= isExternal;
        if (!wanted.ReachesHost)
        {
            wanted.VlanId = null;
        }
    }
}

internal static class SwitchManager
{
    public const string NewName = "New Virtual Switch";

    private const string Done = "The virtual switches are saved.";

    /// <summary>Virtual LAN that is suggested first.</summary>
    private const ushort FirstVlan = 2;

    /// <summary>Read the virtual switches of a host and open their dialog.</summary>
    public static void Open(AppState state, string serverKey)
    {
        ArgumentNullException.ThrowIfNull(state);
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading the virtual switches\u2026",
            client => client.SwitchSettingsAsync(),
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => Show(state, serverKey, result.Value.Settings, result.Value.Host));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });
    }

    private static void Show(AppState state, string serverKey, SwitchSettings settings, SwitchHost host)
    {
        var initial = settings.Switches.Count > 0 ? new SwitchKey(SwitchPage.Switch, settings.Switches[0].Id) : new SwitchKey(SwitchPage.NewSwitch);
        var draft = new SwitchDraft { Saved = settings, Wanted = settings.Copy(), Host = host };
        var dialog = new SectionDialog<SwitchDraft, SwitchKey>
        {
            Title = $"Virtual Switch Manager for {host.Name}",
            Size = (880, 640),
            Sections = SectionsOf,
            Render = Render,
            Problem = Problem,
            Save = Save,
        };
        var (form, selected) = Sections.OpenSections(state, serverKey, dialog, draft, initial);
        form.Draft.Selected = selected;
    }

    private static IReadOnlyList<SettingsSection<SwitchKey>> SectionsOf(SwitchDraft draft)
    {
        var lines = new List<SettingsSection<SwitchKey>>
        {
            SettingsSection<SwitchKey>.Group("Virtual switches"),
            SettingsSection<SwitchKey>.New(new(SwitchPage.NewSwitch), Icons.Plus, "New virtual switch"),
        };
        foreach (var current in draft.Wanted.Switches)
        {
            var adapter = draft.Host.Adapters.FirstOrDefault(adapter => adapter.Id == current.Adapter);
            var summary = current.SwitchType == VirtualSwitchType.External && adapter is not null
                ? adapter.Name
                : current.IsDefaultSwitch ? "Address translation" : current.SwitchType.Label();
            lines.Add(SettingsSection<SwitchKey>.New(new(SwitchPage.Switch, current.Id), Icons.Switch, current.Name).WithSummary(summary));
            if (!current.IsNew && !current.IsDefaultSwitch)
            {
                lines.Add(SettingsSection<SwitchKey>.New(new(SwitchPage.Extensions, current.Id), Icons.Settings, "Extensions").Nested(1));
            }
        }

        var range = $"{draft.Wanted.MinMacAddress} to {draft.Wanted.MaxMacAddress}";
        lines.Add(SettingsSection<SwitchKey>.Group("All virtual switches"));
        lines.Add(SettingsSection<SwitchKey>.New(new(SwitchPage.MacAddresses), Icons.Settings, "MAC address range").WithSummary(range));
        return lines;
    }

    private static void Render(Form<SwitchDraft> form, SwitchKey key)
    {
        form.SetEditable(true);
        switch (key.Page)
        {
            case SwitchPage.NewSwitch:
                NewSwitch(form);
                break;
            case SwitchPage.Switch:
                SwitchPageOf(form, key.Id);
                break;
            case SwitchPage.Extensions:
                Extensions(form, key.Id);
                break;
            case SwitchPage.MacAddresses:
                MacAddresses(form);
                break;
        }
    }

    private static (SwitchKey Section, string Text)? Problem(SwitchDraft draft) => draft.Wanted.Problem() switch
    {
        SwitchProblem.Switch problem => (new(SwitchPage.Switch, problem.Id), problem.Text),
        SwitchProblem.MacAddresses problem => (new(SwitchPage.MacAddresses), problem.Text),
        _ => null,
    };

    private static string Explanation(VirtualSwitchType type) => type switch
    {
        VirtualSwitchType.External =>
            "An external switch uses a network adapter of the host: its virtual machines are on the physical network.",
        VirtualSwitchType.Internal =>
            "An internal switch connects the virtual machines of this host with each other and with the host.",
        _ => "A private switch connects the virtual machines of this host with each other only.",
    };

    private static List<(VirtualSwitchType, string)> Types() => [.. VirtualSwitchTypes.All.Select(type => (type, type.Label()))];

    private static void NewSwitch(Form<SwitchDraft> form)
    {
        var newType = form.Draft.NewType;
        var hasAdapters = form.Draft.Host.Adapters.Any(adapter => adapter.IsEnabled);
        form.Title("New virtual switch");
        form.Heading("Type");
        form.Choices(Types(), newType, (draft, value) => draft.NewType = value);
        form.Paragraph(Explanation(newType));
        if (newType == VirtualSwitchType.External && !hasAdapters)
        {
            form.Warning("The host has no network adapter that is turned on: it cannot have an external switch.");
            return;
        }

        form.Buttons([new("Create Virtual Switch", form =>
        {
            var id = form.Draft.AddSwitch();
            form.Draft.Selected?.Set(new(SwitchPage.Switch, id));
        })]);
    }

    private static Action<SwitchDraft, T> OnSwitch<T>(string id, Action<VirtualSwitch, T> change) =>
        (draft, value) =>
        {
            if (draft.Wanted.Switch(id) is { } found)
            {
                change(found, value);
            }
        };

    private static void SwitchPageOf(Form<SwitchDraft> form, string id)
    {
        if (form.Draft.Wanted.Switch(id)?.Copy() is not { } current)
        {
            return;
        }

        form.Title(current.Name);
        form.SetEditable(!current.IsDefaultSwitch);
        form.Text("Name:", current.Name, OnSwitch<string>(id, (found, name) => found.Name = name));
        form.Multiline("Notes:", current.Notes, OnSwitch<string>(id, (found, notes) => found.Notes = notes));

        form.Heading("Connection type");
        var locked = current.LockedConnection;
        if (locked is not null)
        {
            form.Note(locked);
        }

        var keepsSriov = current.HasSriov && !current.IsNew;
        form.SetEditable(locked is null && !keepsSriov);
        form.Choices(Types(), current.SwitchType, (draft, value) => draft.SetType(id, value));
        form.SetEditable(locked is null);
        form.Paragraph(Explanation(current.SwitchType));
        if (current.SwitchType == VirtualSwitchType.External)
        {
            ExternalConnection(form, current);
        }

        if (current.ReachesHost)
        {
            form.Heading("Virtual LAN of the host");
            form.Toggle(
                "Use a virtual LAN identifier for the host",
                current.VlanId is not null,
                OnSwitch<bool>(id, (found, value) => found.VlanId = value ? FirstVlan : null));
            if (current.VlanId is { } vlan)
            {
                form.Number(
                    "Virtual LAN of the host:",
                    vlan,
                    1,
                    4094,
                    OnSwitch<ulong>(id, (found, value) => found.VlanId = value <= ushort.MaxValue ? (ushort)value : null));
                form.Note("All the traffic of the host through this switch has this identifier. The virtual machines have their own.");
            }
        }

        form.SetEditable(!current.IsDefaultSwitch);
        form.Buttons([new("Remove", form => form.Change(draft => draft.Wanted.Switches.RemoveAll(other => other.Id == id)))]);
    }

    private static void ExternalConnection(Form<SwitchDraft> form, VirtualSwitch current)
    {
        var adapters = form.Draft.Adapters(current.Id);
        var supportsSriov = form.Draft.Host.SupportsSriov;
        var names = adapters.Select(adapter => adapter.Name).ToList();
        var position = adapters.FindIndex(adapter => adapter.Id == current.Adapter);
        var id = current.Id;
        form.Select("Network adapter:", names, position < 0 ? null : position, (form, index) =>
        {
            if (form.Draft.Wanted.Switch(id) is { } found)
            {
                found.Adapter = adapters[index].Id;
            }
        });
        form.Toggle(
            "Let the host use this network adapter too",
            current.IsShared,
            OnSwitch<bool>(id, (found, value) =>
            {
                found.IsShared = value;
                if (!value)
                {
                    found.VlanId = null;
                }
            }));
        if (supportsSriov || current.HasSriov)
        {
            form.SetEditable(current.IsNew);
            form.Check(
                "Use single-root I/O virtualization (SR-IOV)",
                current.HasSriov,
                OnSwitch<bool>(id, (found, value) => found.HasSriov = value));
            form.Note("This can only be chosen when the switch is created. Such a switch stays external.");
            form.SetEditable(current.LockedConnection is null);
        }
    }

    private static void Extensions(Form<SwitchDraft> form, string id)
    {
        if (form.Draft.Wanted.Switch(id)?.Copy() is not { } current)
        {
            return;
        }

        form.Title($"Extensions of {current.Name}");
        form.Paragraph(
            "The traffic of the switch goes through its extensions in this order. Capturing and filtering extensions can be "
            + "moved among those of their type.");
        if (current.Extensions.Count == 0)
        {
            form.Note("The switch has no extension.");
            return;
        }

        foreach (var extension in current.Extensions)
        {
            var isPart = extension.Parent.Length > 0;
            var blocking = current.BlockingExtension(extension.Id);
            var title = $"{extension.Name} ({extension.Kind.Label()})";
            if (isPart)
            {
                form.Note($"{title}, turned on and off with the extension above");
            }
            else
            {
                form.SetEditable(blocking is null);
                var extensionId = extension.Id;
                form.Toggle(title, extension.IsEnabled, OnSwitch<bool>(id, (found, value) =>
                {
                    var index = found.Extensions.FindIndex(other => other.Id == extensionId);
                    if (index >= 0)
                    {
                        found.Extensions[index] = found.Extensions[index] with { IsEnabled = value };
                    }
                }));
                form.SetEditable(true);
            }

            if (blocking is not null)
            {
                form.Note($"A switch has one forwarding extension at most, and {blocking.Name} is turned on.");
            }

            form.Note($"{extension.Description}\n{extension.Vendor}, version {extension.Version}");
            if (extension.IsEnabled && !extension.IsRunning)
            {
                form.Warning("The extension is turned on but does not run.");
            }

            var moves = new[] { ("Move Up", true), ("Move Down", false) }
                .Where(move => current.CanMoveExtension(extension.Id, move.Item2))
                .Select(move =>
                {
                    var (label, isEarlier) = move;
                    var moved = extension.Id;
                    return new FormCommand<SwitchDraft>(label, form => form.Change(draft => draft.Wanted.Switch(id)?.MoveExtension(moved, isEarlier)));
                })
                .ToList();
            if (moves.Count > 0)
            {
                form.Buttons(moves);
            }
        }
    }

    private static void MacAddresses(Form<SwitchDraft> form)
    {
        var wanted = form.Draft.Wanted;
        form.Title("MAC address range");
        form.Paragraph("The host gives the network adapters with a dynamic MAC address one from this range.");
        form.Text("First address:", wanted.MinMacAddress, (draft, value) => draft.Wanted.MinMacAddress = value);
        form.Text("Last address:", wanted.MaxMacAddress, (draft, value) => draft.Wanted.MaxMacAddress = value);
        form.Note("The adapters that have an address already keep it. Hosts on the same network need separate ranges.");
    }

    private static void Save(Form<SwitchDraft> form, bool closes)
    {
        var warning = form.Draft.Saved.Disruption(form.Draft.Wanted) switch
        {
            null => null,
            NetworkDisruption.Interrupts =>
                "These changes can interrupt the network connections of the host and of its virtual machines. Some settings of "
                + "the network adapter may have to be entered again. Continue?",
            _ =>
                "The host will not use the network adapter of an external switch any more. If you manage it through that "
                + "adapter, you lose the connection. Continue?",
        };
        if (warning is null)
        {
            Submit(form, closes);
            return;
        }

        form.State.ReportFailure(() =>
            Questions.OpenConfirm(form.State, "Change Virtual Switches", warning, "Continue", true, () => Submit(form, closes)));
    }

    private static void Submit(Form<SwitchDraft> form, bool closes)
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
            "Saving the virtual switches\u2026",
            Done,
            async client =>
            {
                // What was saved before an error is kept, with the new identifiers.
                string? error = null;
                try
                {
                    await client.SaveSwitchSettingsAsync(saved, wanted).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    error = AppState.ErrorText(e);
                }

                (SwitchSettings Settings, SwitchHost Host)? current =
                    error is null ? await client.SwitchSettingsAsync().ConfigureAwait(false) : null;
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
                        draft.Host = current.Host;
                    });
                }
            });
    }

    /// <summary>Select the same switch when it got its identifier.</summary>
    private static void KeepSelection(Form<SwitchDraft> form, SwitchSettings saved)
    {
        if (form.Draft.Selected is not { } selected || selected.GetUntracked() is not { Page: SwitchPage.Switch, Id: var id })
        {
            return;
        }

        var position = form.Draft.Wanted.Switches.FindIndex(other => other.Id == id);
        if (position >= 0 && position < saved.Switches.Count)
        {
            // The list is drawn with the new switches after this.
            form.Draft.Wanted = saved;
            selected.Set(new(SwitchPage.Switch, saved.Switches[position].Id));
        }
    }
}
