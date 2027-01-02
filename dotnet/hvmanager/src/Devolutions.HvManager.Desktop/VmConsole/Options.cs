using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Rdp;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>The settings of an enhanced session: its size, and what of this computer it can use.</summary>
internal static class OptionsDialog
{
    /// <summary>What the dialog is about.</summary>
    /// <param name="Keeps">Whether the options are saved.</param>
    internal sealed record Request(
        string VmId,
        string Title,
        SessionOptions Options,
        bool Keeps,
        bool UsesHyperVSocket,
        IReadOnlyList<ScreenArea> Screens)
    {
        public bool Keeps { get; set; } = Keeps;
    }

    private sealed class Draft(Request request, Action<SessionOptions?> answer)
    {
        public Request Request { get; } = request;

        public IReadOnlyList<LocalDrive> Drives { get; } = Platform.LocalDrives();

        /// <summary>Read after the dialog opened: it can take a while.</summary>
        public IReadOnlyList<UsbDevice>? UsbDevices { get; set; }

        public IReadOnlyList<PnpDevice>? PnpDevices { get; set; }

        /// <summary>Called once, also when the dialog is closed.</summary>
        public Action<SessionOptions?>? Answer { get; set; } = answer;
    }

    public static SessionOptions Copy(SessionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new SessionOptions
        {
            Width = options.Width,
            Height = options.Height,
            FullScreen = options.FullScreen,
            AllMonitors = options.AllMonitors,
            Clipboard = options.Clipboard,
            Printers = options.Printers,
            SmartCards = options.SmartCards,
            WebAuthn = options.WebAuthn,
            Drives = [.. options.Drives],
            LaterDrives = options.LaterDrives,
            UsbDevices = [.. options.UsbDevices],
            LaterUsbDevices = options.LaterUsbDevices,
            PnpDevices = [.. options.PnpDevices],
            Sound = options.Sound,
            Microphone = options.Microphone,
        };
    }

    public static bool AreSame(SessionOptions? first, SessionOptions? second) =>
        ReferenceEquals(first, second)
        || (first is not null && second is not null
            && (first.Width, first.Height, first.FullScreen, first.AllMonitors, first.Clipboard, first.Printers, first.SmartCards)
                == (second.Width, second.Height, second.FullScreen, second.AllMonitors, second.Clipboard, second.Printers, second.SmartCards)
            && (first.WebAuthn, first.LaterDrives, first.LaterUsbDevices, first.Sound, first.Microphone)
                == (second.WebAuthn, second.LaterDrives, second.LaterUsbDevices, second.Sound, second.Microphone)
            && first.Drives.SequenceEqual(second.Drives)
            && first.UsbDevices.SequenceEqual(second.UsbDevices)
            && first.PnpDevices.SequenceEqual(second.PnpDevices));

    /// <summary>Ask for the options. <paramref name="answer"/> gets null when the user does not want the session.</summary>
    public static void Open(AppState state, Request request, Action<SessionOptions?> answer)
    {
        var dialog = new Dialog<Draft>
        {
            Title = $"Connect to {request.Title}",
            Size = (560, 680),
            Accept = "Connect",
            Pages = [new Page<Draft>("Session", Render)],
            Submit = Submit,
        };
        var form = Forms.OpenDialog(state, "", dialog, new Draft(request, answer));
        form.WhenClosed(form => GiveAnswer(form, null));
        _ = ReadDevicesAsync(form);
    }

    private static async Task ReadDevicesAsync(Form<Draft> form)
    {
        var usb = ReadAsync(Redirection.UsbDevicesAsync);
        var pnp = ReadAsync(Pnp.PnpDevicesAsync);
        var usbDevices = await usb.ConfigureAwait(true);
        if (!form.IsClosed)
        {
            form.Change(draft => draft.UsbDevices = usbDevices);
        }

        var pnpDevices = await pnp.ConfigureAwait(true);
        if (!form.IsClosed)
        {
            form.Change(draft => draft.PnpDevices = pnpDevices);
        }
    }

    private static async Task<IReadOnlyList<T>> ReadAsync<T>(Func<CancellationToken, Task<IReadOnlyList<T>>> read)
    {
        try
        {
            return await read(CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Log.Debug("Cannot list the devices of this computer", error);
            return [];
        }
    }

    private static void GiveAnswer(Form<Draft> form, SessionOptions? options)
    {
        var answer = form.Draft.Answer;
        form.Draft.Answer = null;
        answer?.Invoke(options);
    }

    private static void Submit(Form<Draft> form)
    {
        var request = form.Draft.Request;
        var (vmId, options, keeps) = (request.VmId, Copy(request.Options), request.Keeps);
        form.State.Preferences.Sessions.TryGetValue(vmId, out var saved);
        if (!AreSame(saved, keeps ? options : null))
        {
            form.State.ChangePreferences(preferences =>
            {
                if (keeps)
                {
                    preferences.Sessions[vmId] = Copy(options);
                }
                else
                {
                    preferences.Sessions.Remove(vmId);
                }
            });
        }

        GiveAnswer(form, options);
        form.Close();
    }

    /// <summary>The labels of the list, with the sizes that they stand for.</summary>
    internal static List<(string Label, (ushort Width, ushort Height) Size)> Sizes(
        SessionOptions options, IReadOnlyList<ScreenArea> screens)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(screens);
        var here = screens.Where(screen => screen.HasWindow).Concat(screens).Select(screen => ((ushort, ushort)?)(screen.Width, screen.Height))
            .FirstOrDefault() ?? (ushort.MaxValue, ushort.MaxValue);
        var sizes = SessionOptions.SizesFor(here).ToList();

        // That of the screen is the full screen, which is apart.
        sizes.RemoveAt(sizes.Count - 1);
        var current = (options.Width, options.Height);
        if (!options.FullScreen && !sizes.Contains(current))
        {
            sizes.Add(current);
        }

        return [.. sizes.Select(size => ($"{size.Width} \u00d7 {size.Height} pixels", size))];
    }

    /// <summary>Add a thing to a list, or remove it.</summary>
    internal static void SetMember(List<string> list, string id, bool isMember)
    {
        ArgumentNullException.ThrowIfNull(list);
        list.RemoveAll(other => other == id);
        if (isMember)
        {
            list.Add(id);
        }
    }

    private static void Render(Form<Draft> form)
    {
        var request = form.Draft.Request;
        var options = request.Options;
        RenderDesktop(form, options, request.Screens);

        form.Heading("Sound");
        form.Select(
            "Play the sound of the virtual machine:",
            [.. SoundPlaces.All.Select(place => place.Label())],
            SoundPlaces.All.ToList().IndexOf(options.Sound) is var index and >= 0 ? index : null,
            (form, index) =>
            {
                if (index >= 0 && index < SoundPlaces.All.Count)
                {
                    form.Draft.Request.Options.Sound = SoundPlaces.All[index];
                }
            });
        form.Check("Record from this computer", options.Microphone, (draft, value) => draft.Request.Options.Microphone = value);

        form.Heading("Devices of this computer");
        form.Check("Clipboard", options.Clipboard, (draft, value) => draft.Request.Options.Clipboard = value);
        var printers = form.Check(
            "Printers", options.Printers && !request.UsesHyperVSocket, (draft, value) => draft.Request.Options.Printers = value);
        printers.IsEnabled = !request.UsesHyperVSocket;
        form.Check("Smart cards", options.SmartCards, (draft, value) => draft.Request.Options.SmartCards = value);
        var passkeys = form.Check(
            "Passkeys and security keys", options.WebAuthn, (draft, value) => draft.Request.Options.WebAuthn = value);
        passkeys.IsEnabled = OperatingSystem.IsWindows();
        RenderDrives(form, options);
        RenderUsbDevices(form, options);
        RenderPnpDevices(form, options);

        form.Heading("Next time");
        form.Check(
            "Keep these settings for this virtual machine, and do not ask again",
            request.Keeps,
            (draft, value) => draft.Request.Keeps = value);
        form.Note("\u201cEnhanced Session Settings\u201d in the View menu opens them again.");
    }

    private static void RenderDesktop(Form<Draft> form, SessionOptions options, IReadOnlyList<ScreenArea> screens)
    {
        form.Heading("Desktop");
        var sizes = Sizes(options, screens);
        List<string> labels = [.. sizes.Select(size => size.Label), "Full screen"];
        int? current = options.FullScreen
            ? sizes.Count
            : sizes.FindIndex(size => size.Size == (options.Width, options.Height)) is var found and >= 0 ? found : null;
        form.Select("Size:", labels, current, (form, index) =>
        {
            (ushort Width, ushort Height)? size = index >= 0 && index < sizes.Count ? sizes[index].Size : null;
            var options = form.Draft.Request.Options;
            var isChanged = options.FullScreen != (size is null) || (size is { } value && value != (options.Width, options.Height));
            if (!isChanged)
            {
                return;
            }

            form.Change(draft =>
            {
                var options = draft.Request.Options;
                options.FullScreen = size is null;
                if (size is var (width, height))
                {
                    (options.Width, options.Height) = (width, height);
                }
            });
        });
        var all = form.Check(
            "Use all monitors in full screen",
            options.AllMonitors && screens.Count > 1,
            (draft, value) => draft.Request.Options.AllMonitors = value);
        all.IsEnabled = screens.Count > 1;
    }

    private static void RenderDrives(Form<Draft> form, SessionOptions options)
    {
        form.Heading("Drives");
        foreach (var drive in form.Draft.Drives)
        {
            form.Check(
                drive.Name,
                options.Drives.Contains(drive.Id),
                (draft, value) => SetMember(draft.Request.Options.Drives, drive.Id, value));
        }

        var later = form.Check(
            "Drives that are plugged in later", options.LaterDrives, (draft, value) => draft.Request.Options.LaterDrives = value);
        later.IsEnabled = OperatingSystem.IsWindows();
    }

    private static void RenderUsbDevices(Form<Draft> form, SessionOptions options)
    {
        form.Heading("USB devices");
        if (form.Draft.UsbDevices is not { } devices)
        {
            form.Note("Looking for devices\u2026");
        }
        else
        {
            foreach (var device in devices.Where(device => device.IsAvailable))
            {
                form.Check(
                    device.Name,
                    options.UsbDevices.Contains(device.Id),
                    (draft, value) => SetMember(draft.Request.Options.UsbDevices, device.Id, value));
            }

            var others = devices.Count(device => !device.IsAvailable);
            if (others > 0)
            {
                form.Note($"{others} other devices belong to this computer: a session can only have those with the WinUSB driver.");
            }
        }

        form.Check(
            "USB devices that are plugged in later",
            options.LaterUsbDevices,
            (draft, value) => draft.Request.Options.LaterUsbDevices = value);
    }

    private static void RenderPnpDevices(Form<Draft> form, SessionOptions options)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        form.Heading("Media players, phones and cameras");
        switch (form.Draft.PnpDevices)
        {
            case null:
                form.Note("Looking for devices\u2026");
                break;
            case { Count: 0 }:
                form.Note("This computer has none plugged in.");
                break;
            case var devices:
                foreach (var device in devices)
                {
                    form.Check(
                        device.Name,
                        options.PnpDevices.Contains(device.Id),
                        (draft, value) => SetMember(draft.Request.Options.PnpDevices, device.Id, value));
                }

                break;
        }
    }
}
