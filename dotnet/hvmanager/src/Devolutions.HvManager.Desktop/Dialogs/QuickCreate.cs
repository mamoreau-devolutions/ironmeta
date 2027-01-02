using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Quick Create: a virtual machine from the gallery, an installation image or a virtual hard disk, on one page.

internal enum QuickGuest
{
    Windows,

    /// <summary>Secure Boot with the certificate for other systems.</summary>
    Linux,
    Unsigned,
}

/// <summary>What a virtual machine is made of.</summary>
internal enum QuickOrigin
{
    Gallery,
    File,
}

/// <summary>How far the gallery is read.</summary>
internal abstract record GalleryState
{
    private GalleryState()
    {
    }

    /// <summary>The server is another computer.</summary>
    public static GalleryState Missing { get; } = new MissingGallery();

    public static GalleryState Loading { get; } = new LoadingGallery();

    public sealed record MissingGallery : GalleryState;

    public sealed record LoadingGallery : GalleryState;

    public sealed record ReadyGallery(Gallery Gallery) : GalleryState;

    public sealed record FailedGallery(string Problem) : GalleryState;
}

internal sealed class QuickDraft
{
    public QuickDraft(VmSettingsHost host, bool hasGallery)
    {
        var switches = host.Switches;
        Switch = (switches.FirstOrDefault(item => item.Id.Equals(NetworkConstants.DefaultSwitch, StringComparison.OrdinalIgnoreCase))
            ?? switches.FirstOrDefault(item => item.SwitchType == VirtualSwitchType.External)
            ?? switches.FirstOrDefault())?.Id;
        var (smallest, largest) = host.MemoryRangeMb;
        Origin = hasGallery ? QuickOrigin.Gallery : QuickOrigin.File;
        Gallery = hasGallery ? GalleryState.Loading : GalleryState.Missing;
        MemoryMb = Math.Clamp(4096UL, smallest, Math.Max(largest, smallest));
        Processors = Math.Max(host.LogicalProcessors / 2, 1);
        Host = host;
    }

    public VmSettingsHost Host { get; set; }

    public string Name { get; set; } = "New Virtual Machine";

    public QuickOrigin Origin { get; set; }

    public GalleryState Gallery { get; set; }

    /// <summary>Position of an image in the gallery.</summary>
    public int Image { get; set; }

    public string Source { get; set; } = "";

    public QuickGuest Guest { get; set; } = QuickGuest.Windows;

    public string? Switch { get; set; }

    public bool ShowsMore { get; set; }

    public byte Generation { get; set; } = 2;

    public ulong MemoryMb { get; set; }

    public uint Processors { get; set; }

    public ulong DiskSizeGb { get; set; } = 127;

    public QuickCreateSpec Spec() => new()
    {
        Name = Name.Trim(),
        Generation = Generation,
        Processors = Processors,
        StartupMemoryMb = MemoryMb,
        SwitchId = Switch,
        Source = Source.Trim(),
        DiskSizeGb = DiskSizeGb,
        SecureBoot = Guest switch
        {
            QuickGuest.Linux => SecureBootSetup.Template(QuickCreate.OtherSystemsTemplate),
            QuickGuest.Unsigned => SecureBootSetup.Off,
            _ => SecureBootSetup.Default,
        },
    };

    /// <summary>The image that is chosen, when it is one of the gallery.</summary>
    public GalleryImage? GalleryImage() =>
        Gallery is GalleryState.ReadyGallery ready && Origin == QuickOrigin.Gallery && Image >= 0 && Image < ready.Gallery.Images.Count
            ? ready.Gallery.Images[Image]
            : null;
}

/// <summary>A virtual machine that was just created.</summary>
internal sealed record CreatedVm(string Id, string Name);

public static partial class DialogLauncher
{
    public static partial void OpenQuickCreate(AppState state, string serverKey) => QuickCreate.Open(state, serverKey);
}

internal static class QuickCreate
{
    /// <summary>The template for systems whose loader Microsoft signed for others, such as Linux distributions.</summary>
    internal const string OtherSystemsTemplate = "272E7447-90A4-4563-A4B9-8E4AB00526CE";

    private const int MaxNameLength = 100;

    private static readonly PathKind Sources = PathKind.Open("iso", "vhdx", "vhd");

    /// <summary>Read what the host offers, then open the dialog.</summary>
    public static void Open(AppState state, string serverKey) =>
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading what the server offers\u2026",
            client => client.VmSettingsHostAsync(),
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => Show(state, serverKey, result.Value!));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });

    private static void Show(AppState state, string serverKey, VmSettingsHost host)
    {
        var hasGallery = state.Server(serverKey) is { Config.IsLocal: true };
        var dialog = new Dialog<QuickDraft>
        {
            Title = $"Quick Create \u2014 {host.Name}",
            Size = (680, 720),
            Accept = "Create Virtual Machine",
            Pages = [new Page<QuickDraft>("Quick Create", Render).Checked(Problem)],
            Submit = Create,
        };
        var form = Forms.OpenDialog(state, serverKey, dialog, new QuickDraft(host, hasGallery));
        if (hasGallery)
        {
            ReadGallery(form);
        }
    }

    private static void ReadGallery(Form<QuickDraft> form) =>
        form.State.Run(
            form.ServerKey,
            Lane.Dedicated,
            "Reading the gallery\u2026",
            client => client.GalleryAsync(),
            (_, result) =>
            {
                var draft = form.Draft;
                draft.Gallery = result.IsOk
                    ? new GalleryState.ReadyGallery(result.Value!)
                    : new GalleryState.FailedGallery(AppState.ErrorText(result.Error));

                // Drawing the page again would take the keyboard from a field.
                if (draft.Origin == QuickOrigin.Gallery)
                {
                    form.Redraw();
                }
            });

    internal static string? Problem(QuickDraft draft)
    {
        var source = draft.Source.Trim();
        var name = draft.Name.Trim();
        if (name.Length == 0)
        {
            return "Enter the name of the virtual machine.";
        }

        if (name.EnumerateRunes().Count() > MaxNameLength)
        {
            return "The name is too long.";
        }

        if (draft.Origin == QuickOrigin.Gallery && draft.GalleryImage() is null)
        {
            return "Choose an image of the gallery, or a file of the server.";
        }

        if (draft.Origin == QuickOrigin.File
            && source.Length > 0
            && !((string[])[".iso", ".vhdx", ".vhd"]).Any(end => source.EndsWith(end, StringComparison.OrdinalIgnoreCase)))
        {
            return "The installation source is an image (.iso) or a virtual hard disk (.vhdx, .vhd).";
        }

        return null;
    }

    private static void Render(Form<QuickDraft> form)
    {
        var draft = form.Draft;
        var (name, origin, hasGallery, showsMore) =
            (draft.Name, draft.Origin, draft.Gallery is not GalleryState.MissingGallery, draft.ShowsMore);
        form.Title("Quick Create");
        form.Text("Name:", name, (draft, value) => draft.Name = value);
        if (hasGallery)
        {
            form.Choices(
                [(QuickOrigin.Gallery, "From the gallery"), (QuickOrigin.File, "From a file of this computer")],
                origin,
                (draft, value) => draft.Origin = value);
        }

        if (origin == QuickOrigin.Gallery)
        {
            GalleryPart(form);
        }
        else
        {
            FilePart(form);
        }

        Network(form);
        form.Toggle("More options", showsMore, (draft, value) => draft.ShowsMore = value);
        if (showsMore)
        {
            MoreOptions(form);
        }
    }

    private static void GalleryPart(Form<QuickDraft> form)
    {
        form.Heading("Gallery");
        IReadOnlyList<GalleryImage> images;
        int chosen;
        ulong? freeBytes;
        IReadOnlyList<string> problems;
        switch (form.Draft.Gallery)
        {
            case GalleryState.ReadyGallery { Gallery: var gallery }:
                (images, chosen, freeBytes, problems) = (gallery.Images, form.Draft.Image, gallery.FreeBytes, gallery.Problems);
                break;
            case GalleryState.FailedGallery { Problem: var problem }:
                (images, chosen, freeBytes, problems) = ([], 0, null, [problem]);
                break;
            default:
                form.Note("Reading the gallery\u2026");
                return;
        }

        for (var index = 0; index < images.Count; index++)
        {
            form.Add(ImageRow(form, index, images[index], index == chosen));
        }

        if (images.Count == 0)
        {
            form.Note("The gallery has no image for this computer.");
        }

        foreach (var problem in problems)
        {
            form.Warning(problem);
        }

        if (images.Count == 0)
        {
            form.Buttons(
            [
                new FormCommand<QuickDraft>("Read Again", form =>
                {
                    form.Change(draft => draft.Gallery = GalleryState.Loading);
                    ReadGallery(form);
                }),
            ]);
            return;
        }

        if (chosen >= 0 && chosen < images.Count)
        {
            ImageFacts(form, images[chosen], freeBytes);
        }
    }

    /// <summary>A choice with the picture of its publisher.</summary>
    private static DockPanel ImageRow(Form<QuickDraft> form, int index, GalleryImage image, bool isChosen)
    {
        var row = new DockPanel();
        if (image.Picture is { } picture && Picture(picture.LocalPath()) is { } bitmap)
        {
            var view = new Image { Source = bitmap, Width = 32, Height = 32 };
            DockPanel.SetDock(view, Dock.Right);
            row.Children.Add(view);
        }

        var texts = new StackPanel { Orientation = Orientation.Vertical };
        texts.Children.Add(new TextBlock { Text = image.Name, TextWrapping = TextWrapping.Wrap });
        var publisher = new TextBlock { Text = image.Publisher, TextWrapping = TextWrapping.Wrap };
        publisher.Classes.Add("muted");
        texts.Children.Add(publisher);
        var choice = new RadioButton { IsEnabled = form.IsEditable, IsChecked = isChosen, Content = texts };
        AutomationProperties.SetName(choice, image.Name);
        choice.Click += (_, _) => form.Change(draft => draft.Image = index);
        row.Children.Add(choice);
        return row;
    }

    /// <summary>The picture that the gallery downloaded, when it can be shown.</summary>
    private static Bitmap? Picture(string path)
    {
        try
        {
            return File.Exists(path) ? new Bitmap(path) : null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                          or NotSupportedException)
        {
            Log.Debug($"Cannot show the picture {path}", error);
            return null;
        }
    }

    private static void ImageFacts(Form<QuickDraft> form, GalleryImage image, ulong? freeBytes)
    {
        form.Heading(image.Name);
        form.Paragraph(image.Description.Trim());

        // The date without the time.
        var updated = image.Updated.Split('T')[0];
        (string Name, string Value)[] facts = [("Version", image.Version), ("Language", image.Locale), ("Updated", updated)];
        foreach (var (name, value) in facts.Concat(image.Details))
        {
            if (value.Length > 0)
            {
                form.Fact(name, value);
            }
        }

        if (image.Disk.SizeBytes > 0)
        {
            form.Fact("Download", Format.FormatBytes(image.Disk.SizeBytes));
        }

        if (freeBytes is { } free && free < image.NeededBytes())
        {
            form.Warning(
                $"It needs about {Format.FormatBytes(image.NeededBytes())}, and the drive of the virtual hard disks has {Format.FormatBytes(free)} left.");
        }

        form.Note("The download stays in the folder for temporary files: the next virtual machine of this image needs no other.");
    }

    private static void FilePart(Form<QuickDraft> form)
    {
        var (source, guest, generation) = (form.Draft.Source, form.Draft.Guest, form.Draft.Generation);
        form.Path("Installation source:", source, Sources, (draft, value) => draft.Source = value);
        form.Note(
            "An image to install from (.iso), or a virtual hard disk that holds a system (.vhdx, .vhd): it is copied, and stays as it is.");
        if (generation == 2)
        {
            form.Heading("Operating system");
            form.Choices(
                [
                    (QuickGuest.Windows, "Windows: Secure Boot for Windows"),
                    (QuickGuest.Linux, "Linux or another signed system: Secure Boot for them"),
                    (QuickGuest.Unsigned, "A system that is not signed: no Secure Boot"),
                ],
                guest,
                (draft, value) => draft.Guest = value);
        }
    }

    private static void Network(Form<QuickDraft> form)
    {
        var (switches, current) = (form.Draft.Host.Switches, form.Draft.Switch);
        form.Heading("Network");
        if (switches.Count == 0)
        {
            form.Note("The server has no virtual switch: the virtual machine would have no network.");
            form.Buttons(
            [
                new FormCommand<QuickDraft>("Virtual Switch Manager\u2026", form => DialogLauncher.OpenSwitchManager(form.State, form.ServerKey)),
                new FormCommand<QuickDraft>("Look Again", form => form.Load(
                    "Reading what the server offers\u2026",
                    client => client.VmSettingsHostAsync(),
                    (form, host) => form.Change(draft =>
                    {
                        draft.Switch = new QuickDraft(host, false).Switch;
                        draft.Host = host;
                    }))),
            ]);
            return;
        }

        NewVmWizard.SwitchSelect(form, "Virtual switch:", switches, current, (draft, id) => draft.Switch = id);
    }

    private static void MoreOptions(Form<QuickDraft> form)
    {
        var draft = form.Draft;
        var isFile = draft.Origin == QuickOrigin.File;
        var (generation, memory, range, processors, mostProcessors, disk) =
            (draft.Generation, draft.MemoryMb, draft.Host.MemoryRangeMb, draft.Processors, Math.Max(draft.Host.LogicalProcessors, 1), draft.DiskSizeGb);
        if (isFile)
        {
            form.Choices([((byte)2, "Generation 2"), ((byte)1, "Generation 1")], generation, (draft, value) => draft.Generation = value);
        }

        form.Number("Memory at startup (MB):", memory, range.Item1, range.Item2, (draft, value) => draft.MemoryMb = value);
        form.Number(
            "Virtual processors:",
            processors,
            1,
            mostProcessors,
            (draft, value) => draft.Processors = value <= uint.MaxValue ? (uint)value : 1);
        if (isFile)
        {
            form.Number("Size of a new disk (GB):", disk, 1, 64 * 1024, (draft, value) => draft.DiskSizeGb = value);
        }
    }

    private static void ShowCreated(Form<QuickDraft> form, CreatedVm created)
    {
        var dialog = new Dialog<CreatedVm>
        {
            Title = "Quick Create",
            Size = (560, 280),
            Accept = "Close",
            Pages = [new Page<CreatedVm>("Created", CreatedPage)],
            Submit = form => form.Close(),
        };
        Forms.OpenDialog(form.State, form.ServerKey, dialog, created);
    }

    private static void CreatedPage(Form<CreatedVm> form)
    {
        form.Title("The virtual machine is created");
        form.Paragraph($"{form.Draft.Name} is ready. Connect to it to start it, and to set up its operating system.");
        form.Buttons(
        [
            new FormCommand<CreatedVm>("Connect\u2026", form =>
            {
                DialogLauncher.OpenConsole(form.State, form.ServerKey, form.Draft.Id, new ConsoleOpening());
                form.Close();
            }),
            new FormCommand<CreatedVm>("Edit Settings\u2026", form =>
            {
                DialogLauncher.OpenVmSettings(form.State, form.ServerKey, form.Draft.Id);
                form.Close();
            }),
        ]);
    }

    private static Task<string> Make(HyperVClient client, GalleryImage? image, QuickCreateSpec spec, Follower follower) =>
        image is null ? client.QuickCreateVmAsync(spec) : client.CreateFromGalleryAsync(image, spec, follower);

    private static void Create(Form<QuickDraft> form)
    {
        var (spec, image) = (form.Draft.Spec(), form.Draft.GalleryImage());
        form.SubmitFollowed(
            $"Creating {spec.Name}\u2026",
            (client, follower) => Make(client, image, spec, follower),
            (form, created) =>
            {
                // The failure is shown already.
                if (!created.IsOk)
                {
                    return;
                }

                var id = created.Value!;
                form.State.SelectVms([id]);
                var name = form.Draft.Name.Trim();
                form.State.StatusText.Set($"Created {name}.");
                form.State.ReportFailure(() => ShowCreated(form, new CreatedVm(id, name)));
                form.Close();
            });
    }
}
