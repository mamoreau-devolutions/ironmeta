using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

internal enum NewHardware
{
    ScsiController,
    NetworkAdapter,
    LegacyNetworkAdapter,
    FibreChannelAdapter,
}

/// <summary>Firmware, security, memory, processors, serial ports, and what can be added: <c>vm_settings/hardware.rs</c>.</summary>
internal static class VmSettingsHardware
{
    private static readonly (NewHardware Value, string Label)[] AllNewHardware =
    [
        (NewHardware.ScsiController, "SCSI controller"),
        (NewHardware.NetworkAdapter, "Network adapter"),
        (NewHardware.LegacyNetworkAdapter, "Legacy network adapter"),
        (NewHardware.FibreChannelAdapter, "Fibre Channel adapter"),
    ];

    /// <summary>Why another one cannot be added.</summary>
    private static string? Problem(NewHardware kind, VmSettings settings)
    {
        int Adapters(bool isLegacy) => settings.NetworkAdapters.Count(adapter => adapter.IsLegacy == isLegacy);
        var (count, most, edit) = kind switch
        {
            NewHardware.ScsiController => (settings.ControllersOf(ControllerKind.Scsi), VmSettingsLimits.MaxScsiControllers, Edit.Hardware),
            NewHardware.NetworkAdapter => (Adapters(false), VmSettingsLimits.MaxNetworkAdapters, Edit.NetworkAdapter),
            NewHardware.LegacyNetworkAdapter => (Adapters(true), VmSettingsLimits.MaxLegacyNetworkAdapters, Edit.Hardware),
            _ => (settings.FibreChannelAdapters.Count, VmSettingsLimits.MaxFibreChannelAdapters, Edit.Hardware),
        };
        return VmSettingsDialog.WhyNot(settings, edit)
            ?? (count >= most ? $"A virtual machine has {most} of these at most." : null);
    }

    public static void AddHardware(Form<VmDraft> form)
    {
        form.Title("Add Hardware");
        form.Note("Hard drives and DVD drives are added on the page of the controller that they attach to.");
        var (settings, current) = (form.Draft.Wanted, form.Draft.NewHardware);
        var options = AllNewHardware
            .Where(option => settings.Generation == 1 || option.Value != NewHardware.LegacyNetworkAdapter)
            .ToList();
        form.Choices(options, current, (draft, value) => draft.NewHardware = value);
        switch (current)
        {
            case NewHardware.NetworkAdapter when settings.Generation == 1:
                form.Note("Guests without integration services do not see this adapter: they need a legacy one.");
                break;
            case NewHardware.LegacyNetworkAdapter:
                form.Note("Slower, but it works without integration services, and the virtual machine can start from the network with it.");
                break;
            case NewHardware.FibreChannelAdapter:
                form.Note("Gives the guest its own access to a Fibre Channel storage network, through a virtual SAN.");
                break;
        }

        var problem = Problem(current, settings);
        if (problem is not null)
        {
            form.Warning(problem);
        }

        form.SetEditable(problem is null);
        form.Buttons(
        [
            new("Add", form =>
            {
                var wanted = form.Draft.Wanted;
                var page = current switch
                {
                    NewHardware.ScsiController => SettingsPage.Controller(wanted.AddScsiController()),
                    NewHardware.NetworkAdapter => SettingsPage.Network(wanted.AddNetworkAdapter(false)),
                    NewHardware.LegacyNetworkAdapter => SettingsPage.Network(wanted.AddNetworkAdapter(true)),
                    _ => SettingsPage.FibreChannel(wanted.AddFibreChannelAdapter()),
                };
                VmSettingsDialog.Go(form, page);
            }),
        ]);
    }

    /// <summary>Buttons that move the item <paramref name="index"/> of a list of <paramref name="count"/>.</summary>
    private static List<FormCommand<VmDraft>> MoveButtons(int index, int count, Action<VmDraft, int, int> swap)
    {
        List<FormCommand<VmDraft>> buttons = [];
        if (index > 0)
        {
            buttons.Add(new("Move Up", form => form.Change(draft => swap(draft, index, index - 1))));
        }

        if (index + 1 < count)
        {
            buttons.Add(new("Move Down", form => form.Change(draft => swap(draft, index, index + 1))));
        }

        return buttons;
    }

    private static void Swap<T>(List<T> list, int from, int to) => (list[from], list[to]) = (list[to], list[from]);

    public static void Bios(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "BIOS", Edit.Bios);
        var settings = form.Draft.Wanted;
        form.Check("Num Lock is on at startup", settings.HasNumLock, (draft, value) => draft.Wanted.HasNumLock = value);
        form.Heading("Startup order");
        form.Note("The devices are tried from the first to the last.");
        var count = settings.BiosBootOrder.Count;
        for (var index = 0; index < count; index++)
        {
            form.Item(
                $"{index + 1}. {settings.BiosBootOrder[index].Label}",
                MoveButtons(index, count, (draft, from, to) => Swap(draft.Wanted.BiosBootOrder, from, to)));
        }

        form.Note("Only a legacy network adapter can start the virtual machine from the network.");
    }

    public static void Firmware(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Firmware", Edit.BootOrder);
        var draft = form.Draft;
        var settings = draft.Wanted;
        var hasOtherDevices = settings.HasOtherDevices(draft.Saved);
        var selected = draft.BootEntry;
        form.Heading("Boot order");
        form.Note("The entries are tried from the first to the last.");
        if (settings.BootOrder.Count == 0)
        {
            form.Note("There is no boot entry.");
            return;
        }

        if (hasOtherDevices)
        {
            form.Warning("Devices were added, moved or removed. Apply this to change the boot order.");
            form.SetEditable(false);
        }

        var count = settings.BootOrder.Count;
        for (var index = 0; index < count; index++)
        {
            var entry = settings.BootOrder[index];
            var value = settings.BootValue(entry);
            var buttons = MoveButtons(index, count, (draft, from, to) =>
            {
                Swap(draft.Wanted.BootOrder, from, to);
                draft.BootEntry = to;
            });
            var at = index;
            buttons.Add(new("Details", form => form.Change(draft => draft.BootEntry = at)));
            form.Item($"{index + 1}. {entry.Kind.Label()} \u2014 {value}", buttons);
        }

        if (selected < 0 || selected >= count)
        {
            return;
        }

        var shown = settings.BootOrder[selected];
        form.Heading("Details");
        form.Fact("Entry:", $"{selected + 1}. {shown.Kind.Label()}");
        form.Fact("Description:", shown.Description);
        form.Fact("Value:", settings.BootValue(shown));
        form.Fact("Firmware path:", shown.FirmwarePath);
    }

    public static void Security(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Security", Edit.Security);
        var (settings, host) = (form.Draft.Wanted, form.Draft.Host);
        var security = settings.Security;
        var isEditable = form.IsEditable;
        var canUnshield = isEditable && !security.IsShielded;
        if (settings.Generation == 2)
        {
            form.Heading("Secure Boot");
            form.Note("The virtual machine only starts code that a trusted publisher signed.");
            form.SetEditable(canUnshield);
            form.Toggle("Enable Secure Boot", security.HasSecureBoot, (draft, value) => draft.Wanted.Security.HasSecureBoot = value);
            form.SetEditable(isEditable && security.HasSecureBoot);
            var templates = host.SecureBootTemplates;
            var names = templates.Select(template => template.Name).ToList();
            int? selected = templates.FindIndex(template =>
                string.Equals(template.Id, security.SecureBootTemplate, StringComparison.OrdinalIgnoreCase));
            if (selected < 0)
            {
                selected = null;
                if (security.SecureBootTemplate.Length != 0)
                {
                    names.Add($"Unknown ({security.SecureBootTemplate})");
                    selected = templates.Count;
                }
            }

            form.Select("Template:", names, selected, (form, index) =>
            {
                if (index < templates.Count)
                {
                    form.Draft.Wanted.Security.SecureBootTemplate = templates[index].Id;
                }
            });
            form.SetEditable(isEditable);
        }

        if (!settings.SupportsEncryption)
        {
            return;
        }

        form.Heading("Encryption");
        if (host.MakesKeys == false)
        {
            form.Note("This server takes its keys from a Host Guardian Service: only that service can protect a virtual machine that has no key yet.");
        }

        if (settings.Generation == 2)
        {
            form.SetEditable(canUnshield);
            form.Toggle("Enable the Trusted Platform Module (TPM)", security.HasTpm, (draft, value) =>
            {
                var security = draft.Wanted.Security;
                security.HasTpm = value;

                // The TPM holds the key of the state.
                security.EncryptsState &= value;
            });
            form.Note("The guest can encrypt its disks with it, with BitLocker for instance.");
            form.SetEditable(canUnshield && security.HasTpm);
        }
        else
        {
            KeyStorage(form, settings);
            form.SetEditable(isEditable && HasKeyStorage(settings));
        }

        form.Toggle(
            "Encrypt the saved state and the traffic of live migrations",
            security.EncryptsState,
            (draft, value) => draft.Wanted.Security.EncryptsState = value);
        if (settings.Generation == 2)
        {
            form.Heading("Shielding");
            form.SetEditable(isEditable);
            form.Toggle("Enable shielding", security.IsShielded, (draft, value) =>
            {
                var security = draft.Wanted.Security;
                security.IsShielded = value;
                if (value)
                {
                    security.HasSecureBoot = true;
                    security.HasTpm = true;
                    security.EncryptsState = true;
                }
            });
            form.Note("Keeps the administrators of the server out: no console, no COM port, no change of the devices that would show what the guest does. It needs Secure Boot, the TPM and the encryption.");
        }

        form.Warning("The keys belong to this server. To run the virtual machine on another one, or after this one is installed again, export the certificates of its guardian too.");
    }

    private static bool HasKeyStorage(VmSettings settings) => settings.Drives.Any(drive => drive.Kind == DiskDriveKind.KeyStorage);

    /// <summary>The drive that stands for a TPM in the first generation.</summary>
    private static void KeyStorage(Form<VmDraft> form, VmSettings settings)
    {
        form.Note("Without a TPM, a small drive can hold the key with which the guest encrypts its disks.");
        if (settings.Drives.Find(drive => drive.Kind == DiskDriveKind.KeyStorage) is { } drive)
        {
            var id = drive.Id;
            var place = $"{settings.ControllerName(drive.Controller)}, location {drive.Location}";
            form.Item($"Key storage drive on the {place}",
            [
                new("Remove", form => form.Change(draft =>
                {
                    draft.Wanted.RemoveDevice(id);
                    draft.Wanted.Security.EncryptsState = false;
                })),
            ]);
            return;
        }

        var free = settings.Controllers
            .Find(controller => controller.Kind == ControllerKind.Ide && settings.FreeLocations(controller, "").Count != 0)?.Id;
        if (free is null)
        {
            form.Warning("The key storage drive needs a free location on an IDE controller.");
            return;
        }

        form.Buttons([new("Add Key Storage Drive", form => form.Change(draft => draft.Wanted.AddDrive(free, DiskDriveKind.KeyStorage)))]);
    }

    public static void Memory(Form<VmDraft> form)
    {
        var (settings, host) = (form.Draft.Wanted, form.Draft.Host);
        var memory = settings.Memory;
        var (smallest, largest) = host.MemoryRangeMb;
        VmSettingsDialog.Begin(form, "Memory", memory.IsDynamic ? Edit.MemoryMode : Edit.StaticMemory);
        form.Number("Memory at startup (MB):", memory.StartupMb, smallest, largest, (draft, value) => draft.Wanted.Memory.StartupMb = value);
        form.Heading("Dynamic memory");
        form.SetEditable(settings.Allows(Edit.MemoryMode));
        form.Toggle("Enable dynamic memory", memory.IsDynamic, (draft, value) =>
        {
            var memory = draft.Wanted.Memory;
            memory.IsDynamic = value;
            memory.MinimumMb = Math.Min(memory.MinimumMb, memory.StartupMb);
            memory.MaximumMb = Math.Max(memory.MaximumMb, memory.StartupMb);
        });
        form.Note("The virtual machine gets more or less memory as its guest needs it, between these sizes.");
        form.SetEditable(settings.Allows(Edit.MemoryTuning) && memory.IsDynamic);
        form.Number("Minimum (MB):", memory.MinimumMb, smallest, largest, (draft, value) => draft.Wanted.Memory.MinimumMb = value);
        form.Number("Maximum (MB):", memory.MaximumMb, smallest, largest, (draft, value) => draft.Wanted.Memory.MaximumMb = value);
        form.Number(
            "Buffer (%): memory to keep free for the guest, on top of what it uses",
            memory.BufferPercent,
            5,
            Math.Max(host.MaxBufferPercent, 5u),
            (draft, value) => draft.Wanted.Memory.BufferPercent = VmSettingsDialog.Small(value));
        form.Heading("Memory weight");
        form.SetEditable(settings.Allows(Edit.MemoryTuning));
        form.Number(
            "Weight, from 0 (low) to 10000 (high):",
            memory.Weight,
            0,
            10_000,
            (draft, value) => draft.Wanted.Memory.Weight = VmSettingsDialog.Small(value));
        form.Note("When the server runs out of memory, the virtual machines with a higher weight get theirs first. Those with a low one may not start.");
        if (!memory.IsDynamic && settings.NumaTopology().Nodes > 1)
        {
            form.Note("The memory is spread over several virtual NUMA nodes: see the NUMA page of the processor.");
        }
    }

    public static void Processor(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Processor", Edit.Processor);
        var settings = form.Draft.Wanted;
        var hostCount = form.Draft.Host.LogicalProcessors;
        var processor = settings.Processor;
        var count = form.Number(
            "Virtual processors:",
            processor.Count,
            1,
            Math.Max(Math.Max(hostCount, processor.Count), 1u),
            (draft, value) => draft.Wanted.Processor.Count = VmSettingsDialog.Small(value));
        form.Fact("Logical processors of the server:", hostCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        form.Heading("Resource control");
        form.SetEditable(settings.Allows(Edit.ProcessorShare));
        var reserve = form.Number(
            "Reserve (% of its processors):",
            processor.ReservePercent,
            0,
            100,
            (draft, value) => draft.Wanted.Processor.ReservePercent = VmSettingsDialog.Small(value));
        var reserveTotal = form.LiveFact("of the whole server:", "");
        var limit = form.Number(
            "Limit (% of its processors):",
            processor.LimitPercent,
            0,
            100,
            (draft, value) => draft.Wanted.Processor.LimitPercent = VmSettingsDialog.Small(value));
        var limitTotal = form.LiveFact("of the whole server:", "");
        form.Number(
            "Relative weight, from 1 to 10000:",
            processor.Weight,
            1,
            10_000,
            (draft, value) => draft.Wanted.Processor.Weight = VmSettingsDialog.Small(value));
        form.Note("The reserve is always available to the virtual machine, and the limit is the most it gets. When several virtual machines compete, one with twice the weight gets twice the time.");

        void Update()
        {
            var processor = form.Draft.Wanted.Processor;
            string Share(uint percent) => $"{(ulong)percent * processor.Count / Math.Max(hostCount, 1u)} %";
            reserveTotal.Text = Share(processor.ReservePercent);
            limitTotal.Text = Share(processor.LimitPercent);
        }

        Update();
        foreach (var input in new[] { count, reserve, limit })
        {
            input.ValueChanged += (_, _) => Update();
        }
    }

    public static void ProcessorCompatibility(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Processor Compatibility", Edit.Processor);
        var processor = form.Draft.Wanted.Processor;
        form.Check(
            "Allow migration to a server with another version of the processor",
            processor.IsCompatible,
            (draft, value) => draft.Wanted.Processor.IsCompatible = value);
        form.Note("Hides the features that other processors of the same manufacturer do not have. Some programs run slower.");
        form.Check(
            "Limit what the guest sees of the processor, for an old operating system",
            processor.LimitsCpuid,
            (draft, value) => draft.Wanted.Processor.LimitsCpuid = value);
        form.Check(
            "Let the guest run virtual machines itself",
            processor.ExposesVirtualization,
            (draft, value) => draft.Wanted.Processor.ExposesVirtualization = value);
        form.Note("Nested virtualization needs static memory, and MAC address spoofing for the network of the inner virtual machines.");
    }

    public static void Numa(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "NUMA", Edit.Processor);
        var settings = form.Draft.Wanted;
        form.Note("A virtual machine with many processors runs faster when its guest knows which memory is near each of them. Match the nodes to those of the server.");
        form.Heading("Current topology");
        var processors = form.LiveFact("Processors:", "");
        var nodes = form.LiveFact("NUMA nodes:", "");
        var sockets = form.LiveFact("Sockets:", "");
        if (settings.Memory.IsDynamic)
        {
            form.Note("With dynamic memory, the guest sees a single node.");
        }

        form.Heading("Largest node");
        var numa = settings.Numa;
        var byProcessors = form.Number(
            "Processors in a node:",
            numa.MaxProcessorsPerNode,
            1,
            Math.Max(numa.MaxProcessorsPerNode, 64u),
            (draft, value) => draft.Wanted.Numa = draft.Wanted.Numa with { MaxProcessorsPerNode = VmSettingsDialog.Small(value) });
        var byMemory = form.Number(
            "Memory in a node (MB):",
            numa.MaxMemoryMbPerNode,
            8,
            Math.Max(numa.MaxMemoryMbPerNode, 1ul << 40),
            (draft, value) => draft.Wanted.Numa = draft.Wanted.Numa with { MaxMemoryMbPerNode = value });
        form.Heading("Largest socket");
        var byNodes = form.Number(
            "NUMA nodes on a socket:",
            numa.MaxNodesPerSocket,
            1,
            Math.Max(numa.MaxNodesPerSocket, 64u),
            (draft, value) => draft.Wanted.Numa = draft.Wanted.Numa with { MaxNodesPerSocket = VmSettingsDialog.Small(value) });
        form.Number(
            "Hardware threads in a core, 0 for those of the server:",
            numa.ThreadsPerCore,
            0,
            Math.Max(numa.ThreadsPerCore, 2u),
            (draft, value) => draft.Wanted.Numa = draft.Wanted.Numa with { ThreadsPerCore = VmSettingsDialog.Small(value) });
        form.Buttons([new("Use the Topology of the Server", form => form.Change(draft => draft.Wanted.Numa = draft.Host.Numa))]);

        void Update()
        {
            var wanted = form.Draft.Wanted;
            var (nodeCount, socketCount) = wanted.NumaTopology();
            processors.Text = wanted.Processor.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            nodes.Text = nodeCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
            sockets.Text = socketCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        Update();
        foreach (var input in new[] { byProcessors, byMemory, byNodes })
        {
            input.ValueChanged += (_, _) => Update();
        }
    }

    /// <summary>The computer and the name of a pipe <c>\\computer\pipe\name</c>.</summary>
    internal static (string Computer, string Name) PipeParts(string pipe)
    {
        var trimmed = pipe.Trim();
        var rest = trimmed.StartsWith(@"\\", StringComparison.Ordinal) ? trimmed[2..] : trimmed;
        var slash = rest.IndexOf('\\', StringComparison.Ordinal);
        var (computer, name) = slash < 0 ? (".", rest) : (rest[..slash], rest[(slash + 1)..]);
        if (name.StartsWith(@"pipe\", StringComparison.OrdinalIgnoreCase))
        {
            name = name[5..];
        }

        return (computer, name);
    }

    public static void ComPort(Form<VmDraft> form, int index)
    {
        VmSettingsDialog.Begin(form, $"COM {index + 1}", Core.Edit.ComPort);
        var ports = form.Draft.Wanted.ComPorts;
        var pipe = index < ports.Count ? ports[index].Pipe : "";
        form.Note("The serial port of the guest can be read and written through a named pipe, by a debugger for instance.");

        void Edit(VmDraft draft, Func<string, string> change)
        {
            if (index < draft.Wanted.ComPorts.Count)
            {
                var port = draft.Wanted.ComPorts[index];
                port.Pipe = change(port.Pipe);
            }
        }

        form.Choices(
            [(false, "Not connected"), (true, "Named pipe")],
            pipe.Length != 0,
            (draft, isConnected) => Edit(draft, _ => isConnected ? @"\\.\pipe\" : ""));
        if (pipe.Length == 0)
        {
            return;
        }

        var (computer, name) = PipeParts(pipe);
        form.Text("Name of the pipe:", name, (draft, value) =>
            Edit(draft, pipe => $@"\\{PipeParts(pipe).Computer}\pipe\{value.Trim()}"));
        var isRemote = computer != ".";
        form.Toggle("The pipe is on another computer", isRemote, (draft, value) =>
            Edit(draft, pipe => $@"\\{(value ? "computer" : ".")}\pipe\{PipeParts(pipe).Name}"));
        if (isRemote)
        {
            form.Text("Computer:", computer, (draft, value) =>
                Edit(draft, pipe => $@"\\{value.Trim()}\pipe\{PipeParts(pipe).Name}"));
        }
    }
}
