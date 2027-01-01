//! Firmware, security, memory, processors, serial ports, and what can be added.

use hvmanager_core::{
    ControllerKind, DiskDriveKind, Edit, MAX_FIBRE_CHANNEL_ADAPTERS, MAX_LEGACY_NETWORK_ADAPTERS, MAX_NETWORK_ADAPTERS,
    MAX_SCSI_CONTROLLERS, SettingsPage, VmSettings,
};
use rustolonia::Result;

use super::{VmForm, begin, go, small, why_not};
use crate::dialogs::form::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NewHardware {
    ScsiController,
    NetworkAdapter,
    LegacyNetworkAdapter,
    FibreChannelAdapter,
}

impl NewHardware {
    const ALL: [(Self, &'static str); 4] = [
        (Self::ScsiController, "SCSI controller"),
        (Self::NetworkAdapter, "Network adapter"),
        (Self::LegacyNetworkAdapter, "Legacy network adapter"),
        (Self::FibreChannelAdapter, "Fibre Channel adapter"),
    ];

    /// Why another one cannot be added.
    fn problem(self, settings: &VmSettings) -> Option<String> {
        let adapters = |is_legacy: bool| {
            let adapters = settings.network_adapters.iter();
            adapters.filter(|adapter| adapter.is_legacy == is_legacy).count()
        };
        let (count, most, edit) = match self {
            Self::ScsiController => (
                settings.controllers_of(ControllerKind::Scsi),
                MAX_SCSI_CONTROLLERS,
                Edit::Hardware,
            ),
            Self::NetworkAdapter => (adapters(false), MAX_NETWORK_ADAPTERS, Edit::NetworkAdapter),
            Self::LegacyNetworkAdapter => (adapters(true), MAX_LEGACY_NETWORK_ADAPTERS, Edit::Hardware),
            Self::FibreChannelAdapter => (
                settings.fibre_channel_adapters.len(),
                MAX_FIBRE_CHANNEL_ADAPTERS,
                Edit::Hardware,
            ),
        };
        why_not(settings, edit)
            .or_else(|| (count >= most).then(|| format!("A virtual machine has {most} of these at most.")))
    }
}

pub(super) fn add_hardware(form: &VmForm) -> Result<()> {
    form.title("Add Hardware")?;
    form.note("Hard drives and DVD drives are added on the page of the controller that they attach to.")?;
    let (settings, current) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.new_hardware)
    };
    let options: Vec<(NewHardware, &str)> = NewHardware::ALL
        .into_iter()
        .filter(|(kind, _)| settings.generation == 1 || *kind != NewHardware::LegacyNetworkAdapter)
        .collect();
    form.choices(&options, &current, |draft, value| draft.new_hardware = value)?;
    match current {
        NewHardware::NetworkAdapter if settings.generation == 1 => {
            form.note("Guests without integration services do not see this adapter: they need a legacy one.")?;
        }
        NewHardware::LegacyNetworkAdapter => {
            form.note("Slower, but it works without integration services, and the virtual machine can start from the network with it.")?;
        }
        NewHardware::FibreChannelAdapter => {
            form.note("Gives the guest its own access to a Fibre Channel storage network, through a virtual SAN.")?;
        }
        NewHardware::ScsiController | NewHardware::NetworkAdapter => {}
    }
    let problem = current.problem(&settings);
    if let Some(problem) = &problem {
        form.warning(problem)?;
    }
    form.set_editable(problem.is_none());
    form.buttons(vec![(
        "Add",
        Box::new(move |form| {
            let page = {
                let settings = &mut form.draft_mut().wanted;
                match current {
                    NewHardware::ScsiController => SettingsPage::Controller(settings.add_scsi_controller()),
                    NewHardware::NetworkAdapter => SettingsPage::Network(settings.add_network_adapter(false)),
                    NewHardware::LegacyNetworkAdapter => SettingsPage::Network(settings.add_network_adapter(true)),
                    NewHardware::FibreChannelAdapter => {
                        SettingsPage::FibreChannel(settings.add_fibre_channel_adapter())
                    }
                }
            };
            go(form, page);
        }),
    )])
}

/// Buttons that move the item `index` of a list of `count`.
fn move_buttons(
    index: usize,
    count: usize,
    swap: fn(&mut super::VmDraft, usize, usize),
) -> Vec<Command<'static, super::VmDraft>> {
    let mut buttons: Vec<Command<'static, super::VmDraft>> = Vec::new();
    if index > 0 {
        buttons.push((
            "Move Up",
            Box::new(move |form| form.change(|draft| swap(draft, index, index - 1))),
        ));
    }
    if index + 1 < count {
        buttons.push((
            "Move Down",
            Box::new(move |form| form.change(|draft| swap(draft, index, index + 1))),
        ));
    }
    buttons
}

pub(super) fn bios(form: &VmForm) -> Result<()> {
    begin(form, "BIOS", Edit::Bios)?;
    let settings = form.draft().wanted.clone();
    form.check("Num Lock is on at startup", settings.has_num_lock, |draft, value| {
        draft.wanted.has_num_lock = value;
    })?;
    form.heading("Startup order")?;
    form.note("The devices are tried from the first to the last.")?;
    let count = settings.bios_boot_order.len();
    for (index, device) in settings.bios_boot_order.iter().enumerate() {
        form.item(
            &format!("{}. {}", index + 1, device.label()),
            move_buttons(index, count, |draft, from, to| {
                draft.wanted.bios_boot_order.swap(from, to)
            }),
        )?;
    }
    form.note("Only a legacy network adapter can start the virtual machine from the network.")
}

pub(super) fn firmware(form: &VmForm) -> Result<()> {
    begin(form, "Firmware", Edit::BootOrder)?;
    let (settings, has_other_devices, selected) = {
        let draft = form.draft();
        let has_other_devices = draft.wanted.has_other_devices(&draft.saved);
        (draft.wanted.clone(), has_other_devices, draft.boot_entry)
    };
    form.heading("Boot order")?;
    form.note("The entries are tried from the first to the last.")?;
    if settings.boot_order.is_empty() {
        form.note("There is no boot entry.")?;
        return Ok(());
    }
    if has_other_devices {
        form.warning("Devices were added, moved or removed. Apply this to change the boot order.")?;
        form.set_editable(false);
    }
    let count = settings.boot_order.len();
    for (index, entry) in settings.boot_order.iter().enumerate() {
        let value = settings.boot_value(entry);
        let mut buttons = move_buttons(index, count, |draft, from, to| {
            draft.wanted.boot_order.swap(from, to);
            draft.boot_entry = to;
        });
        buttons.push((
            "Details",
            Box::new(move |form| form.change(|draft| draft.boot_entry = index)),
        ));
        form.item(&format!("{}. {} — {value}", index + 1, entry.kind.label()), buttons)?;
    }
    let Some(entry) = settings.boot_order.get(selected) else {
        return Ok(());
    };
    form.heading("Details")?;
    form.fact("Entry:", &format!("{}. {}", selected + 1, entry.kind.label()))?;
    form.fact("Description:", &entry.description)?;
    form.fact("Value:", &settings.boot_value(entry))?;
    form.fact("Firmware path:", &entry.firmware_path)
}

pub(super) fn security(form: &VmForm) -> Result<()> {
    begin(form, "Security", Edit::Security)?;
    let (settings, host) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.host.clone())
    };
    let security = &settings.security;
    let is_editable = form.is_editable();
    let can_unshield = is_editable && !security.is_shielded;
    if settings.generation == 2 {
        form.heading("Secure Boot")?;
        form.note("The virtual machine only starts code that a trusted publisher signed.")?;
        form.set_editable(can_unshield);
        form.toggle("Enable Secure Boot", security.has_secure_boot, |draft, value| {
            draft.wanted.security.has_secure_boot = value;
        })?;
        form.set_editable(is_editable && security.has_secure_boot);
        let templates = host.secure_boot_templates;
        let mut names: Vec<String> = templates.iter().map(|template| template.name.clone()).collect();
        let is_current = |id: &str| id.eq_ignore_ascii_case(&security.secure_boot_template);
        let mut selected = templates.iter().position(|template| is_current(&template.id));
        if selected.is_none() && !security.secure_boot_template.is_empty() {
            names.push(format!("Unknown ({})", security.secure_boot_template));
            selected = Some(templates.len());
        }
        form.select("Template:", &names, selected, move |form, index| {
            if let Some(template) = templates.get(index) {
                form.draft_mut()
                    .wanted
                    .security
                    .secure_boot_template
                    .clone_from(&template.id);
            }
        })?;
        form.set_editable(is_editable);
    }
    if !settings.supports_encryption() {
        return Ok(());
    }
    form.heading("Encryption")?;
    if host.makes_keys == Some(false) {
        form.note("This server takes its keys from a Host Guardian Service: only that service can protect a virtual machine that has no key yet.")?;
    }
    if settings.generation == 2 {
        form.set_editable(can_unshield);
        form.toggle(
            "Enable the Trusted Platform Module (TPM)",
            security.has_tpm,
            |draft, value| {
                let security = &mut draft.wanted.security;
                security.has_tpm = value;
                // The TPM holds the key of the state.
                security.encrypts_state &= value;
            },
        )?;
        form.note("The guest can encrypt its disks with it, with BitLocker for instance.")?;
        form.set_editable(can_unshield && security.has_tpm);
    } else {
        key_storage(form, &settings)?;
        let has_key_storage = has_key_storage(&settings);
        form.set_editable(is_editable && has_key_storage);
    }
    form.toggle(
        "Encrypt the saved state and the traffic of live migrations",
        security.encrypts_state,
        |draft, value| draft.wanted.security.encrypts_state = value,
    )?;
    if settings.generation == 2 {
        form.heading("Shielding")?;
        form.set_editable(is_editable);
        form.toggle("Enable shielding", security.is_shielded, |draft, value| {
            let security = &mut draft.wanted.security;
            security.is_shielded = value;
            if value {
                security.has_secure_boot = true;
                security.has_tpm = true;
                security.encrypts_state = true;
            }
        })?;
        form.note("Keeps the administrators of the server out: no console, no COM port, no change of the devices that would show what the guest does. It needs Secure Boot, the TPM and the encryption.")?;
    }
    form.warning("The keys belong to this server. To run the virtual machine on another one, or after this one is installed again, export the certificates of its guardian too.")
}

fn has_key_storage(settings: &VmSettings) -> bool {
    settings
        .drives
        .iter()
        .any(|drive| drive.kind == DiskDriveKind::KeyStorage)
}

/// The drive that stands for a TPM in the first generation.
fn key_storage(form: &VmForm, settings: &VmSettings) -> Result<()> {
    form.note("Without a TPM, a small drive can hold the key with which the guest encrypts its disks.")?;
    if let Some(drive) = settings
        .drives
        .iter()
        .find(|drive| drive.kind == DiskDriveKind::KeyStorage)
    {
        let id = drive.id.clone();
        let place = format!(
            "{}, location {}",
            settings.controller_name(&drive.controller),
            drive.location
        );
        return form.item(
            &format!("Key storage drive on the {place}"),
            vec![(
                "Remove",
                Box::new(move |form| {
                    form.change(|draft| {
                        draft.wanted.remove_device(&id);
                        draft.wanted.security.encrypts_state = false;
                    });
                }),
            )],
        );
    }
    let free = settings
        .controllers
        .iter()
        .find(|controller| {
            controller.kind == ControllerKind::Ide && !settings.free_locations(controller, "").is_empty()
        })
        .map(|controller| controller.id.clone());
    let Some(controller) = free else {
        return form.warning("The key storage drive needs a free location on an IDE controller.");
    };
    form.buttons(vec![(
        "Add Key Storage Drive",
        Box::new(move |form| {
            form.change(|draft| {
                draft.wanted.add_drive(&controller, DiskDriveKind::KeyStorage);
            });
        }),
    )])
}

pub(super) fn memory(form: &VmForm) -> Result<()> {
    let (settings, host) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.host.clone())
    };
    let memory = &settings.memory;
    let sizes = host.memory_range_mb.0..=host.memory_range_mb.1;
    begin(
        form,
        "Memory",
        if memory.is_dynamic {
            Edit::MemoryMode
        } else {
            Edit::StaticMemory
        },
    )?;
    form.number(
        "Memory at startup (MB):",
        memory.startup_mb,
        sizes.clone(),
        |draft, value| {
            draft.wanted.memory.startup_mb = value;
        },
    )?;
    form.heading("Dynamic memory")?;
    form.set_editable(settings.allows(Edit::MemoryMode));
    form.toggle("Enable dynamic memory", memory.is_dynamic, |draft, value| {
        let memory = &mut draft.wanted.memory;
        memory.is_dynamic = value;
        memory.minimum_mb = memory.minimum_mb.min(memory.startup_mb);
        memory.maximum_mb = memory.maximum_mb.max(memory.startup_mb);
    })?;
    form.note("The virtual machine gets more or less memory as its guest needs it, between these sizes.")?;
    form.set_editable(settings.allows(Edit::MemoryTuning) && memory.is_dynamic);
    form.number("Minimum (MB):", memory.minimum_mb, sizes.clone(), |draft, value| {
        draft.wanted.memory.minimum_mb = value;
    })?;
    form.number("Maximum (MB):", memory.maximum_mb, sizes, |draft, value| {
        draft.wanted.memory.maximum_mb = value;
    })?;
    form.number(
        "Buffer (%): memory to keep free for the guest, on top of what it uses",
        u64::from(memory.buffer_percent),
        5..=u64::from(host.max_buffer_percent.max(5)),
        |draft, value| draft.wanted.memory.buffer_percent = small(value),
    )?;
    form.heading("Memory weight")?;
    form.set_editable(settings.allows(Edit::MemoryTuning));
    form.number(
        "Weight, from 0 (low) to 10000 (high):",
        u64::from(memory.weight),
        0..=10_000,
        |draft, value| draft.wanted.memory.weight = small(value),
    )?;
    form.note("When the server runs out of memory, the virtual machines with a higher weight get theirs first. Those with a low one may not start.")?;
    if !memory.is_dynamic && settings.numa_topology().0 > 1 {
        form.note("The memory is spread over several virtual NUMA nodes: see the NUMA page of the processor.")?;
    }
    Ok(())
}

pub(super) fn processor(form: &VmForm) -> Result<()> {
    begin(form, "Processor", Edit::Processor)?;
    let (settings, host_count) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.host.logical_processors)
    };
    let processor = &settings.processor;
    let count = form.number(
        "Virtual processors:",
        u64::from(processor.count),
        1..=u64::from(host_count.max(processor.count).max(1)),
        |draft, value| draft.wanted.processor.count = small(value),
    )?;
    form.fact("Logical processors of the server:", &host_count.to_string())?;
    form.heading("Resource control")?;
    form.set_editable(settings.allows(Edit::ProcessorShare));
    let reserve = form.number(
        "Reserve (% of its processors):",
        u64::from(processor.reserve_percent),
        0..=100,
        |draft, value| draft.wanted.processor.reserve_percent = small(value),
    )?;
    let reserve_total = form.live_fact("of the whole server:", "")?;
    let limit = form.number(
        "Limit (% of its processors):",
        u64::from(processor.limit_percent),
        0..=100,
        |draft, value| draft.wanted.processor.limit_percent = small(value),
    )?;
    let limit_total = form.live_fact("of the whole server:", "")?;
    form.number(
        "Relative weight, from 1 to 10000:",
        u64::from(processor.weight),
        1..=10_000,
        |draft, value| draft.wanted.processor.weight = small(value),
    )?;
    form.note("The reserve is always available to the virtual machine, and the limit is the most it gets. When several virtual machines compete, one with twice the weight gets twice the time.")?;

    let update = {
        let form = form.clone();
        move || -> Result<()> {
            let processor = form.draft().wanted.processor.clone();
            let share = |percent: u32| {
                let of_host = u64::from(percent) * u64::from(processor.count) / u64::from(host_count.max(1));
                format!("{of_host} %")
            };
            reserve_total.set_text(share(processor.reserve_percent))?;
            limit_total.set_text(share(processor.limit_percent))
        }
    };
    update()?;
    for input in [&count, &reserve, &limit] {
        let update = update.clone();
        input.on_value_changed(form.scope(), move |_| {
            let _ = update();
        })?;
    }
    Ok(())
}

pub(super) fn processor_compatibility(form: &VmForm) -> Result<()> {
    begin(form, "Processor Compatibility", Edit::Processor)?;
    let processor = form.draft().wanted.processor.clone();
    form.check(
        "Allow migration to a server with another version of the processor",
        processor.is_compatible,
        |draft, value| draft.wanted.processor.is_compatible = value,
    )?;
    form.note(
        "Hides the features that other processors of the same manufacturer do not have. Some programs run slower.",
    )?;
    form.check(
        "Limit what the guest sees of the processor, for an old operating system",
        processor.limits_cpuid,
        |draft, value| draft.wanted.processor.limits_cpuid = value,
    )?;
    form.check(
        "Let the guest run virtual machines itself",
        processor.exposes_virtualization,
        |draft, value| draft.wanted.processor.exposes_virtualization = value,
    )?;
    form.note("Nested virtualization needs static memory, and MAC address spoofing for the network of the inner virtual machines.")
}

pub(super) fn numa(form: &VmForm) -> Result<()> {
    begin(form, "NUMA", Edit::Processor)?;
    let settings = form.draft().wanted.clone();
    form.note("A virtual machine with many processors runs faster when its guest knows which memory is near each of them. Match the nodes to those of the server.")?;
    form.heading("Current topology")?;
    let processors = form.live_fact("Processors:", "")?;
    let nodes = form.live_fact("NUMA nodes:", "")?;
    let sockets = form.live_fact("Sockets:", "")?;
    if settings.memory.is_dynamic {
        form.note("With dynamic memory, the guest sees a single node.")?;
    }
    form.heading("Largest node")?;
    let numa = settings.numa;
    let by_processors = form.number(
        "Processors in a node:",
        u64::from(numa.max_processors_per_node),
        1..=u64::from(numa.max_processors_per_node.max(64)),
        |draft, value| draft.wanted.numa.max_processors_per_node = small(value),
    )?;
    let by_memory = form.number(
        "Memory in a node (MB):",
        numa.max_memory_mb_per_node,
        8..=numa.max_memory_mb_per_node.max(1 << 40),
        |draft, value| draft.wanted.numa.max_memory_mb_per_node = value,
    )?;
    form.heading("Largest socket")?;
    let by_nodes = form.number(
        "NUMA nodes on a socket:",
        u64::from(numa.max_nodes_per_socket),
        1..=u64::from(numa.max_nodes_per_socket.max(64)),
        |draft, value| draft.wanted.numa.max_nodes_per_socket = small(value),
    )?;
    form.number(
        "Hardware threads in a core, 0 for those of the server:",
        u64::from(numa.threads_per_core),
        0..=u64::from(numa.threads_per_core.max(2)),
        |draft, value| draft.wanted.numa.threads_per_core = small(value),
    )?;
    form.buttons(vec![(
        "Use the Topology of the Server",
        Box::new(|form| form.change(|draft| draft.wanted.numa = draft.host.numa)),
    )])?;

    let update = {
        let form = form.clone();
        move || -> Result<()> {
            let draft = form.draft();
            let (node_count, socket_count) = draft.wanted.numa_topology();
            processors.set_text(draft.wanted.processor.count.to_string())?;
            nodes.set_text(node_count.to_string())?;
            sockets.set_text(socket_count.to_string())
        }
    };
    update()?;
    for input in [&by_processors, &by_memory, &by_nodes] {
        let update = update.clone();
        input.on_value_changed(form.scope(), move |_| {
            let _ = update();
        })?;
    }
    Ok(())
}

/// The computer and the name of a pipe `\\computer\pipe\name`.
fn pipe_parts(pipe: &str) -> (String, String) {
    let rest = pipe.trim().strip_prefix(r"\\").unwrap_or(pipe.trim());
    let (computer, name) = rest.split_once('\\').unwrap_or((".", rest));
    let is_prefixed = name.get(..5).is_some_and(|start| start.eq_ignore_ascii_case(r"pipe\"));
    let name = if is_prefixed { &name[5..] } else { name };
    (computer.to_owned(), name.to_owned())
}

pub(super) fn com_port(form: &VmForm, index: usize) -> Result<()> {
    begin(form, &format!("COM {}", index + 1), Edit::ComPort)?;
    let pipe = form
        .draft()
        .wanted
        .com_ports
        .get(index)
        .map(|port| port.pipe.clone())
        .unwrap_or_default();
    form.note(
        "The serial port of the guest can be read and written through a named pipe, by a debugger for instance.",
    )?;
    form.choices(
        &[(false, "Not connected"), (true, "Named pipe")],
        &!pipe.is_empty(),
        move |draft, is_connected| {
            if let Some(port) = draft.wanted.com_ports.get_mut(index) {
                port.pipe = if is_connected {
                    r"\\.\pipe\".to_owned()
                } else {
                    String::new()
                };
            }
        },
    )?;
    if pipe.is_empty() {
        return Ok(());
    }
    let (computer, name) = pipe_parts(&pipe);
    form.text("Name of the pipe:", &name, move |draft, value| {
        if let Some(port) = draft.wanted.com_ports.get_mut(index) {
            let (computer, _) = pipe_parts(&port.pipe);
            port.pipe = format!(r"\\{computer}\pipe\{}", value.trim());
        }
    })?;
    let is_remote = computer != ".";
    form.toggle("The pipe is on another computer", is_remote, move |draft, value| {
        if let Some(port) = draft.wanted.com_ports.get_mut(index) {
            let (_, name) = pipe_parts(&port.pipe);
            port.pipe = format!(r"\\{}\pipe\{name}", if value { "computer" } else { "." });
        }
    })?;
    if is_remote {
        form.text("Computer:", &computer, move |draft, value| {
            if let Some(port) = draft.wanted.com_ports.get_mut(index) {
                let (_, name) = pipe_parts(&port.pipe);
                port.pipe = format!(r"\\{}\pipe\{name}", value.trim());
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipes_have_a_computer_and_a_name() {
        let parts = |computer: &str, name: &str| (computer.to_owned(), name.to_owned());
        assert_eq!(pipe_parts(r"\\.\pipe\debug"), parts(".", "debug"));
        assert_eq!(pipe_parts(r"\\host\PIPE\a\b"), parts("host", r"a\b"));
        assert_eq!(pipe_parts(r"\\.\pipe\"), parts(".", ""));
        assert_eq!(pipe_parts(r"\\\pipe\x"), parts("", "x"));
    }
}
