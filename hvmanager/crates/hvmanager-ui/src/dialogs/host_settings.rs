//! Settings of a Hyper-V host, and those of this application for its user.

use std::net::IpAddr;

use hvmanager_core::format::format_bytes;
use hvmanager_core::{
    AppPreferences, HostCertificate, HostMigrationNetwork, HostSettings, KeyboardMode, MOUSE_RELEASE_KEYS,
    ReplicationAuthEntry, ReplicationAuthentication,
};
use rustolonia::Result;

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::replication::certificate_choice;
use super::sections::{Section, SectionDialog, open_sections};
use crate::backend::Lane;
use crate::icons;
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    VirtualHardDisks,
    VirtualMachines,
    Gpus,
    Numa,
    LiveMigrations,
    StorageMigrations,
    EnhancedSessionPolicy,
    Replication,
    Keyboard,
    MouseRelease,
    EnhancedSession,
    ResetChecks,
}

struct HostDraft {
    /// As read from the host, to know what changed.
    saved: HostSettings,
    settings: HostSettings,
    preferences: AppPreferences,
    certificates: Vec<HostCertificate>,
}

/// Read the settings of a host and open their dialog.
pub fn open_host_settings_dialog(state: &AppState, server_key: String) {
    let key = server_key.clone();
    state.run(
        &server_key,
        Lane::Shared,
        "Reading the Hyper-V settings…",
        |client| {
            Box::pin(async move {
                let settings = client.host_settings().await?;
                let certificates = client.replication_certificates().await.unwrap_or_default();
                Ok((settings, certificates))
            })
        },
        move |state, result| {
            let shown = result
                .map_err(|err| err.to_string())
                .and_then(|(settings, certificates)| {
                    show(state, &key, settings, certificates).map_err(|err| err.to_string())
                });
            if let Err(err) = shown {
                state.report_error(err);
            }
        },
    );
}

fn show(state: &AppState, server_key: &str, settings: HostSettings, certificates: Vec<HostCertificate>) -> Result<()> {
    let draft = HostDraft {
        saved: settings.clone(),
        settings,
        preferences: state.preferences.borrow().clone(),
        certificates,
    };
    open_sections(
        state,
        server_key,
        SectionDialog {
            title: format!("Hyper-V Settings of {}", draft.settings.host_name),
            size: (900.0, 640.0),
            sections,
            render,
            problem,
            save,
            toolbar: None,
        },
        draft,
        Key::VirtualHardDisks,
    )?;
    Ok(())
}

fn save(form: &Form<HostDraft>, closes: bool) {
    {
        let draft = form.draft();
        let mut preferences = form.state.preferences.borrow_mut();
        // Only what this dialog edits: the rest may have changed since it opened.
        preferences.keyboard_mode = draft.preferences.keyboard_mode;
        preferences
            .vmconnect_release_key
            .clone_from(&draft.preferences.vmconnect_release_key);
        preferences.prefer_enhanced_session = draft.preferences.prefer_enhanced_session;
        // The dialog can only ask them again.
        if draft.preferences.hidden_questions.is_empty() {
            preferences.hidden_questions.clear();
        }
        if let Err(err) = preferences.save() {
            form.show_error(format!("Cannot save the user settings: {err}"));
            return;
        }
    }
    let settings = form.draft().settings.clone();
    if settings == form.draft().saved {
        if closes {
            form.close();
        } else {
            form.show_message("The settings are saved.");
        }
        return;
    }
    let reminder = firewall_reminder(&form.draft().saved, &settings);
    let done = reminder.unwrap_or_else(|| "The Hyper-V settings are saved.".to_owned());
    let state = form.state.clone();
    form.submit_then(
        Lane::Shared,
        "Saving the Hyper-V settings…",
        done.clone(),
        move |client| {
            Box::pin(async move {
                client.save_host_settings(&settings).await?;
                client.host_settings().await
            })
        },
        move |form, settings| {
            if closes {
                form.close();
                state.status_text.set(done);
            } else {
                form.change(|draft| {
                    draft.saved = settings.clone();
                    draft.settings = settings;
                });
            }
        },
    );
}

/// The firewall of the host is not changed: say which port it has to let in.
fn firewall_reminder(old: &HostSettings, new: &HostSettings) -> Option<String> {
    let ports = |settings: &HostSettings| {
        let replica = &settings.replication;
        let mut ports = Vec::new();
        if replica.recovery_server_enabled && replica.kerberos_http_enabled {
            ports.push(replica.http_port);
        }
        if replica.recovery_server_enabled && replica.cert_https_enabled {
            ports.push(replica.https_port);
        }
        ports
    };
    let before = ports(old);
    let opened: Vec<String> = ports(new)
        .into_iter()
        .filter(|port| !before.contains(port))
        .map(|port| port.to_string())
        .collect();
    (!opened.is_empty()).then(|| {
        format!(
            "Saved. Check that the firewall of the server lets in TCP port {}: Windows has a \"Hyper-V Replica\" listener rule for it, off by default.",
            opened.join(" and ")
        )
    })
}

fn problem(draft: &HostDraft) -> Option<(Key, String)> {
    let settings = &draft.settings;
    if settings.default_vhd_path.trim().is_empty() {
        return Some((Key::VirtualHardDisks, "Enter a folder.".to_owned()));
    }
    if settings.default_vm_path.trim().is_empty() {
        return Some((Key::VirtualMachines, "Enter a folder.".to_owned()));
    }
    if settings.live_migration_enabled && !settings.uses_any_migration_network && settings.migration_networks.is_empty()
    {
        return Some((
            Key::LiveMigrations,
            "Add a network for incoming live migrations, or accept any network.".to_owned(),
        ));
    }
    settings
        .replication
        .problem(&settings.replication_auth_entries)
        .map(|text| (Key::Replication, text.to_owned()))
}

const fn yes_no(value: bool, yes: &'static str, no: &'static str) -> &'static str {
    if value { yes } else { no }
}

fn sections(draft: &HostDraft) -> Vec<Section<Key>> {
    let settings = &draft.settings;
    let preferences = &draft.preferences;
    vec![
        Section::group("Server"),
        Section::new(Key::VirtualHardDisks, icons::DISK, "Virtual Hard Disks").summary(&settings.default_vhd_path),
        Section::new(Key::VirtualMachines, icons::VM, "Virtual Machines").summary(&settings.default_vm_path),
        Section::new(Key::Gpus, icons::CPU, "Physical GPUs").summary(format!("{} found", settings.physical_gpus.len())),
        Section::new(Key::Numa, icons::MEMORY, "NUMA Spanning").summary(yes_no(
            settings.numa_spanning_enabled,
            "Allowed",
            "Not allowed",
        )),
        Section::new(Key::LiveMigrations, icons::SWITCH, "Live Migrations").summary(
            if settings.live_migration_enabled {
                format!("{} at a time", settings.max_live_migrations)
            } else {
                "Off".to_owned()
            },
        ),
        Section::new(Key::StorageMigrations, icons::DISK, "Storage Migrations")
            .summary(format!("{} at a time", settings.max_storage_migrations)),
        Section::new(
            Key::EnhancedSessionPolicy,
            icons::CONNECT_CONSOLE,
            "Enhanced Session Mode Policy",
        )
        .summary(yes_no(settings.enhanced_session_mode_enabled, "Allowed", "Not allowed")),
        Section::new(Key::Replication, icons::SHIELD, "Replication").summary(yes_no(
            settings.replication.recovery_server_enabled,
            "Replica server",
            "Not a Replica server",
        )),
        Section::group("User"),
        Section::new(Key::Keyboard, icons::SETTINGS, "Keyboard").summary(preferences.keyboard_mode.label()),
        Section::new(Key::MouseRelease, icons::SETTINGS, "Mouse Release Key")
            .summary(&preferences.vmconnect_release_key),
        Section::new(Key::EnhancedSession, icons::CONNECT_CONSOLE, "Enhanced Session Mode").summary(yes_no(
            preferences.prefer_enhanced_session,
            "Used when available",
            "Not used",
        )),
        Section::new(Key::ResetChecks, icons::REFRESH, "Reset Check Boxes"),
    ]
}

fn render(form: &Form<HostDraft>, key: &Key) -> Result<()> {
    let settings = form.draft().settings.clone();
    match key {
        Key::VirtualHardDisks => {
            form.title("Virtual Hard Disks")?;
            form.note("Where new virtual hard disks are stored unless another folder is chosen.")?;
            form.path(
                "Folder:",
                &settings.default_vhd_path,
                PathKind::Folder,
                |draft, value| draft.settings.default_vhd_path = value,
            )
        }
        Key::VirtualMachines => {
            form.title("Virtual Machines")?;
            form.note("Where the configuration of new virtual machines is stored unless another folder is chosen.")?;
            form.path(
                "Folder:",
                &settings.default_vm_path,
                PathKind::Folder,
                |draft, value| draft.settings.default_vm_path = value,
            )
        }
        Key::Gpus => {
            form.title("Physical GPUs")?;
            form.note("Graphics processors of the server, and whether they can be shared between virtual machines.")?;
            if settings.physical_gpus.is_empty() {
                form.note("None was found.")?;
            }
            for gpu in &settings.physical_gpus {
                form.heading(&gpu.name)?;
                form.fact(
                    "Partitions:",
                    &if gpu.partitionable {
                        format!("Up to {}", gpu.max_partitions)
                    } else {
                        "Cannot be partitioned".to_owned()
                    },
                )?;
                form.fact("Memory:", &format_bytes(gpu.available_vram_mb * 1024 * 1024))?;
                form.fact("Device:", &gpu.device_path)?;
            }
            Ok(())
        }
        Key::Numa => {
            form.title("NUMA Spanning")?;
            form.note("Lets a virtual machine use memory of several NUMA nodes. More virtual machines can run at once, some of them slower.")?;
            form.toggle(
                "Allow virtual machines to span NUMA nodes",
                settings.numa_spanning_enabled,
                |draft, value| draft.settings.numa_spanning_enabled = value,
            )?;
            form.note("A change applies once the Virtual Machine Management service restarts.")
        }
        Key::LiveMigrations => live_migrations(form, &settings),
        Key::StorageMigrations => {
            form.title("Storage Migrations")?;
            form.number(
                "Storage migrations at the same time:",
                u64::from(settings.max_storage_migrations),
                1..=100,
                |draft, value| draft.settings.max_storage_migrations = u32::try_from(value).unwrap_or(1),
            )?;
            Ok(())
        }
        Key::EnhancedSessionPolicy => {
            form.title("Enhanced Session Mode Policy")?;
            form.note("An enhanced session signs in to the guest with Remote Desktop: it has audio, the clipboard and local drives.")?;
            form.toggle(
                "Allow enhanced session mode on this server",
                settings.enhanced_session_mode_enabled,
                |draft, value| draft.settings.enhanced_session_mode_enabled = value,
            )
        }
        Key::Replication => replication(form, &settings),
        Key::Keyboard => {
            form.title("Keyboard")?;
            form.note("Where Windows key combinations such as Alt+Tab go while a virtual machine has the focus.")?;
            let current = form.draft().preferences.keyboard_mode;
            let options = KeyboardMode::ALL.map(|mode| (mode, mode.label()));
            form.choices(&options, &current, |draft, value| {
                draft.preferences.keyboard_mode = value
            })
        }
        Key::MouseRelease => {
            form.title("Mouse Release Key")?;
            form.note(
                "Keys that give the mouse back when a virtual machine without integration services captured it.",
            )?;
            let current = form.draft().preferences.vmconnect_release_key.clone();
            let options: Vec<String> = MOUSE_RELEASE_KEYS.map(str::to_owned).into();
            let selected = options.iter().position(|key| *key == current);
            form.select("Release key:", &options, selected, |form, index| {
                if let Some(key) = MOUSE_RELEASE_KEYS.get(index) {
                    (*key).clone_into(&mut form.draft_mut().preferences.vmconnect_release_key);
                }
            })?;
            Ok(())
        }
        Key::EnhancedSession => {
            form.title("Enhanced Session Mode")?;
            let current = form.draft().preferences.prefer_enhanced_session;
            form.toggle(
                "Use an enhanced session when the guest offers it",
                current,
                |draft, value| draft.preferences.prefer_enhanced_session = value,
            )
        }
        Key::ResetChecks => {
            form.title("Reset Check Boxes")?;
            form.note("Asks again the questions that were hidden with \"Do not ask again\".")?;
            let is_asking = form.draft().preferences.hidden_questions.is_empty();
            if is_asking {
                form.note("Every question is asked now.")
            } else {
                form.buttons(vec![(
                    "Reset",
                    Box::new(|form| form.change(|draft| draft.preferences.hidden_questions.clear())),
                )])
            }
        }
    }
}

fn live_migrations(form: &Form<HostDraft>, settings: &HostSettings) -> Result<()> {
    form.title("Live Migrations")?;
    form.toggle(
        "Allow live migrations from and to this server",
        settings.live_migration_enabled,
        |draft, value| {
            let settings = &mut draft.settings;
            settings.live_migration_enabled = value;
            if value && settings.migration_networks.is_empty() {
                settings.uses_any_migration_network = true;
            }
        },
    )?;
    if !settings.live_migration_enabled {
        return Ok(());
    }
    form.number(
        "Live migrations at the same time:",
        u64::from(settings.max_live_migrations),
        1..=100,
        |draft, value| draft.settings.max_live_migrations = u32::try_from(value).unwrap_or(1),
    )?;

    form.heading("Authentication")?;
    form.choices(
        &[
            (
                0,
                "CredSSP: a move can be started only by a user signed in to the source server",
            ),
            (
                1,
                "Kerberos: moves can be started remotely, with constrained delegation set up in the domain",
            ),
        ],
        &settings.live_migration_auth_type,
        |draft, value| draft.settings.live_migration_auth_type = value,
    )?;

    form.heading("Performance")?;
    let transport = match (settings.live_migration_compression, settings.live_migration_smb) {
        (_, true) => 2,
        (true, false) => 1,
        (false, false) => 0,
    };
    form.choices(
        &[
            (0, "TCP/IP: the memory is copied as it is"),
            (
                1,
                "Compression: the memory is compressed first, which uses the processor",
            ),
            (
                2,
                "SMB: the memory is copied over SMB, with RDMA when the network has it",
            ),
        ],
        &transport,
        |draft, value| {
            draft.settings.live_migration_compression = value == 1;
            draft.settings.live_migration_smb = value == 2;
        },
    )?;

    form.heading("Incoming live migrations")?;
    form.choices(
        &[
            (true, "Use any available network"),
            (false, "Use these networks, in this order"),
        ],
        &settings.uses_any_migration_network,
        |draft, value| draft.settings.uses_any_migration_network = value,
    )?;
    if settings.uses_any_migration_network {
        return Ok(());
    }
    for (index, network) in settings.migration_networks.iter().enumerate() {
        form.item(
            &format!("{}/{}", network.subnet_number, network.prefix_length),
            vec![
                (
                    "▲",
                    Box::new(move |form| move_network(form, index, index.checked_sub(1))),
                ),
                (
                    "▼",
                    Box::new(move |form| move_network(form, index, index.checked_add(1))),
                ),
                ("Edit…", Box::new(move |form| edit_network(form, Some(index)))),
                (
                    "Remove",
                    Box::new(move |form| {
                        form.change(|draft| {
                            draft.settings.migration_networks.remove(index);
                        });
                    }),
                ),
            ],
        )?;
    }
    form.buttons(vec![("Add…", Box::new(|form| edit_network(form, None)))])
}

fn move_network(form: &Form<HostDraft>, from: usize, to: Option<usize>) {
    form.change(|draft| {
        let networks = &mut draft.settings.migration_networks;
        if let Some(to) = to.filter(|to| *to < networks.len()) {
            networks.swap(from, to);
            number_networks(networks);
        }
    });
}

/// The metric is the order of preference.
fn number_networks(networks: &mut [HostMigrationNetwork]) {
    for (network, metric) in networks.iter_mut().zip(1..) {
        network.metric = metric;
    }
}

struct NetworkDraft {
    /// Of the settings dialog, that gets the network.
    owner: Form<HostDraft>,
    index: Option<usize>,
    text: String,
}

fn edit_network(owner: &Form<HostDraft>, index: Option<usize>) {
    let text = index
        .and_then(|index| {
            let draft = owner.draft();
            let network = draft.settings.migration_networks.get(index)?;
            Some(format!("{}/{}", network.subnet_number, network.prefix_length))
        })
        .unwrap_or_default();
    let opened = open_dialog(
        &owner.state,
        &owner.server_key,
        Dialog {
            title: "Live Migration Network".to_owned(),
            size: (460.0, 240.0),
            accept: "OK",
            is_danger: false,
            finishes_early: false,
            pages: vec![
                Page::new("Network", |form: &Form<NetworkDraft>| {
                    form.note(
                        "An IPv4 or IPv6 address of this server, or a network with its prefix length: 10.0.10.0/24.",
                    )?;
                    let text = form.draft().text.clone();
                    form.text("Address:", &text, |draft, value| draft.text = value)?;
                    Ok(())
                })
                .checked(|draft| {
                    let network = match parse_network(&draft.text) {
                        Ok(network) => network,
                        Err(problem) => return Some(problem.to_owned()),
                    };
                    let settings = &draft.owner.draft().settings;
                    settings
                        .migration_networks
                        .iter()
                        .enumerate()
                        .any(|(index, other)| {
                            Some(index) != draft.index
                                && (&other.subnet_number, other.prefix_length) == (&network.0, network.1)
                        })
                        .then(|| "This network is in the list already.".to_owned())
                }),
            ],
            submit: |form| {
                {
                    let draft = form.draft();
                    if let Ok((subnet_number, prefix_length)) = parse_network(&draft.text) {
                        draft.owner.change(|host| {
                            let networks = &mut host.settings.migration_networks;
                            match draft.index.and_then(|index| networks.get_mut(index)) {
                                Some(network) => {
                                    network.subnet_number = subnet_number;
                                    network.prefix_length = prefix_length;
                                }
                                None => {
                                    networks.push(HostMigrationNetwork {
                                        subnet_number,
                                        prefix_length,
                                        ..Default::default()
                                    });
                                    number_networks(networks);
                                }
                            }
                        });
                    }
                }
                form.close();
            },
        },
        NetworkDraft {
            owner: owner.clone(),
            index,
            text,
        },
    );
    if let Err(err) = opened {
        owner.show_error(err.to_string());
    }
}

/// An address, or a network in CIDR notation. An address alone is a network of one.
fn parse_network(text: &str) -> std::result::Result<(String, u8), &'static str> {
    let text = text.trim();
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
        None => (text, None),
    };
    let address: IpAddr = address.parse().map_err(|_| "This is not an IP address.")?;
    let longest = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= longest)
            .ok_or("The prefix length is not valid.")?,
        None => longest,
    };
    let is_link_local = match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    };
    if address.is_loopback() || address.is_multicast() || is_link_local {
        return Err("Hyper-V does not accept loopback, link-local and multicast addresses.");
    }
    Ok((address.to_string(), prefix))
}

fn replication(form: &Form<HostDraft>, settings: &HostSettings) -> Result<()> {
    let replica = &settings.replication;
    form.title("Replication")?;
    if replica.setting_path.is_empty() {
        return form.warning("The replication settings of this server cannot be read.");
    }
    if let Some(broker) = &settings.replica_broker {
        form.note(&format!(
            "This server is a node of a failover cluster. Its Hyper-V Replica Broker, {broker}, gives these settings to \
             all the nodes, and other servers replicate to {broker}, not to this node. For certificates, every node needs \
             one issued to its own name and one issued to the name of the broker."
        ))?;
    }
    form.toggle(
        "Use this computer as a Replica server",
        replica.recovery_server_enabled,
        |draft, value| draft.settings.replication.recovery_server_enabled = value,
    )?;
    if !replica.recovery_server_enabled {
        return Ok(());
    }

    form.heading("Authentication and ports")?;
    form.toggle(
        "Kerberos, over HTTP: the data is not encrypted",
        replica.kerberos_http_enabled,
        |draft, value| {
            let replica = &mut draft.settings.replication;
            replica.kerberos_http_enabled = value;
            if replica.http_port == 0 {
                replica.http_port = ReplicationAuthentication::Kerberos.default_port();
            }
        },
    )?;
    if replica.kerberos_http_enabled {
        form.number("HTTP port:", u64::from(replica.http_port), 1..=65535, |draft, value| {
            draft.settings.replication.http_port = u16::try_from(value).unwrap_or(u16::MAX);
        })?;
    }
    form.toggle(
        "Certificates, over HTTPS: the data is encrypted",
        replica.cert_https_enabled,
        |draft, value| {
            let replica = &mut draft.settings.replication;
            replica.cert_https_enabled = value;
            if replica.https_port == 0 {
                replica.https_port = ReplicationAuthentication::Certificate.default_port();
            }
        },
    )?;
    if replica.cert_https_enabled {
        form.number(
            "HTTPS port:",
            u64::from(replica.https_port),
            1..=65535,
            |draft, value| draft.settings.replication.https_port = u16::try_from(value).unwrap_or(u16::MAX),
        )?;
        let certificates = form.draft().certificates.clone();
        certificate_choice(form, &certificates, &replica.cert_thumbprint, |draft, thumbprint| {
            draft.settings.replication.cert_thumbprint = thumbprint;
        })?;
    }

    form.heading("Servers that may replicate to this one")?;
    form.choices(
        &[(true, "Any server that authenticates"), (false, "Only these servers")],
        &replica.allow_any_authenticated_server,
        |draft, value| draft.settings.replication.allow_any_authenticated_server = value,
    )?;
    if replica.allow_any_authenticated_server {
        return form.path(
            "Folder for the replicas:",
            &replica.default_storage_location,
            PathKind::Folder,
            |draft, value| draft.settings.replication.default_storage_location = value,
        );
    }
    for (index, entry) in settings.replication_auth_entries.iter().enumerate() {
        form.item(
            &format!(
                "{} — {} (trust group {})",
                entry.allowed_primary_server, entry.storage_location, entry.trust_group
            ),
            vec![
                ("Edit…", Box::new(move |form| edit_entry(form, Some(index)))),
                (
                    "Remove",
                    Box::new(move |form| {
                        form.change(|draft| {
                            draft.settings.replication_auth_entries.remove(index);
                        });
                    }),
                ),
            ],
        )?;
    }
    form.buttons(vec![("Add…", Box::new(|form| edit_entry(form, None)))])
}

struct EntryDraft {
    owner: Form<HostDraft>,
    index: Option<usize>,
    entry: ReplicationAuthEntry,
}

fn entry_problem(draft: &EntryDraft) -> Option<String> {
    let entry = &draft.entry;
    let server = entry.allowed_primary_server.trim();
    if server.is_empty() {
        return Some("Enter the name of the primary server.".to_owned());
    }
    if !server.contains('.') {
        return Some("Enter the full name of the server, with its domain.".to_owned());
    }
    if entry.storage_location.trim().is_empty() {
        return Some("Enter the folder for its replicas.".to_owned());
    }
    if entry.trust_group.trim().is_empty() {
        return Some("Enter a trust group.".to_owned());
    }
    let settings = &draft.owner.draft().settings;
    settings
        .replication_auth_entries
        .iter()
        .enumerate()
        .any(|(index, other)| Some(index) != draft.index && other.allowed_primary_server.eq_ignore_ascii_case(server))
        .then(|| "This server is in the list already.".to_owned())
}

fn edit_entry(owner: &Form<HostDraft>, index: Option<usize>) {
    let entry = index
        .and_then(|index| owner.draft().settings.replication_auth_entries.get(index).cloned())
        .unwrap_or_else(|| ReplicationAuthEntry {
            storage_location: owner.draft().settings.replication.default_storage_location.clone(),
            ..Default::default()
        });
    let opened = open_dialog(
        &owner.state,
        &owner.server_key,
        Dialog {
            title: "Primary Server".to_owned(),
            size: (520.0, 380.0),
            accept: "OK",
            is_danger: false,
            finishes_early: false,
            pages: vec![
                Page::new("Server", |form: &Form<EntryDraft>| {
                    let entry = form.draft().entry.clone();
                    form.text(
                        "Primary server (*.example.com stands for a whole domain):",
                        &entry.allowed_primary_server,
                        |draft, value| draft.entry.allowed_primary_server = value,
                    )?;
                    form.path(
                        "Folder for its replicas:",
                        &entry.storage_location,
                        PathKind::Folder,
                        |draft, value| draft.entry.storage_location = value,
                    )?;
                    form.text("Trust group:", &entry.trust_group, |draft, value| {
                        draft.entry.trust_group = value;
                    })?;
                    form.note("Give the same trust group to the servers between which a virtual machine may move, such as the nodes of a cluster.")
                })
                .checked(entry_problem),
            ],
            submit: |form| {
                {
                    let draft = form.draft();
                    let mut entry = draft.entry.clone();
                    for text in [
                        &mut entry.allowed_primary_server,
                        &mut entry.storage_location,
                        &mut entry.trust_group,
                    ] {
                        *text = text.trim().to_owned();
                    }
                    draft.owner.change(|host| {
                        let entries = &mut host.settings.replication_auth_entries;
                        match draft.index.and_then(|index| entries.get_mut(index)) {
                            Some(old) => *old = entry,
                            None => entries.push(entry),
                        }
                    });
                }
                form.close();
            },
        },
        EntryDraft {
            owner: owner.clone(),
            index,
            entry,
        },
    );
    if let Err(err) = opened {
        owner.show_error(err.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_are_addresses_or_cidr() {
        assert_eq!(parse_network(" 10.0.10.0/24 "), Ok(("10.0.10.0".to_owned(), 24)));
        assert_eq!(parse_network("10.0.10.5"), Ok(("10.0.10.5".to_owned(), 32)));
        assert_eq!(parse_network("2001:db8::/64"), Ok(("2001:db8::".to_owned(), 64)));
        for wrong in [
            "",
            "host",
            "10.0.0.0/33",
            "10.0.0.0/x",
            "127.0.0.1",
            "169.254.1.1",
            "fe80::1",
        ] {
            assert!(parse_network(wrong).is_err(), "{wrong}");
        }
    }
}
