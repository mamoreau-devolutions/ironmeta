//! Opt-in test of the settings of virtual machines, on disposable ones of the local host (`HVMANAGER_LIVE_CRUD=1`).

use hvmanager_core::{
    AutoStartAction, AutoStopAction, CheckpointPolicy, ControllerKind, DiskDriveKind, DriveMedia, HyperVClient,
    MachineAction, NewVmDiskOption, NewVmSpec, PortMirroring, ServerConnectionConfig, VmSettings,
};

const SETTINGS_VM: &str = "hvmanager-e2e-settings-vm";

/// The settings without what only the host chooses, to compare what was asked with what it has.
fn comparable(settings: &VmSettings) -> VmSettings {
    let mut settings = settings.clone();
    // The host gives its controllers in an order of its own: tell them by what is on them.
    let place = |settings: &VmSettings, id: &str| {
        let drives = settings.drives_of(id).into_iter();
        let locations: Vec<u32> = drives.map(|drive| drive.location).collect();
        format!("{locations:?}")
    };
    let places: Vec<String> = settings
        .drives
        .iter()
        .map(|drive| place(&settings, &drive.controller))
        .collect();
    for (drive, place) in settings.drives.iter_mut().zip(places) {
        drive.controller = place;
        drive.id.clear();
        drive.path.clear();
        drive.media_path.clear();
    }
    settings
        .drives
        .sort_by_key(|drive| (drive.controller.clone(), drive.location));
    for controller in &mut settings.controllers {
        controller.id.clear();
        controller.path.clear();
    }
    for adapter in &mut settings.network_adapters {
        adapter.id.clear();
        adapter.path.clear();
        adapter.connection_path.clear();
        if !adapter.has_static_mac {
            adapter.mac_address.clear();
        }
    }
    settings
        .network_adapters
        .sort_by_key(|adapter| (adapter.is_legacy, adapter.vlan_id));
    settings.controllers.sort_by_key(|controller| controller.kind as u8);
    settings.boot_order.clear();
    settings
}

/// Save the settings, and check that the host has them.
async fn save_and_check(client: &mut HyperVClient, mut saved: VmSettings, mut wanted: VmSettings) -> VmSettings {
    client
        .save_vm_settings(&mut saved, &mut wanted)
        .await
        .expect("save_vm_settings");
    assert_eq!(comparable(&saved), comparable(&wanted));
    let (read, host) = client.vm_settings(&wanted.vm_id, None).await.expect("vm_settings");
    assert_eq!(comparable(&read), comparable(&wanted));
    assert_eq!(read.problem(&read, &host), None);
    read
}

async fn new_vm(client: &mut HyperVClient, generation: u8, disk: &str) -> VmSettings {
    let vm_id = client
        .create_vm(&NewVmSpec {
            name: SETTINGS_VM.to_owned(),
            store_path: None,
            generation,
            startup_memory_mb: 512,
            dynamic_memory: false,
            switch_id: None,
            disk_option: NewVmDiskOption::CreateNew {
                path: disk.to_owned(),
                size_gb: 1,
            },
            install_iso_path: None,
        })
        .await
        .expect("create_vm");
    client.vm_settings(&vm_id, None).await.expect("vm_settings").0
}

#[tokio::test]
async fn settings_of_both_generations_are_saved() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    for vm in client.list_vms().await.expect("list_vms") {
        if vm.name.starts_with(SETTINGS_VM) {
            client.vm_delete(&vm.id).await.expect("delete a leftover");
        }
    }
    let folder = client.host_settings().await.expect("host_settings").default_vhd_path;
    let folder = std::path::PathBuf::from(folder);
    let file = |name: &str| {
        let path = folder.join(name);
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().into_owned()
    };
    let disk = file("hvmanager-e2e-settings-2.vhdx");
    second_generation(&mut client, &disk).await;
    let _ = std::fs::remove_file(&disk);

    let disk = file("hvmanager-e2e-settings-1.vhdx");
    let floppy = file("hvmanager-e2e-settings.vfd");
    first_generation(&mut client, &disk, &floppy).await;
    let _ = std::fs::remove_file(&disk);
    let _ = std::fs::remove_file(&floppy);
    client.close().await.expect("close");
}

async fn second_generation(client: &mut HyperVClient, disk: &str) {
    let switch = client.list_switches().await.expect("list_switches").remove(0).id;
    let saved = new_vm(client, 2, disk).await;
    let mut wanted = saved.clone();
    wanted.name = format!("{SETTINGS_VM} 2");
    wanted.notes = "First line\nSecond <line> & \"more\"".to_owned();
    wanted.memory.is_dynamic = true;
    wanted.memory.startup_mb = 1024;
    wanted.memory.minimum_mb = 512;
    wanted.memory.maximum_mb = 4096;
    wanted.memory.buffer_percent = 30;
    wanted.memory.weight = 6000;
    wanted.processor.count = 2;
    wanted.processor.reserve_percent = 1;
    wanted.processor.limit_percent = 90;
    wanted.processor.weight = 200;
    wanted.processor.is_compatible = true;
    wanted.security.secure_boot_template = "272E7447-90A4-4563-A4B9-8E4AB00526CE".to_owned();
    wanted.security.has_tpm = true;
    wanted.security.encrypts_state = true;
    let service = wanted.integration_services.last_mut().expect("a service");
    service.enabled = !service.enabled;
    wanted.checkpoint_policy = CheckpointPolicy::Standard;
    wanted.has_automatic_checkpoints = false;
    wanted.start_action = AutoStartAction::AlwaysStart;
    wanted.start_delay_secs = 90;
    wanted.stop_action = AutoStopAction::ShutDown;
    let first = wanted.controllers[0].id.clone();
    let drive = wanted.drives[0].id.clone();
    let moved = wanted.drive_mut(&drive).expect("the drive");
    moved.location = 5;
    moved.min_iops = 100;
    moved.max_iops = 500;
    wanted.add_drive(&first, DiskDriveKind::Dvd).expect("a free place");
    let second = wanted.add_scsi_controller();
    wanted
        .add_drive(&second, DiskDriveKind::HardDisk)
        .expect("a free place");
    let adapter = wanted.add_network_adapter(false);
    let adapter = wanted.network_adapter_mut(&adapter).expect("the adapter");
    adapter.switch.clone_from(&switch);
    adapter.vlan_id = Some(42);
    adapter.has_static_mac = true;
    adapter.mac_address = "00-15-5D-02-EE-01".to_owned();
    adapter.allows_mac_spoofing = true;
    adapter.has_dhcp_guard = true;
    adapter.mirroring = PortMirroring::Source;
    adapter.has_device_naming = true;
    adapter.is_protected = true;
    adapter.ipsec_associations = Some(256);
    adapter.has_vmq = false;
    adapter.limits_bandwidth = true;
    adapter.max_mbps = 100;
    let saved = save_and_check(client, saved, wanted).await;
    assert_eq!(saved.controllers.len(), 2);
    // The host only starts a machine with a TPM when it can open its key.
    client
        .vm_power_action(&saved.vm_id, MachineAction::Start)
        .await
        .expect("start with a TPM");
    client
        .vm_power_action(&saved.vm_id, MachineAction::TurnOff)
        .await
        .expect("turn off");
    let saved = client.vm_settings(&saved.vm_id, None).await.expect("vm_settings").0;

    // Undo and reorder.
    let mut wanted = saved.clone();
    wanted.notes.clear();
    wanted.memory.is_dynamic = false;
    wanted.security.encrypts_state = false;
    wanted.security.has_tpm = false;
    wanted.security.has_secure_boot = false;
    for adapter in &mut wanted.network_adapters {
        if adapter.vlan_id.take().is_some() {
            adapter.has_static_mac = false;
            adapter.allows_mac_spoofing = false;
            adapter.limits_bandwidth = false;
            adapter.max_mbps = 0;
            adapter.toggle_ipsec(false);
            adapter.switch.clear();
        }
    }
    assert!(wanted.boot_order.len() >= 3, "{:?}", wanted.boot_order);
    wanted.boot_order.reverse();
    let order = |settings: &VmSettings| -> Vec<String> {
        let entries = settings.boot_order.iter();
        entries.map(|entry| entry.instance_id.clone()).collect()
    };
    let wanted_order = order(&wanted);
    let saved = save_and_check(client, saved, wanted).await;
    assert_eq!(order(&saved), wanted_order);

    // Remove devices.
    let mut wanted = saved.clone();
    let removed = wanted.controllers[1].id.clone();
    wanted.remove_device(&removed);
    let removed = wanted.network_adapters[0].id.clone();
    wanted.remove_device(&removed);
    let saved = save_and_check(client, saved, wanted).await;
    assert_eq!(saved.controllers.len(), 1);
    checkpoint_settings(client, &saved.vm_id).await;
    client.vm_delete(&saved.vm_id).await.expect("vm_delete");
}

/// A checkpoint has its own settings, of which only the name and the notes change.
async fn checkpoint_settings(client: &mut HyperVClient, vm_id: &str) {
    let checkpoint = client
        .create_checkpoint(vm_id, Some("e2e"))
        .await
        .expect("create_checkpoint");
    let id = Some(checkpoint.id.as_str());
    let (mut saved, _) = client.vm_settings(vm_id, id).await.expect("checkpoint settings");
    let mut wanted = saved.clone();
    wanted.name = "e2e renamed".to_owned();
    wanted.notes = "note".to_owned();
    client
        .save_vm_settings(&mut saved, &mut wanted)
        .await
        .expect("save the checkpoint");
    let (saved, _) = client.vm_settings(vm_id, id).await.expect("checkpoint settings");
    assert_eq!((saved.name.as_str(), saved.notes.as_str()), ("e2e renamed", "note"));
    client
        .delete_checkpoint(vm_id, &checkpoint.id, false)
        .await
        .expect("delete_checkpoint");
}

async fn first_generation(client: &mut HyperVClient, disk: &str, floppy: &str) {
    client
        .create_virtual_floppy_disk(floppy)
        .await
        .expect("create the floppy disk");
    let saved = new_vm(client, 1, disk).await;
    let mut wanted = saved.clone();
    wanted.has_num_lock = !wanted.has_num_lock;
    wanted.bios_boot_order.reverse();
    floppy.clone_into(&mut wanted.floppy);
    wanted.com_ports[0].pipe = r"\\.\pipe\hvmanager-e2e".to_owned();
    wanted.processor.limits_cpuid = true;
    let mut ide = wanted.controllers.iter();
    let ide = ide.rfind(|controller| controller.kind == ControllerKind::Ide);
    let ide = ide.expect("an IDE controller").id.clone();
    wanted.add_drive(&ide, DiskDriveKind::KeyStorage).expect("a free place");
    wanted.security.encrypts_state = true;
    let legacy = wanted.add_network_adapter(true);
    wanted.network_adapter_mut(&legacy).expect("the adapter").vlan_id = Some(7);
    let saved = save_and_check(client, saved, wanted).await;

    let mut wanted = saved.clone();
    wanted.floppy.clear();
    wanted.com_ports[0].pipe.clear();
    wanted.security.encrypts_state = false;
    for drive in &mut wanted.drives {
        if drive.kind == DiskDriveKind::HardDisk {
            drive.media = DriveMedia::None;
        }
    }
    let saved = save_and_check(client, saved, wanted).await;
    client.vm_delete(&saved.vm_id).await.expect("vm_delete");
}
