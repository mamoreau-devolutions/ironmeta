//! Opt-in integration tests against a local Windows Hyper-V host (`HVMANAGER_LIVE_LOCAL=1` and `HVMANAGER_LIVE_CRUD=1`).

use hvmanager_core::{
    BiosBootDevice, BootEntryKind, ControllerKind, EditVhdOperation, HyperVClient, InstallSource, NewVmDisk, NewVmSpec,
    QuickCreateSpec, SecureBootSetup, ServerConnectionConfig, VhdFormat,
};

#[tokio::test]
async fn live_local_hyperv_read_only_smoke() {
    if std::env::var("HVMANAGER_LIVE_LOCAL").ok().as_deref() != Some("1") {
        return;
    }

    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");

    let host_info = client.host_info().await.expect("host_info");
    assert!(!host_info.host_name.is_empty());

    let settings = client.host_settings().await.expect("host_settings");
    assert!(!settings.default_vhd_path.is_empty());
    // This host is in no failover cluster.
    assert_eq!(settings.replica_broker, None);

    let switches = client.list_switches().await.expect("list_switches");
    assert!(!switches.is_empty());

    // The channels of Hyper-V are read with the event log service, not the System log over WMI.
    let events = client.list_hyperv_events(50).await.expect("list_hyperv_events");
    assert_eq!(events.classic_reason, None);
    assert!(!events.events.is_empty(), "this host logs Hyper-V events every day");
    assert!(
        events
            .events
            .iter()
            .all(|event| event.log_file.starts_with("Microsoft-Windows-Hyper-V"))
    );
    assert!(events.events.iter().any(|event| !event.message.is_empty()));
    if std::env::var_os("HVMANAGER_LIVE_VERBOSE").is_some() {
        println!("{:#?}", events.events.iter().take(5).collect::<Vec<_>>());
    }

    let vms = client.list_vms().await.expect("list_vms");
    assert!(!vms.is_empty());

    let _checkpoints = client.list_checkpoints(&vms[0].id).await.expect("list_checkpoints");

    // The settings of every virtual machine and checkpoint can be read, and are accepted as they are.
    for vm in &vms {
        let (settings, host) = client.vm_settings(&vm.id, None).await.expect("vm_settings");
        assert_eq!(settings.name, vm.name);
        assert_eq!(settings.processor.count, u32::from(vm.processor_count));
        assert!(
            settings
                .drives
                .iter()
                .all(|drive| settings.controller(&drive.controller).is_some())
        );
        assert_eq!(settings.problem(&settings, &host), None, "{}", vm.name);
        if std::env::var_os("HVMANAGER_LIVE_VERBOSE").is_some() {
            println!(
                "{settings:#?}
{host:#?}"
            );
        }
        let details = client.vm_details(&vm.id).await.expect("vm_details");
        assert_eq!(details.devices.adapters.len(), settings.network_adapters.len());
        assert_eq!(details.devices.memory.startup_mb, settings.memory.startup_mb);
        // A virtual machine that runs has a screen.
        assert_eq!(details.thumbnail.is_some(), vm.state.is_running(), "{}", vm.name);
        if std::env::var_os("HVMANAGER_LIVE_VERBOSE").is_some() {
            println!("{:#?}", details.devices);
        }
        for checkpoint in details.checkpoints {
            let (settings, _) = client
                .vm_settings(&vm.id, Some(&checkpoint.id))
                .await
                .expect("checkpoint settings");
            assert!(settings.is_checkpoint);
            assert_eq!(settings.name, checkpoint.name);
            assert!(!settings.drives.is_empty());
        }
    }

    client.close().await.expect("close");
}

#[tokio::test]
async fn live_local_hyperv_temp_vm_crud_lifecycle() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }

    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");

    // Clean up any leftover disposable VM from an earlier interrupted run
    if let Ok(existing) = client.list_vms().await {
        for vm in existing {
            if vm.name == "hvmanager-e2e-temp-vm" || vm.name == "hvmanager-e2e-temp-vm-renamed" {
                let _ = client.vm_delete(&vm.id).await;
            }
        }
    }

    let settings = client.host_settings().await.expect("host_settings");
    let vhd_dir = std::path::PathBuf::from(&settings.default_vhd_path);
    let vhd_path = vhd_dir.join("hvmanager-e2e-temp.vhdx").to_string_lossy().into_owned();
    let vfd_path = vhd_dir.join("hvmanager-e2e-temp.vfd").to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&vhd_path);
    let _ = std::fs::remove_file(&vfd_path);

    // 1. Create a blank virtual floppy (.vfd)
    client.create_virtual_floppy_disk(&vfd_path).await.expect("create_vfd");
    assert!(std::path::Path::new(&vfd_path).exists());

    // 2. Create a disposable Gen 2 VM with a brand-new 2 GB dynamic VHDX
    let vm_id = client
        .create_vm(&NewVmSpec {
            name: "hvmanager-e2e-temp-vm".to_owned(),
            generation: 2,
            startup_memory_mb: 512,
            dynamic_memory: true,
            disk: NewVmDisk::New {
                path: vhd_path.clone(),
                size_gb: 2,
            },
            installation: InstallSource::Network,
            ..Default::default()
        })
        .await
        .expect("create_vm");

    // 3. Inspect & expand the VHDX
    let info = client.inspect_vhd(&vhd_path).await.expect("inspect_vhd");
    assert_eq!(info.format, VhdFormat::Vhdx);
    assert!(info.max_internal_size_bytes >= 2 * 1024 * 1024 * 1024);

    client
        .edit_vhd(&EditVhdOperation::Resize {
            path: vhd_path.clone(),
            new_size_bytes: 3 * 1024 * 1024 * 1024,
        })
        .await
        .expect("expand_vhd");
    let info2 = client.inspect_vhd(&vhd_path).await.expect("inspect_vhd after expand");
    assert!(info2.max_internal_size_bytes >= 3 * 1024 * 1024 * 1024);

    // 4. Load full config, verify disk attached on SCSI Controller 0, rename VM, create & delete checkpoint
    let (created, host) = client.vm_settings(&vm_id, None).await.expect("vm_settings");
    assert_eq!(created.generation, 2);
    assert_eq!(created.processor.count, (host.logical_processors / 2).max(1));
    assert!(
        created
            .drives
            .iter()
            .any(|drive| drive.file().is_some_and(|file| file.eq_ignore_ascii_case(&vhd_path)))
    );
    assert_eq!(created.boot_order[0].kind, BootEntryKind::Network);
    assert_eq!(
        created.boot_value(&created.boot_order[0]),
        created.network_adapters[0].name
    );
    first_generation(&mut client, &vhd_dir).await;
    failure_leaves_nothing(&mut client).await;
    quick_create_copies_the_disk(&mut client, &vhd_path).await;

    client
        .vm_rename(&vm_id, "hvmanager-e2e-temp-vm-renamed")
        .await
        .expect("vm_rename");

    let (cp, _) = client
        .create_checkpoint(&vm_id, Some("e2e-cp"))
        .await
        .expect("create_checkpoint");
    client
        .delete_checkpoint(&vm_id, &cp.id, false)
        .await
        .expect("delete_checkpoint");

    // 5. Delete disposable VM and clean up temporary disk/floppy files
    client.vm_delete(&vm_id).await.expect("vm_delete");
    let _ = std::fs::remove_file(&vhd_path);
    let _ = std::fs::remove_file(&vfd_path);

    client.close().await.expect("close");
}

/// The first generation, from a floppy and in a folder of its own.
async fn first_generation(client: &mut HyperVClient, folder: &std::path::Path) {
    let store = folder.join("hvmanager-e2e-store");
    let floppy = folder.join("hvmanager-e2e-setup.vfd").to_string_lossy().into_owned();
    let _ = client.create_virtual_floppy_disk(&floppy).await;
    let spec = NewVmSpec {
        name: "hvmanager-e2e-first".to_owned(),
        store_path: Some(store.to_string_lossy().into_owned()),
        generation: 1,
        processors: Some(1),
        startup_memory_mb: 512,
        installation: InstallSource::Floppy(floppy.clone()),
        ..Default::default()
    };
    let id = client.create_vm(&spec).await.expect("create_vm");
    let (settings, _) = client.vm_settings(&id, None).await.expect("vm_settings");
    client.vm_delete(&id).await.expect("vm_delete");
    let _ = std::fs::remove_file(&floppy);
    let _ = std::fs::remove_dir_all(&store);

    assert_eq!(settings.floppy, floppy);
    assert_eq!(settings.bios_boot_order[0], BiosBootDevice::FLOPPY);
    assert!(
        settings
            .checkpoint_folder
            .ends_with(r"hvmanager-e2e-store\hvmanager-e2e-first")
    );
    assert_eq!(settings.controllers_of(ControllerKind::Scsi), 1);
    assert!(settings.drives.iter().any(hvmanager_core::Drive::is_dvd));
}

/// A step that fails takes back what was made before it.
async fn failure_leaves_nothing(client: &mut HyperVClient) {
    let spec = NewVmSpec {
        name: "hvmanager-e2e-broken".to_owned(),
        generation: 2,
        startup_memory_mb: 512,
        disk: NewVmDisk::Existing {
            path: r"C:\hvmanager-e2e-missing\none.vhdx".to_owned(),
        },
        ..Default::default()
    };
    assert!(client.create_vm(&spec).await.is_err());
    let vms = client.list_vms().await.expect("list_vms");
    assert!(vms.iter().all(|vm| vm.name != "hvmanager-e2e-broken"));
}

/// The disk that is chosen as the source is not used itself.
async fn quick_create_copies_the_disk(client: &mut HyperVClient, source: &str) {
    let spec = QuickCreateSpec {
        name: "hvmanager-e2e-quick".to_owned(),
        generation: 2,
        processors: Some(1),
        startup_memory_mb: 512,
        source: source.to_owned(),
        secure_boot: SecureBootSetup::Off,
        ..Default::default()
    };
    let id = client.quick_create_vm(&spec).await.expect("quick_create_vm");
    let (settings, _) = client.vm_settings(&id, None).await.expect("vm_settings");
    client.vm_delete(&id).await.expect("vm_delete");
    let file = settings
        .drives
        .iter()
        .find_map(|drive| drive.file())
        .expect("disk")
        .to_owned();
    client.delete_host_file(&file).await.expect("delete_host_file");

    assert!(!file.eq_ignore_ascii_case(source));
    assert!(client.file_exists(source).await.expect("file_exists"));
    assert!(!settings.security.has_secure_boot);
}
