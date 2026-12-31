//! Opt-in integration tests against a local Windows Hyper-V host (`HVMANAGER_LIVE_LOCAL=1` and `HVMANAGER_LIVE_CRUD=1`).

use hvmanager_core::{EditVhdOperation, HyperVClient, NewVmDiskOption, NewVmSpec, ServerConnectionConfig, VhdFormat};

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

    let switches = client.list_switches().await.expect("list_switches");
    assert!(!switches.is_empty());

    let vms = client.list_vms().await.expect("list_vms");
    assert!(!vms.is_empty());

    // Inspect first VM's full hardware configuration and checkpoints.
    let first = &vms[0];
    let config = client.load_vm_config(&first.id).await.expect("load_vm_config");
    assert_eq!(config.name, first.name);
    let _checkpoints = client.list_checkpoints(&first.id).await.expect("list_checkpoints");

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
        for checkpoint in client.list_checkpoints(&vm.id).await.expect("list_checkpoints") {
            let (settings, _) = client
                .vm_settings(&vm.id, Some(&checkpoint.id))
                .await
                .expect("checkpoint settings");
            assert!(settings.is_checkpoint);
            assert_eq!(settings.name, checkpoint.name);
            assert!(!settings.drives.is_empty());
        }
    }

    // Try capturing a live thumbnail for the first running VM, if any.
    if let Some(running) = vms.iter().find(|vm| vm.state.is_running()) {
        let thumb = client.vm_thumbnail(&running.id).await.expect("vm_thumbnail");
        if let Some(t) = thumb {
            assert!(t.width > 0 && t.height > 0);
            assert_eq!(t.rgba.len(), usize::from(t.width) * usize::from(t.height) * 4);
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
            store_path: None,
            generation: 2,
            startup_memory_mb: 512,
            dynamic_memory: true,
            switch_id: None,
            disk_option: NewVmDiskOption::CreateNew {
                path: vhd_path.clone(),
                size_gb: 2,
            },
            install_iso_path: None,
        })
        .await
        .expect("create_vm");

    // 3. Inspect & expand the VHDX
    let info = client.inspect_vhd(&vhd_path).await.expect("inspect_vhd");
    assert_eq!(info.format, VhdFormat::Vhdx);
    assert!(info.max_internal_size_bytes >= 2 * 1024 * 1024 * 1024);

    client
        .edit_vhd(&EditVhdOperation::Expand {
            path: vhd_path.clone(),
            new_size_bytes: 3 * 1024 * 1024 * 1024,
        })
        .await
        .expect("expand_vhd");
    let info2 = client.inspect_vhd(&vhd_path).await.expect("inspect_vhd after expand");
    assert!(info2.max_internal_size_bytes >= 3 * 1024 * 1024 * 1024);

    // 4. Load full config, verify disk attached on SCSI Controller 0, rename VM, create & delete checkpoint
    let cfg = client.load_vm_config(&vm_id).await.expect("load_vm_config");
    assert_eq!(cfg.generation, 2);
    assert!(cfg.controllers.iter().any(|c| {
        c.drives
            .iter()
            .any(|d| d.host_resource_path.eq_ignore_ascii_case(&vhd_path))
    }));

    client
        .vm_rename(&vm_id, "hvmanager-e2e-temp-vm-renamed")
        .await
        .expect("vm_rename");

    let cp = client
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
