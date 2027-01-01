//! Opt-in test of the power actions and of checkpoints, on a disposable virtual machine (`HVMANAGER_LIVE_CRUD=1`).

use hvmanager_core::{
    AdapterConnection, CheckpointAction, CheckpointTaken, HyperVClient, InstallSource, MachineAction, NewVmDisk,
    NewVmSpec, Result, ServerConnectionConfig, VmAction, VmState, VmSummary,
};

const NAME: &str = "hvmanager-live-power";

async fn summary(client: &mut HyperVClient, id: &str) -> VmSummary {
    let vms = client.list_vms().await.expect("list_vms");
    let vm = vms.into_iter().find(|vm| vm.id.eq_ignore_ascii_case(id));
    vm.expect("the virtual machine")
}

async fn remove(client: &mut HyperVClient) {
    for vm in client.list_vms().await.expect("list_vms") {
        if vm.name == NAME {
            let _ = client.vm_power_action(&vm.id, MachineAction::TurnOff).await;
            client.vm_delete(&vm.id).await.expect("vm_delete");
        }
    }
}

#[tokio::test]
async fn live_power_and_checkpoints() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    remove(&mut client).await;
    let folder = client.host_settings().await.expect("host_settings").default_vhd_path;
    let disk = format!("{}\\{NAME}.vhdx", folder.trim_end_matches('\\'));
    let _ = std::fs::remove_file(&disk);
    let id = client
        .create_vm(&NewVmSpec {
            name: NAME.to_owned(),
            generation: 2,
            startup_memory_mb: 512,
            disk: NewVmDisk::New {
                path: disk.clone(),
                size_gb: 1,
            },
            installation: InstallSource::Later,
            ..Default::default()
        })
        .await
        .expect("create_vm");

    let result = check(&mut client, &id).await;
    remove(&mut client).await;
    let _ = std::fs::remove_file(&disk);
    result.expect("power actions");
    client.close().await.expect("close");
}

async fn check(client: &mut HyperVClient, id: &str) -> Result<()> {
    let (mut saved, _) = client.vm_settings(id, None).await?;
    let mut wanted = saved.clone();
    wanted.has_automatic_checkpoints = true;
    client.save_vm_settings(&mut saved, &mut wanted).await?;

    let vm = summary(client, id).await;
    assert_eq!(vm.state, VmState::Off);
    assert!(vm.has_automatic_checkpoints && vm.current_checkpoint.is_none() && !vm.is_upgradable);
    assert!(vm.can_make_production_checkpoint && vm.status.is_empty());
    assert!(vm.allows(VmAction::Start) && !vm.allows(VmAction::Revert));

    // A start takes a checkpoint, which disappears once the machine is off.
    client.vm_start(id, false).await?;
    let vm = summary(client, id).await;
    assert_eq!(vm.state, VmState::Running);
    assert!(
        vm.current_checkpoint
            .as_ref()
            .is_some_and(|current| current.is_automatic)
    );
    let details = client.vm_details(id).await?;
    assert_eq!(details.devices.memory.startup_mb, 512);
    assert_eq!(details.devices.adapters.len(), 1);
    assert_eq!(details.devices.adapters[0].connection, AdapterConnection::Disconnected);
    assert!(details.devices.adapters[0].status.is_none() && !details.is_clustered);
    // The screen is there some time after the start.
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert!(client.vm_thumbnail(id).await?.is_some());
    assert!(!details.checkpoints[0].has_children);
    // No guest answers.
    let error = client.vm_shut_down(id, false, "test").await.expect_err("no guest");
    assert!(!error.is_guest_locked(), "{error}");
    client.vm_turn_off(id).await?;
    assert_eq!(summary(client, id).await.checkpoint_count, 0);

    // It can go back to the one of the last start, here after the host lost its power.
    client.vm_start(id, false).await?;
    client.vm_power_action(id, MachineAction::TurnOff).await?;
    let first = summary(client, id).await.current_checkpoint.expect("automatic").id;
    client.vm_start(id, true).await?;
    assert_eq!(
        summary(client, id).await.current_checkpoint.expect("automatic").id,
        first
    );
    client.vm_power_action(id, MachineAction::TurnOff).await?;
    client.vm_start(id, false).await?;
    let second = summary(client, id).await.current_checkpoint.expect("automatic").id;
    assert_ne!(second, first);
    assert_eq!(summary(client, id).await.checkpoint_count, 1);

    // To revert to it turns the machine off, and deletes it.
    client.revert_to_current_checkpoint(id).await?;
    let vm = summary(client, id).await;
    assert_eq!((vm.state, vm.checkpoint_count), (VmState::Off, 0));

    // The user's own checkpoint of a machine that runs: applying it brings the machine back.
    let (checkpoint, taken) = client.create_checkpoint(id, Some("off")).await?;
    assert_eq!(taken, CheckpointTaken::Normal);
    client.vm_start(id, false).await?;
    assert_eq!(summary(client, id).await.checkpoint_count, 1);
    let (running, _) = client.create_checkpoint(id, Some("running")).await?;
    client.apply_checkpoint(id, &running.id, false).await?;
    assert_eq!(summary(client, id).await.state, VmState::Running);
    client.apply_checkpoint(id, &checkpoint.id, true).await?;
    let vm = summary(client, id).await;
    assert_eq!((vm.state, vm.checkpoint_count), (VmState::Off, 3));
    assert!(vm.has_saved_state);

    let nodes = client.list_checkpoints(id).await?;
    assert!(nodes[0].has_children && nodes[0].is_current && !nodes[2].has_children);
    assert!(vm.allows_for(&nodes[0], CheckpointAction::DeleteSubtree));
    assert!(!vm.allows_for(&nodes[2], CheckpointAction::DeleteSubtree));
    let details = client.checkpoint_details(id, &running.id).await?;
    assert_eq!(details.devices.memory.startup_mb, 512);
    assert_eq!(details.devices.adapters.len(), 1);
    println!("picture of a checkpoint: {}", details.thumbnail.is_some());

    client.rename_checkpoint(id, &checkpoint.id, " renamed ").await?;
    assert_eq!(client.list_checkpoints(id).await?[0].name, "renamed");
    client.delete_checkpoint(id, &checkpoint.id, true).await?;
    assert_eq!(summary(client, id).await.checkpoint_count, 0);
    Ok(())
}
