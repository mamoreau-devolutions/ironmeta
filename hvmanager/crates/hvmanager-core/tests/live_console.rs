//! Opt-in test of what the console asks of the host, on a disposable virtual machine (`HVMANAGER_LIVE_CRUD=1`).

use hvmanager_core::{
    EnhancedSession, Follower, HvError, HyperVClient, InstallSource, MachineAction, NewVmDisk, NewVmSpec, Result,
    ServerConnectionConfig,
};

const NAME: &str = "hvmanager-live-console";

async fn remove(client: &mut HyperVClient) {
    for vm in client.list_vms().await.expect("list_vms") {
        if vm.name == NAME {
            let _ = client.vm_power_action(&vm.id, MachineAction::TurnOff).await;
            client.vm_delete(&vm.id).await.expect("vm_delete");
        }
    }
}

#[tokio::test]
async fn live_console_of_a_machine() {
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
            generation: 1,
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
    result.expect("console");
    client.close().await.expect("close");
}

async fn type_while_resetting(client: &mut HyperVClient, id: &str, text: &str) -> Result<()> {
    let mut attempt = 0;
    loop {
        match client.type_text(id, text).await {
            Err(HvError::NotFound { .. }) if attempt < 20 => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            result => return result,
        }
    }
}

async fn check(client: &mut HyperVClient, id: &str) -> Result<()> {
    let facts = client.console_facts(id).await?;
    assert!(facts.port != 0 && !facts.is_clustered && !facts.uses_hyperv_socket);
    let media = client.console_media(id).await?;
    assert_eq!(media.dvd_drives.len(), 1);
    assert_eq!(media.floppy.as_deref(), Some(""));
    println!("DVD drives of the host: {:?}", media.host_dvd_drives);
    assert!(client.moved_to(id, NAME).await?.is_none());

    client.type_ctrl_alt_delete(id).await.expect_err("it is off");
    client.vm_start(id, false).await?;
    // The keyboard is there some time after the start.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let vms = client.list_vms().await?;
    let vm = vms.iter().find(|vm| vm.id.eq_ignore_ascii_case(id)).expect("vm");
    assert_eq!(vm.enhanced_session, EnhancedSession::NotReady);
    assert!(!vm.is_shielded);
    assert!(!client.is_console_in_use(id).await?);
    client.type_ctrl_alt_delete(id).await?;
    // Ctrl+Alt+Delete resets the guest, whose keyboard is gone for a moment.
    type_while_resetting(client, id, "Hello, 1!\r\n").await?;

    type_while_resetting(client, id, &"long ".repeat(500)).await?;

    // While it runs.
    let folder = tempfile::tempdir()?;
    let file = folder.path().join("shared.vmcz");
    let follower = Follower::new(|text| println!("{text}"));
    client.share_vm(id, &file, &follower).await?;
    assert!(std::fs::metadata(&file)?.len() > 1000);
    assert_eq!(std::fs::read_dir(folder.path())?.count(), 1);

    Ok(())
}
