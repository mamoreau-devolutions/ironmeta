//! Opt-in read-only integration test against a local Windows Hyper-V host (`HVMANAGER_LIVE_LOCAL=1`).

use hvmanager_core::{HyperVClient, ServerConnectionConfig};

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
