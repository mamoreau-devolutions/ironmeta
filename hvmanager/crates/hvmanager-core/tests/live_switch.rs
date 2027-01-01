//! Opt-in test of the virtual switch manager, on disposable switches of the local host (`HVMANAGER_LIVE_CRUD=1`). They are
//! never external: the network of the host stays as it is.

use hvmanager_core::{
    HvError, HyperVClient, ServerConnectionConfig, SwitchExtensionKind, SwitchSettings, VirtualSan, VirtualSwitch,
    VirtualSwitchType,
};

/// What Hyper-V answers for a resource that the host does not have.
const NOT_SUPPORTED: u32 = 32776;
const NAME: &str = "hvmanager-live-switch";
const RENAMED: &str = "hvmanager-live-switch-2";

fn ours(settings: &SwitchSettings) -> VirtualSwitch {
    let mut switches = settings.switches.iter();
    let switch = switches.find(|switch| [NAME, RENAMED].contains(&switch.name.as_str()));
    switch.expect("the disposable switch").clone()
}

/// Save a change of the disposable switch and read the switches again.
async fn change(
    client: &mut HyperVClient,
    old: &SwitchSettings,
    edit: impl FnOnce(&mut VirtualSwitch),
) -> Result<SwitchSettings, String> {
    let mut wanted = old.clone();
    let id = ours(old).id;
    edit(wanted.switch_mut(&id).expect("switch"));
    client
        .save_switch_settings(old, &mut wanted)
        .await
        .map_err(|err| err.to_string())?;
    let (settings, _) = client.switch_settings().await.map_err(|err| err.to_string())?;
    Ok(settings)
}

#[tokio::test]
async fn switches_are_edited() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    let (original, host) = client.switch_settings().await.expect("switch_settings");
    assert!(!host.adapters.is_empty());
    assert!(original.switches.iter().any(VirtualSwitch::is_default_switch));

    let mut wanted = original.clone();
    wanted.switches.push(VirtualSwitch {
        id: "new".to_owned(),
        name: NAME.to_owned(),
        notes: "Disposable".to_owned(),
        switch_type: VirtualSwitchType::Internal,
        vlan_id: Some(7),
        ..Default::default()
    });
    client
        .save_switch_settings(&original, &mut wanted)
        .await
        .expect("create");
    let result = edit_disposable_switch(&mut client).await;

    // Whatever was seen above, the host ends as it was.
    let (before, _) = client.switch_settings().await.expect("switch_settings");
    client
        .save_switch_settings(&before, &mut original.clone())
        .await
        .expect("delete");
    let (after, _) = client.switch_settings().await.expect("switch_settings");
    assert_eq!(after, original);
    assert_eq!(result, Ok(()));
}

async fn edit_disposable_switch(client: &mut HyperVClient) -> Result<(), String> {
    let check = |is_right: bool, what: &str| is_right.then_some(()).ok_or_else(|| what.to_owned());

    let (settings, _) = client.switch_settings().await.map_err(|err| err.to_string())?;
    let switch = ours(&settings);
    check(switch.switch_type == VirtualSwitchType::Internal, "internal")?;
    check(switch.vlan_id == Some(7), "the virtual LAN is set")?;
    check(switch.notes == "Disposable", "the notes are kept")?;

    let settings = change(client, &settings, |switch| {
        switch.name = RENAMED.to_owned();
        switch.vlan_id = Some(8);
    })
    .await?;
    let switch = ours(&settings);
    check(switch.name == RENAMED, "renamed")?;
    check(switch.vlan_id == Some(8), "the virtual LAN is changed")?;

    let settings = change(client, &settings, |switch| {
        switch.switch_type = VirtualSwitchType::Private;
        switch.vlan_id = None;
    })
    .await?;
    check(ours(&settings).host_ports == 0, "private")?;

    let settings = change(client, &settings, |switch| {
        switch.switch_type = VirtualSwitchType::Internal;
    })
    .await?;
    let switch = ours(&settings);
    check(switch.host_ports == 1 && switch.vlan_id.is_none(), "internal again")?;

    // Turn an extension off, or on, and swap two filters if the host has them.
    let monitoring = |switch: &VirtualSwitch| {
        let mut extensions = switch.extensions.iter();
        extensions
            .find(|extension| extension.kind == SwitchExtensionKind::Monitoring)
            .cloned()
    };
    let old = monitoring(&switch).ok_or("no monitoring extension")?;
    let settings = change(client, &settings, |switch| {
        let mut extensions = switch.extensions.iter_mut();
        let extension = extensions.find(|extension| extension.id == old.id);
        extension.expect("extension").is_enabled = !old.is_enabled;
    })
    .await?;
    let switch = ours(&settings);
    let new = monitoring(&switch).ok_or("no monitoring extension")?;
    check(new.is_enabled != old.is_enabled, "the extension is toggled")?;

    let mut extensions = switch.extensions.iter();
    let Some(second) = extensions.find(|extension| switch.can_move_extension(&extension.id, true)) else {
        return Ok(());
    };
    let id = second.id.clone();
    let mut moved = switch.clone();
    moved.move_extension(&id, true);
    let settings = change(client, &settings, |switch| switch.move_extension(&id, true)).await?;
    check(
        ours(&settings).extensions == moved.extensions,
        "the extensions are in another order",
    )
}

#[tokio::test]
async fn sans_are_read() {
    if std::env::var("HVMANAGER_LIVE_LOCAL").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    let (settings, _) = client.san_settings().await.expect("san_settings");
    assert_eq!(settings.problem(), None);
}

/// A host without Fibre Channel adapter can have virtual SANs without ports.
#[tokio::test]
async fn sans_are_edited() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    let (original, _) = client.san_settings().await.expect("san_settings");
    let mut wanted = original.clone();
    wanted.sans.push(VirtualSan {
        id: "new".to_owned(),
        name: "hvmanager-live-san".to_owned(),
        notes: "Disposable".to_owned(),
        ..Default::default()
    });
    match client.save_san_settings(&original, &mut wanted).await {
        // Windows clients have no virtual Fibre Channel.
        Err(HvError::OperationFailed {
            code: NOT_SUPPORTED, ..
        }) => return,
        created => created.expect("create"),
    }
    let (created, _) = client.san_settings().await.expect("san_settings");

    let mut wanted = created.clone();
    let san = wanted.san_mut("hvmanager-live-san").expect("the disposable SAN");
    san.name = "hvmanager-live-san-2".to_owned();
    san.notes = "Changed".to_owned();
    let renamed = client.save_san_settings(&created, &mut wanted).await;

    let (before, _) = client.san_settings().await.expect("san_settings");
    client
        .save_san_settings(&before, &mut original.clone())
        .await
        .expect("delete");
    renamed.expect("rename");
    assert_eq!(
        created.san("hvmanager-live-san").map(|san| san.notes.as_str()),
        Some("Disposable")
    );
    assert_eq!(
        before.san("hvmanager-live-san-2").map(|san| san.notes.as_str()),
        Some("Changed")
    );
    let (after, _) = client.san_settings().await.expect("san_settings");
    assert_eq!(after, original);
}
