//! Opt-in tests of the gallery against a local Windows Hyper-V host (`HVMANAGER_LIVE_LOCAL=1` and
//! `HVMANAGER_LIVE_CRUD=1`).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use hvmanager_core::{
    BootEntryKind, Follower, HvError, HyperVClient, NewVhdContent, NewVhdSpec, QuickCreateSpec, ServerConnectionConfig,
    VhdFormat, VhdType,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn is_enabled(variable: &str) -> bool {
    std::env::var(variable).ok().as_deref() == Some("1")
}

async fn connect() -> HyperVClient {
    let connected = HyperVClient::connect(ServerConnectionConfig::local()).await;
    connected.expect("connect to local Hyper-V host")
}

/// The list of Microsoft, or those of the administrator.
#[tokio::test]
async fn live_the_gallery_has_images() {
    if !is_enabled("HVMANAGER_LIVE_LOCAL") {
        return;
    }
    let gallery = connect().await.gallery().await.expect("gallery");
    println!("{:?} {:?}", gallery.problems, gallery.free_bytes);
    for image in &gallery.images {
        let has_picture = image.picture.is_some();
        println!("{}: {} bytes, picture {has_picture}", image.name, image.disk.size_bytes);
        assert!(image.disk.size_bytes > 0);
    }
    assert!(!gallery.images.is_empty() && gallery.free_bytes.is_some());
}

#[tokio::test]
async fn live_a_virtual_machine_comes_from_the_gallery() {
    if !is_enabled("HVMANAGER_LIVE_CRUD") {
        return;
    }
    let mut client = connect().await;
    let folder = Path::new(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks");
    let disk = folder.join("hvmanager-e2e-gallery-source.vhdx").display().to_string();
    let blank = NewVhdSpec {
        path: disk.clone(),
        format: VhdFormat::Vhdx,
        disk_type: VhdType::Dynamic,
        content: NewVhdContent::Blank { size_bytes: 1 << 30 },
    };
    client.create_vhd(&blank).await.expect("create_vhd");

    let own = tempfile::tempdir().expect("folder");
    let archive = own.path().join("system.zip");
    pack(Path::new(&disk), &archive).expect("archive");
    client.delete_host_file(&disk).await.expect("delete_host_file");
    let output = Command::new("certutil")
        .arg("-hashfile")
        .arg(&archive)
        .arg("SHA256")
        .output();
    let output = String::from_utf8_lossy(&output.expect("certutil").stdout).into_owned();
    let hash = output.lines().nth(1).expect("hash").trim().to_owned();
    let address = format!("file:///{}", archive.display().to_string().replace('\\', "/"));
    let list = own.path().join("gallery.json");
    let text = r#"{ "images": [ {
        "name": "Test", "publisher": "hvmanager", "version": "1", "description": [ "A blank disk." ],
        "config": { "secureBoot": false, "enhancedSessionTransportType": "HvSocket", "boot": {
            "bootSourceType": "File", "bootSourceDescription": "Test",
            "firmwareDevicePath": "HD(1,GPT,34C98AC4-E5CD-4D4F-A9D2-4FC5F293D35F,0x800,0x64000)/\\EFI\\test.efi" } },
        "disk": { "uri": "ADDRESS", "hash": "sha256:HASH", "archiveRelativePath": "disks/SYSTEM.vhdx" }, } ] }"#;
    fs::write(&list, text.replace("ADDRESS", &address).replace("HASH", &hash)).expect("list");

    let location = format!("file:///{}", list.display().to_string().replace('\\', "/"));
    let gallery = client.gallery_from(&[location]).await.expect("gallery");
    assert!(gallery.problems.is_empty(), "{:?}", gallery.problems);
    let image = &gallery.images[0];
    assert!(image.disk.size_bytes > 0);

    let spec = QuickCreateSpec {
        name: "hvmanager-e2e-gallery".to_owned(),
        processors: Some(1),
        startup_memory_mb: 512,
        ..QuickCreateSpec::default()
    };
    let cancelled = Follower::default();
    cancelled.cancel();
    let result = client.create_from_gallery(image, &spec, &cancelled).await;
    assert!(matches!(result, Err(HvError::Cancelled)));
    assert!(!image.disk.local_path().exists());

    let steps = Arc::new(Mutex::new(Vec::new()));
    let follower = Follower::new({
        let steps = Arc::clone(&steps);
        move |step| steps.lock().expect("steps").push(step)
    });
    let created = client.create_from_gallery(image, &spec, &follower).await;
    let download = image.disk.local_path();
    let is_kept = download.exists();
    fs::remove_file(&download).expect("remove the download");
    let id = created.expect("create_from_gallery");
    println!("{:?}", steps.lock().expect("steps"));
    let facts = client.console_facts(&id).await;
    let (settings, _) = client.vm_settings(&id, None).await.expect("vm_settings");
    client.vm_delete(&id).await.expect("vm_delete");
    let file = settings.drives.iter().find_map(|drive| drive.file()).expect("disk");
    client.delete_host_file(file).await.expect("delete_host_file");

    assert!(is_kept && !download.with_extension("vhdx").exists());
    assert!(!settings.security.has_secure_boot);
    assert!(facts.expect("console_facts").uses_hyperv_socket);
    println!("{:?}", settings.boot_order);
    let is_test = |entry: &hvmanager_core::BootEntry| entry.kind == BootEntryKind::File && entry.description == "Test";
    assert!(settings.boot_order.iter().any(is_test));
}

fn pack(disk: &Path, archive: &Path) -> io::Result<()> {
    let mut writer = ZipWriter::new(File::create(archive)?);
    writer.start_file("Disks/System.vhdx", SimpleFileOptions::default())?;
    io::copy(&mut File::open(disk)?, &mut writer)?;
    writer.finish()?.flush()
}
