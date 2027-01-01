//! Opt-in test of the virtual hard disk wizards, on disposable files of the local host (`HVMANAGER_LIVE_CRUD=1`).

use std::io::Write as _;
use std::path::PathBuf;

use hvmanager_core::{
    EditVhdOperation, HyperVClient, NewVhdContent, NewVhdSpec, ServerConnectionConfig, VhdAction, VhdFormat, VhdType,
};

const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;

/// Files that are deleted whatever happens to the test.
struct Files(PathBuf);

impl Files {
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn create(client: &mut HyperVClient, path: &str, format: VhdFormat, disk_type: VhdType, content: NewVhdContent) {
    let spec = NewVhdSpec {
        path: path.to_owned(),
        format,
        disk_type,
        content,
    };
    client.create_vhd(&spec).await.expect("create_vhd");
}

/// A partition table with one partition of 32 MB.
fn write_partition(disk: &str) {
    const NTFS: u8 = 7;
    const SECTORS_PER_MB: u32 = 2048;

    let mut sector = [0; 512];
    sector[446 + 4] = NTFS;
    sector[446 + 8..446 + 12].copy_from_slice(&SECTORS_PER_MB.to_le_bytes());
    sector[446 + 12..446 + 16].copy_from_slice(&(32 * SECTORS_PER_MB).to_le_bytes());
    sector[510..].copy_from_slice(&[0x55, 0xAA]);
    let mut file = std::fs::OpenOptions::new().write(true).open(disk).expect("open");
    file.write_all(&sector).expect("write the partition table");
}

#[tokio::test]
async fn disks_are_edited() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    let folder = client.host_settings().await.expect("host_settings").default_vhd_path;
    let files = Files(PathBuf::from(folder).join("hvmanager-e2e-storage"));
    let _ = std::fs::remove_dir_all(&files.0);
    std::fs::create_dir(&files.0).expect("create the test folder");

    // Sizes. A disk only shrinks when it has partitions, so make one: a fixed VHD holds the bare content of the disk.
    let raw = files.path("raw.vhd");
    let size_bytes = 64 * MB;
    create(
        &mut client,
        &raw,
        VhdFormat::Vhd,
        VhdType::Fixed,
        NewVhdContent::Blank { size_bytes },
    )
    .await;
    let info = client.inspect_vhd(&raw).await.expect("inspect_vhd");
    assert_eq!((info.format, info.disk_type), (VhdFormat::Vhd, VhdType::Fixed));
    assert!(!info.actions().contains(&VhdAction::Shrink), "{info:?}");
    write_partition(&raw);
    let parent = files.path("parent.vhdx");
    let source_path = raw.clone();
    create(
        &mut client,
        &parent,
        VhdFormat::Vhdx,
        VhdType::Dynamic,
        NewVhdContent::Copy { source_path },
    )
    .await;
    for size in [5, 2] {
        let resize = EditVhdOperation::Resize {
            path: parent.clone(),
            new_size_bytes: size * GB,
        };
        client.edit_vhd(&resize).await.expect("resize");
        let info = client.inspect_vhd(&parent).await.expect("inspect_vhd");
        assert_eq!(info.max_internal_size_bytes, size * GB);
        assert_eq!(info.disk_type, VhdType::Dynamic);
        assert_eq!(info.shrink_range_gb(), Some((1, size - 1)), "{info:?}");
    }
    let compact = EditVhdOperation::Compact {
        path: parent.clone(),
        format: VhdFormat::Vhdx,
    };
    client.edit_vhd(&compact).await.expect("compact");

    // A chain, copied to a new disk, broken and repaired, then merged.
    let child = files.path("child.vhdx");
    let differences = NewVhdContent::Differences {
        parent_path: parent.clone(),
    };
    create(&mut client, &child, VhdFormat::Vhdx, VhdType::Dynamic, differences).await;
    let info = client.inspect_vhd(&child).await.expect("inspect_vhd");
    assert_eq!(info.disk_type, VhdType::Differencing);
    assert!(info.parent_path.eq_ignore_ascii_case(&parent));
    assert!(info.actions().contains(&VhdAction::Merge), "{info:?}");

    let copy = files.path("copy.vhd");
    let convert = EditVhdOperation::Convert {
        source_path: child.clone(),
        destination_path: copy.clone(),
        format: VhdFormat::Vhd,
        disk_type: VhdType::Dynamic,
        parent_path: String::new(),
    };
    client.edit_vhd(&convert).await.expect("convert");
    let info = client.inspect_vhd(&copy).await.expect("inspect_vhd");
    assert_eq!((info.format, info.disk_type), (VhdFormat::Vhd, VhdType::Dynamic));

    let moved = files.path("moved.vhdx");
    std::fs::rename(&parent, &moved).expect("move the parent");
    let info = client.inspect_vhd(&child).await.expect("inspect_vhd");
    assert_eq!(info.actions(), [VhdAction::Reconnect], "{info:?}");
    let reconnect = EditVhdOperation::Reconnect {
        path: child.clone(),
        parent_path: moved.clone(),
        ignores_mismatch: false,
    };
    client.edit_vhd(&reconnect).await.expect("reconnect");
    let info = client.inspect_vhd(&child).await.expect("inspect_vhd");
    assert_eq!(info.chain_problem, None);

    let merge = EditVhdOperation::MergeToParent {
        path: child.clone(),
        parent_path: moved.clone(),
    };
    client.edit_vhd(&merge).await.expect("merge");
    assert!(!PathBuf::from(&child).exists());

    let second = files.path("second.vhdx");
    let source_path = moved.clone();
    create(
        &mut client,
        &second,
        VhdFormat::Vhdx,
        VhdType::Dynamic,
        NewVhdContent::Copy { source_path },
    )
    .await;
    let info = client.inspect_vhd(&second).await.expect("inspect_vhd");
    assert_eq!(info.max_internal_size_bytes, 2 * GB);

    let set = files.path("set.vhds");
    let blank = NewVhdContent::Blank { size_bytes: GB };
    create(&mut client, &set, VhdFormat::Vhds, VhdType::Dynamic, blank).await;
    let info = client.inspect_vhd(&set).await.expect("inspect_vhd");
    assert_eq!(info.format, VhdFormat::Vhds);
    client.close().await.expect("close");
}
