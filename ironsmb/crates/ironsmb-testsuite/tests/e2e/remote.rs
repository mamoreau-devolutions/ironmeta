//! The client against a real SMB server (Windows, Samba...), when configured through the environment:
//!
//! - `IRONSMB_TEST_SERVER`: `host` or `host:port`.
//! - `IRONSMB_TEST_SHARE`: a writable share; the tests work in a fresh directory and remove it.
//! - `IRONSMB_TEST_USER` and `IRONSMB_TEST_PASSWORD`: NTLM credentials (`user` or `DOMAIN\user`).
//! - `IRONSMB_TEST_SHARE_PATH`: the path of the share on the server, for a test with junctions.
//! - `IRONSMB_TEST_COPY_SIZE`: the size of a large file that the server copies.
//! - `IRONSMB_TEST_ALL_DIALECTS`: set to `1` to fail when the server rejects one of the dialects.
//! - `IRONSMB_TEST_DFS_PATH`: `namespace\link`, a DFS link to the root of `IRONSMB_TEST_SHARE` on the same
//!   server; the DFS test runs only when it is set.
//! - `IRONSMB_TEST_QUIC`: `host` or `host:port` of the same server over QUIC (the name in its certificate), and
//!   `IRONSMB_TEST_QUIC_CA` an extra root to trust (PEM or DER, or a path to one); the QUIC test runs only then.
//! - `IRONSMB_TEST_DFS_DOMAIN_PATH`: `domain\namespace\link`, a link of a domain-based namespace to the root
//!   of `IRONSMB_TEST_SHARE`; the domain DFS test runs only when it is set.
//!
//! Without `IRONSMB_TEST_SERVER`, the tests pass without doing anything.
//!
//! The guest test runs when `IRONSMB_TEST_GUEST_SERVER` and `IRONSMB_TEST_GUEST_SHARE` name a share for guests and
//! anonymous users (`samba-guest` in `testsuite/docker-compose.yml`: `localhost:4447`, share `public`).
//!
//! The Kerberos test runs against an Active Directory domain controller when `IRONSMB_TEST_KERBEROS_SERVER`
//! (`host:port`) is set, with `IRONSMB_TEST_KERBEROS_USER` (`user@REALM`), `IRONSMB_TEST_KERBEROS_PASSWORD`,
//! `IRONSMB_TEST_KERBEROS_SPN`, `IRONSMB_TEST_KERBEROS_SHARE` and `IRONSMB_TEST_KDC_URLS`: the KDC URLs to try,
//! comma-separated (`tcp://dc:88`, or a KDC proxy such as `https://proxy/KdcProxy`, whose certificate must
//! be trusted by the system).
//!
//! `IRONSMB_TEST_SYSTEM_SSPI=1` also logs in through Windows' own SSPI, by NTLM and by Kerberos: the server has to be one
//! of a domain, by its full name, and the user `DNS.DOMAIN\user` when this machine is not in that domain.
//! `IRONSMB_TEST_SYSTEM_CURRENT_USER=1` does so as the user of the process, such as one of `runas /netonly`.
//!
//! With `IRONSMB_TEST_KDC_PROXY` (a KDC proxy URL) and `IRONSMB_TEST_KDC_PROXY_CA` (its root CA: PEM or DER, or a
//! path to one), the KDC proxy test also authenticates through the proxy trusting only that CA
//! (`exclude_system_roots`), and checks that without it nothing reaches the KDC.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ironsmb_server::Dialect;
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::pdu::fscc::{
    AccessMask, FileAttributes, FileInformationClass, FsInformationClass, InfoType, SecurityInformation, ShareAccess,
    fsctl,
};
use ironsmb_tokio::pdu::{CompletionFilter, NtStatus};
use ironsmb_tokio::{
    Client, ClientConfig, Credentials, DfsResolver, EncryptionMode, Error, KdcProxyOptions, OpenOptions, Tree,
};

use crate::common::{credentials_for, init_tracing, patient, pattern, severable_client};
use crate::security::{EVERYTHING, parts_of, with_list};

pub(crate) struct Target {
    pub(crate) address: String,
    pub(crate) host: String,
    pub(crate) share: String,
    pub(crate) user: String,
    pub(crate) password: String,
}

pub(crate) fn target() -> Option<Target> {
    let server = std::env::var("IRONSMB_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    let share = std::env::var("IRONSMB_TEST_SHARE").expect("IRONSMB_TEST_SHARE");
    let user = std::env::var("IRONSMB_TEST_USER").expect("IRONSMB_TEST_USER");
    let password = std::env::var("IRONSMB_TEST_PASSWORD").expect("IRONSMB_TEST_PASSWORD");
    let (host, address) = match server.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() && !host.contains(':') => (host.to_owned(), server.clone()),
        _ => (server.clone(), format!("{server}:445")),
    };
    init_tracing();
    Some(Target {
        address,
        host,
        share,
        user,
        password,
    })
}

/// Connects with `config`; `None` when the server does not accept the dialects offered.
async fn connect(target: &Target, config: ClientConfig) -> Option<Tree> {
    let client = match Client::connect(target.address.as_str(), &target.host, config).await {
        Ok(client) => client,
        Err(error) if error.status() == Some(NtStatus::NOT_SUPPORTED) => return None,
        Err(error) => panic!("connect: {error}"),
    };
    let session = client
        .authenticate(&credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate");
    Some(session.tree_connect(&target.share).await.expect("tree connect"))
}

fn all_dialects_required() -> bool {
    std::env::var("IRONSMB_TEST_ALL_DIALECTS").is_ok_and(|v| v == "1")
}

pub(crate) fn unique_dir(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("ironsmb-test-{tag}-{nanos}")
}

async fn exercise(tree: &Tree, tag: &str) {
    let dir = unique_dir(tag);
    tree.create_directory(&dir).await.expect("mkdir");
    let file = format!("{dir}/file.bin");
    let data = pattern(3 * 1024 * 1024 + 7, 9);
    tree.write_file(&file, &data).await.expect("write");
    assert!(tree.read_file(&file).await.expect("read") == data);
    assert_eq!(tree.metadata(&file).await.expect("stat").len(), data.len() as u64);
    let renamed = format!("{dir}/renamed.bin");
    tree.rename(&file, &renamed, false).await.expect("rename");
    let names: Vec<String> = tree
        .list_directory(&dir)
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert_eq!(names, ["renamed.bin"]);
    let error = tree.remove_directory(&dir).await.expect_err("not empty");
    assert_eq!(error.status(), Some(NtStatus::DIRECTORY_NOT_EMPTY));
    tree.remove_file(&renamed).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
}

async fn tcp(address: &str) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(address).await.expect("connect")
}

#[tokio::test]
async fn remote_every_dialect() {
    let Some(target) = target() else { return };
    let mut tested = 0;
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            assert!(!all_dialects_required(), "the server rejected {dialect:?}");
            continue;
        };
        assert_eq!(tree.session().client().dialect(), dialect);
        exercise(&tree, &format!("{:04x}", dialect.0)).await;
        tested += 1;
    }
    assert!(tested > 0, "the server accepted no dialect");
}

#[tokio::test]
async fn remote_required_signing() {
    let Some(target) = target() else { return };
    for dialect in Dialect::ALL {
        for encryption in [EncryptionMode::Disabled, EncryptionMode::Auto, EncryptionMode::Required] {
            if encryption == EncryptionMode::Required && dialect < Dialect::SMB_3_0 {
                continue;
            }
            let config = ClientConfig {
                require_signing: true,
                encryption,
                ..ClientConfig::default().with_dialect_range(dialect, dialect)
            };
            let Some(tree) = connect(&target, config).await else {
                assert!(!all_dialects_required(), "the server rejected {dialect:?}");
                continue;
            };
            exercise(&tree, &format!("signed-{:04x}-{encryption:?}", dialect.0)).await;
            tree.session().reauthenticate().await.expect("reauthenticate");
            exercise(&tree, &format!("signed-again-{:04x}-{encryption:?}", dialect.0)).await;
        }
    }
}

#[tokio::test]
async fn remote_encryption() {
    let Some(target) = target() else { return };
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        assert!(tree.is_encrypted());
        exercise(&tree, &format!("enc-{:04x}", dialect.0)).await;
    }
}

#[tokio::test]
async fn remote_reauthentication() {
    let Some(target) = target() else { return };
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        tree.session().reauthenticate().await.expect("reauthenticate");
        assert_eq!(tree.session().reauthentications(), 1);
        exercise(&tree, &format!("reauth-{:04x}", dialect.0)).await;
    }
}

#[tokio::test]
async fn remote_locks_and_cancel() {
    let Some(target) = target() else { return };
    let Some(first) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let second = connect(&target, ClientConfig::default())
        .await
        .expect("second connection");
    let dir = unique_dir("locks");
    first.create_directory(&dir).await.expect("mkdir");
    let path = format!("{dir}/locked.bin");
    first.write_file(&path, &[1u8; 4096]).await.expect("write");
    let options = OpenOptions::new().read(true).write(true);
    let a = first.open(&path, &options).await.expect("open a");
    let b = second.open(&path, &options).await.expect("open b");

    a.lock(0, 100, true).await.expect("lock");
    assert!(!b.try_lock(10, 10, true).await.expect("try lock"));
    assert!(b.try_lock(200, 10, true).await.expect("try lock elsewhere"));

    // A blocked lock is granted when the range is released...
    let waiter = {
        let second = second.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let c = second.open(&path, &OpenOptions::new().read(true).write(true)).await?;
            c.lock(50, 10, true).await?;
            c.unlock(50, 10).await?;
            c.close().await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "the lock must wait");
    a.unlock(0, 100).await.expect("unlock");
    tokio::time::timeout(Duration::from_secs(10), waiter)
        .await
        .expect("granted")
        .expect("join")
        .expect("lock after release");

    // ...and a dropped one is cancelled.
    a.lock(0, 100, true).await.expect("lock again");
    let result = tokio::time::timeout(Duration::from_millis(300), b.lock(0, 100, true)).await;
    assert!(result.is_err(), "still waiting");
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.unlock(0, 100).await.expect("unlock");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        a.try_lock(0, 100, true).await.expect("try lock"),
        "the cancelled lock was not granted"
    );
    a.unlock(0, 100).await.expect("unlock");

    b.close().await.expect("close b");
    a.close().await.expect("close a");
    first.remove_file(&path).await.expect("rm");
    first.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_dfs() {
    let Some(target) = target() else { return };
    let Some(dfs_path) = std::env::var("IRONSMB_TEST_DFS_PATH").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let address = target.address.clone();
    let resolver = DfsResolver::new(credentials_for(&target.user, &target.password), ClientConfig::default())
        .with_address_resolver(move |_| address.clone());

    let namespace = dfs_path.split(['\\', '/']).next().unwrap_or_default();
    let root = resolver
        .resolve(&format!("\\\\{}\\{namespace}", target.host))
        .await
        .expect("resolve the namespace root");
    assert!(root.tree.is_dfs(), "{namespace} is not a DFS share");

    let name = format!("{}.txt", unique_dir("dfs"));
    let resolved = resolver
        .resolve(&format!("\\\\{}\\{dfs_path}\\{name}", target.host))
        .await
        .expect("resolve the link");
    assert!(
        resolved
            .unc
            .to_ascii_lowercase()
            .contains(&target.share.to_ascii_lowercase()),
        "{} is not on {}",
        resolved.unc,
        target.share
    );
    assert_eq!(resolved.path, name);
    resolved
        .tree
        .write_file(&resolved.path, b"via dfs")
        .await
        .expect("write through the link");

    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    assert_eq!(tree.read_file(&name).await.expect("read through the share"), b"via dfs");
    tree.remove_file(&name).await.expect("rm");
}

#[tokio::test]
async fn remote_access_control_lists() {
    let Some(target) = target() else { return };
    let Some(tree) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("acl");
    tree.create_directory(&dir).await.expect("mkdir");
    let path = format!("{dir}/a.txt");
    tree.write_file(&path, b"x").await.expect("write");
    let options = OpenOptions::new().access(AccessMask::READ_CONTROL | AccessMask::WRITE_DAC);
    let file = tree.open(&path, &options).await.expect("open");
    let (owner, original) = parts_of(&file.security(EVERYTHING).await.expect("security"));
    assert!(!owner.is_empty() && !original.is_empty());
    file.set_security(SecurityInformation::DACL, with_list(1))
        .await
        .expect("set the list");
    // Samba has POSIX permissions, and makes a list of them.
    let changed = file.security(EVERYTHING).await.expect("security");
    let everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    assert!(changed.windows(everyone.len()).any(|part| part == everyone));
    let error = file
        .set_security(SecurityInformation::OWNER, changed)
        .await
        .expect_err("no WRITE_OWNER");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));
    file.close().await.expect("close");
    tree.remove_file(&path).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_list_shares() {
    let Some(target) = target() else { return };
    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    let shares = tree.session().list_shares().await.expect("list shares");
    let names: Vec<String> = shares.iter().map(|s| s.name.to_ascii_lowercase()).collect();
    assert!(names.contains(&target.share.to_ascii_lowercase()), "{names:?}");
    assert!(names.contains(&"ipc$".to_owned()), "{names:?}");
}

#[tokio::test]
async fn remote_change_notify() {
    use ironsmb_tokio::pdu::fscc::FileAction;

    let Some(target) = target() else { return };
    let Some(tree) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let Some(other) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("notify");
    tree.create_directory(&dir).await.expect("mkdir");
    let watcher = tree
        .watch(&dir, CompletionFilter::FILE_NAME | CompletionFilter::DIR_NAME, false)
        .await
        .expect("watch");
    // Start the watch, then let a cancelled request show that it survives a CANCEL.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), watcher.next())
            .await
            .is_err()
    );
    other
        .write_file(&format!(r"{dir}\created.txt"), b"x")
        .await
        .expect("write");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let changes = tokio::time::timeout_at(deadline, watcher.next())
            .await
            .expect("notification in time")
            .expect("change notify");
        if changes.overflow
            || changes
                .changes
                .iter()
                .any(|c| c.action == FileAction::ADDED && c.file_name.eq_ignore_ascii_case("created.txt"))
        {
            break;
        }
    }
    watcher.close().await.expect("close");
    tree.remove_file(&format!(r"{dir}\created.txt")).await.expect("delete");
    tree.remove_directory(&dir).await.expect("rmdir");
}

/// Outputs that fill their buffer exactly, fall one byte short or are cut (`STATUS_BUFFER_OVERFLOW`): the client
/// refuses any that is longer than was asked for, and real servers must never look like that.
#[tokio::test]
async fn remote_odd_sizes() {
    let Some(target) = target() else { return };
    for config in [
        ClientConfig {
            compress_data: true,
            ..ClientConfig::default()
        },
        ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default()
        },
        // At most 64 KiB for an output.
        ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_0_2),
    ] {
        let config = patient(config);
        let Some(tree) = connect(&target, config.clone()).await else {
            continue;
        };
        let Some(other) = connect(&target, config).await else {
            continue;
        };
        let dir = unique_dir("sizes");
        tree.create_directory(&dir).await.expect("mkdir");
        reads_of_odd_sizes(&tree, &dir).await;
        queries_of_odd_sizes(&tree, &dir).await;
        pipe_answers_of_odd_sizes(&tree).await;
        full_listings_and_notifications(&tree, &other, &dir).await;
        tree.remove_directory(&dir).await.expect("rmdir");
    }
}

async fn reads_of_odd_sizes(tree: &Tree, dir: &str) {
    // What any server reads at once.
    const MAX_READ: usize = 65536;

    let path = format!(r"{dir}\data.bin");
    for size in [
        1,
        7,
        4095,
        4096,
        4097,
        65535,
        65536,
        65537,
        (1 << 20) - 1,
        1 << 20,
        (3 << 20) + 13,
    ] {
        // Half of it compresses.
        let mut data = pattern(size, 3);
        data[..size / 2].fill(b'a');
        tree.write_file(&path, &data).await.expect("write");
        assert!(tree.read_file(&path).await.expect("read") == data, "{size}");
        let file = tree.open(&path, &OpenOptions::new().read(true)).await.expect("open");
        for (offset, length) in [(0, 1), (0, size), (size / 2, 4097), (size - 1, 65536), (size / 3, size)] {
            let length = length.min(MAX_READ);
            let part = file
                .read_at(offset as u64, u32::try_from(length).expect("length"))
                .await
                .expect("read a part");
            assert!(
                part == data[offset..size.min(offset + length)],
                "{size}: {length} at {offset}"
            );
        }
        file.close().await.expect("close");
    }
    tree.remove_file(&path).await.expect("rm");
}

async fn queries_of_odd_sizes(tree: &Tree, dir: &str) {
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;

    /// The output, or nothing when the server refuses the size with an error.
    fn output(what: &str, limit: u32, result: ironsmb_tokio::Result<Vec<u8>>) -> Option<Vec<u8>> {
        match result {
            Ok(output) => Some(output),
            Err(Error::Status { .. }) => None,
            Err(error) => panic!("{what} of at most {limit} bytes: {error}"),
        }
    }

    let path = format!(r"{dir}\a name of an odd length.bin");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open(&path, &options).await.expect("create");
    for (info_type, class) in [
        (InfoType::FILE, FileInformationClass::ALL.0),
        (InfoType::FILE, FileInformationClass::NETWORK_OPEN.0),
        (InfoType::FILE, FileInformationClass::STREAM.0),
        (InfoType::FILESYSTEM, FsInformationClass::VOLUME.0),
        (InfoType::FILESYSTEM, FsInformationClass::ATTRIBUTE.0),
    ] {
        let what = format!("{info_type:?} {class}");
        let whole = file.query_info(info_type, class, 65536).await.expect("query");
        let length = u32::try_from(whole.len()).expect("length");
        for limit in 1..=length + 9 {
            let part = output(&what, limit, file.query_info(info_type, class, limit).await);
            // A cut output may say how long the whole is; one with room is the whole.
            if limit >= length {
                assert_eq!(part.map(|p| p.len()), Some(whole.len()), "{what}: {limit}");
            }
        }
    }
    for limit in 0..40 {
        output(
            "resume key",
            limit,
            file.fsctl(fsctl::SRV_REQUEST_RESUME_KEY, Vec::new(), limit).await,
        );
        output(
            "snapshots",
            limit,
            file.fsctl(fsctl::SRV_ENUMERATE_SNAPSHOTS, Vec::new(), limit).await,
        );
    }

    // Three ranges of 16 bytes each, where the file system has sparse files.
    if file.fsctl(FSCTL_SET_SPARSE, Vec::new(), 0).await.is_ok() {
        for index in 0..3 {
            file.write_all_at(index << 22, &[1; 65536]).await.expect("write");
        }
        let all = [0_u64.to_le_bytes(), (1_u64 << 24).to_le_bytes()].concat();
        for limit in 0..=50 {
            let ranges = file.fsctl(FSCTL_QUERY_ALLOCATED_RANGES, all.clone(), limit).await;
            if let Some(ranges) = output("ranges", limit, ranges) {
                assert_eq!(ranges.len() % 16, 0);
                if limit >= 48 {
                    assert_eq!(ranges.len(), 48);
                }
            }
        }
    }
    file.close().await.expect("close");
    tree.remove_file(&path).await.expect("rm");
}

/// A pipe gives the answer in as many parts as it takes, all but the last with `STATUS_BUFFER_OVERFLOW`.
async fn pipe_answers_of_odd_sizes(tree: &Tree) {
    // A bind to srvsvc with NDR ([C706] 12.6.4.3).
    let mut bind = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0];
    bind.extend([0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0]);
    bind.extend([
        0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0,
    ]);
    bind.extend([
        0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0,
    ]);
    let ipc = tree.session().tree_connect("IPC$").await.expect("IPC$");
    for limit in [1, 7, 16, 17, 31, 32, 33, 66, 67, 68, 69, 70, 4096] {
        let pipe = ipc
            .open("srvsvc", &OpenOptions::new().read(true).write(true))
            .await
            .expect("open the pipe");
        let mut answer = pipe.transceive(bind.clone(), limit).await.expect("transceive");
        assert!(!answer.is_empty());
        let length = loop {
            if answer.len() >= 10 {
                break usize::from(u16::from_le_bytes([answer[8], answer[9]]));
            }
            answer.extend(pipe.read_at(0, limit).await.expect("read"));
        };
        while answer.len() < length {
            answer.extend(pipe.read_at(0, limit).await.expect("read"));
        }
        assert_eq!((answer.len(), answer[2]), (length, 12), "{limit}: not one bind_ack");
        pipe.close().await.expect("close");
    }
    ipc.disconnect().await.expect("disconnect");
}

/// Listings of several buffers, and notifications that fill theirs to the last bytes or overflow it.
async fn full_listings_and_notifications(tree: &Tree, other: &Tree, dir: &str) {
    let options = OpenOptions::new().write(true).create(true);
    // 412 bytes for each notification: 159 of them fit in 64 KiB, besides those of other lengths before.
    for (count, first) in [(158, 180), (159, 180), (160, 180), (159, 199), (420, 3)] {
        let watcher = tree
            .watch(dir, CompletionFilter::FILE_NAME, false)
            .await
            .expect("watch");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), watcher.next())
                .await
                .is_err()
        );
        let names: Vec<String> = (0..count)
            .map(|i| format!("{i:03}{}", "n".repeat(if i == 0 { first } else { 197 })))
            .collect();
        for name in &names {
            let file = other.open(&format!(r"{dir}\{name}"), &options).await.expect("create");
            file.close().await.expect("close");
        }
        let mut seen = Vec::new();
        while seen.len() < count {
            let changes = tokio::time::timeout(Duration::from_secs(10), watcher.next())
                .await
                .expect("notification in time")
                .expect("change notify");
            if changes.overflow {
                break;
            }
            seen.extend(changes.changes.into_iter().map(|c| c.file_name));
        }
        assert!(names.starts_with(&seen), "{count}: {} changes", seen.len());
        watcher.close().await.expect("close");

        let mut listed: Vec<String> = tree
            .list_directory(dir)
            .await
            .expect("list")
            .into_iter()
            .map(|e| e.file_name)
            .collect();
        listed.sort();
        assert!(listed == names, "{count}: {} entries", listed.len());
        for name in &names {
            tree.remove_file(&format!(r"{dir}\{name}")).await.expect("rm");
        }
    }
}

#[tokio::test]
async fn remote_leases_and_oplocks() {
    use ironsmb_tokio::pdu::fscc::OplockLevel;
    use ironsmb_tokio::pdu::oplock::LeaseState;
    use ironsmb_tokio::{Break, Caching};

    let Some(target) = target() else { return };
    let Some(holder) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let other = connect(&target, ClientConfig::default())
        .await
        .expect("second connection");
    let dir = unique_dir("leases");
    holder.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\cached.txt");
    holder.write_file(&path, b"cached").await.expect("write");
    let options = OpenOptions::new().read(true).write(true);

    for (name, open) in [
        ("lease", options.clone().lease(LeaseState::RWH)),
        ("oplock", options.clone().oplock(OplockLevel::BATCH)),
    ] {
        let mut breaks = holder.session().client().breaks();
        let cached = holder.open(&path, &open).await.expect("open");
        let granted = cached.caching();
        assert_ne!(granted, Caching::None, "{name}: nothing granted");
        // Another connection's open breaks write caching; the open completes once the client acknowledges.
        let started = std::time::Instant::now();
        let second = other.open(&path, &options).await.expect("second open");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{name}: break not acknowledged"
        );
        if granted.lease_state().contains(LeaseState::WRITE) {
            let notice = tokio::time::timeout(Duration::from_secs(5), breaks.recv())
                .await
                .expect("break in time")
                .expect("break");
            match notice {
                Break::Lease { new, .. } => assert!(!new.contains(LeaseState::WRITE), "{name}: {new:?}"),
                Break::Oplock { new_level, .. } => {
                    assert!(matches!(new_level, OplockLevel::II | OplockLevel::NONE), "{name}");
                }
            }
            assert!(!cached.caching().lease_state().contains(LeaseState::WRITE), "{name}");
        }
        second.close().await.expect("close");
        cached.close().await.expect("close");
    }
    holder.remove_file(&path).await.expect("delete");
    holder.remove_directory(&dir).await.expect("rmdir");
}

/// Directory leases, when the server grants them: another client's new entry breaks read caching, the holder's
/// own (through a leased open naming the directory's lease as its parent) does not.
#[tokio::test]
async fn remote_directory_leases() {
    use ironsmb_tokio::Break;
    use ironsmb_tokio::pdu::oplock::LeaseState;

    let Some(target) = target() else { return };
    let Some(holder) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    if !holder.session().client().connection_info().supports_directory_leasing() {
        // The server does not grant directory leases.
        return;
    }
    let other = connect(&target, ClientConfig::default())
        .await
        .expect("second connection");
    let dir = unique_dir("dirlease");
    holder.create_directory(&dir).await.expect("mkdir");
    let mut breaks = holder.session().client().breaks();
    let directory = holder
        .open(
            &dir,
            &OpenOptions::new().read(true).directory(true).lease(LeaseState::RWH),
        )
        .await
        .expect("open the directory");
    let granted = directory.caching().lease_state();
    assert!(granted.contains(LeaseState::READ), "{granted:?}");
    assert!(!granted.contains(LeaseState::WRITE), "{granted:?}");

    let own_path = format!(r"{dir}\own.txt");
    let own = holder
        .open(
            &own_path,
            &OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .lease(LeaseState::RWH),
        )
        .await
        .expect("create through the holder");
    own.write_all_at(0, b"mine").await.expect("write");
    own.close().await.expect("close");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), breaks.recv())
            .await
            .is_err(),
        "the holder's own change broke its directory lease"
    );

    let theirs = format!(r"{dir}\theirs.txt");
    other.write_file(&theirs, b"theirs").await.expect("other create");
    let notice = tokio::time::timeout(Duration::from_secs(5), breaks.recv())
        .await
        .expect("break in time")
        .expect("break");
    let Break::Lease { new, .. } = notice else {
        panic!("lease break expected: {notice:?}");
    };
    assert_eq!(new, LeaseState::empty());
    directory.close().await.expect("close");
    holder.remove_file(&own_path).await.expect("rm");
    holder.remove_file(&theirs).await.expect("rm");
    holder.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_durable_handles() {
    use ironsmb_tokio::pdu::fscc::OplockLevel;
    use ironsmb_tokio::pdu::oplock::LeaseState;

    let Some(target) = target() else { return };
    let Some(setup) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("durable");
    setup.create_directory(&dir).await.expect("mkdir");
    let options = OpenOptions::new().read(true).write(true).create(true).durable(true);
    let credentials = credentials_for(&target.user, &target.password);

    for (name, dialect, open) in [
        ("lease_v2", Dialect::SMB_3_1_1, options.clone().lease(LeaseState::RWH)),
        (
            "batch_v2",
            Dialect::SMB_3_1_1,
            options.clone().oplock(OplockLevel::BATCH),
        ),
        ("lease_v1", Dialect::SMB_2_1, options.clone().lease(LeaseState::RWH)),
    ] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        if connect(&target, config.clone()).await.is_none() {
            continue;
        }
        let path = format!(r"{dir}\{name}.txt");
        let (client, relay) = severable_client(tcp(&target.address).await, &target.host, config.clone()).await;
        let session = client.authenticate(&credentials).await.expect("authenticate");
        let tree = session.tree_connect(&target.share).await.expect("tree connect");
        let file = tree.open(&path, &open).await.expect("open");
        let handle = file.durable_handle().unwrap_or_else(|| panic!("{name}: not durable"));
        assert_eq!(handle.is_v2(), dialect.is_smb3(), "{name}");
        file.write_all_at(0, b"before ").await.expect("write");
        relay.sever();

        // The server keeps the open for this client's next connection.
        let tree = connect(&target, config).await.expect("reconnect");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let file = loop {
            match tree.reconnect(&handle).await {
                Ok(file) => break file,
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("{name}: reconnect: {error}"),
            }
        };
        file.write_all_at(7, b"after").await.expect("write after reconnection");
        assert_eq!(file.read_to_end().await.expect("read"), b"before after", "{name}");
        file.close().await.expect("close");
        setup.remove_file(&path).await.expect("remove");
    }
    setup.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_multichannel() {
    let Some(target) = target() else { return };
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_1_1);
    let client = match Client::connect(target.address.as_str(), &target.host, config).await {
        Ok(client) => client,
        Err(error) if error.status() == Some(NtStatus::NOT_SUPPORTED) => return,
        Err(error) => panic!("connect: {error}"),
    };
    if !client.connection_info().supports_multichannel() {
        assert!(!all_dialects_required(), "the server does not offer multichannel");
        return;
    }
    let session = client
        .authenticate(&credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate");
    let interfaces = session.network_interfaces().await.expect("network interfaces");
    assert!(!interfaces.is_empty(), "no network interface");

    // The interfaces may not be reachable from here (a container's): bind through the address used so far.
    let address = tokio::net::lookup_host(target.address.as_str())
        .await
        .expect("resolve")
        .next()
        .expect("an address");
    session.add_channel(address).await.expect("add a channel");
    session.add_channel(address).await.expect("add a channel");
    assert_eq!(session.channel_count(), 3);

    let tree = session.tree_connect(&target.share).await.expect("tree connect");
    let dir = unique_dir("multichannel");
    tree.create_directory(&dir).await.expect("mkdir");
    for i in 0..6u8 {
        let path = format!(r"{dir}\file{i}.bin");
        let data = pattern(150_000 + usize::from(i), i);
        tree.write_file(&path, &data).await.expect("write");
        assert!(tree.read_file(&path).await.expect("read") == data, "{path}");
        tree.remove_file(&path).await.expect("remove");
    }
    tree.remove_directory(&dir).await.expect("rmdir");

    // Asked again, the server reports the same interfaces: channels on one of them stay.
    let refresh = session.refresh_channels(3).await.expect("refresh channels");
    if interfaces.iter().any(|i| i.address.ip() == address.ip()) {
        assert_eq!(refresh.removed, 0);
        assert_eq!(session.channel_count(), 3);
    }
    session.logoff().await.expect("logoff");
}

/// Large transfers while requests wait at the server, which grants credits as it likes.
#[tokio::test]
async fn remote_transfers_while_watching() {
    let Some(target) = target() else { return };
    let mut tested = 0;
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        let dir = unique_dir("watching");
        tree.create_directory(&dir).await.expect("mkdir");
        let mut watchers = Vec::new();
        for _ in 0..3 {
            let watcher = tree.watch(&dir, CompletionFilter::SECURITY, false).await;
            watchers.push(watcher.expect("watch"));
        }
        let data = pattern(20_000_000, 3);
        let transfers = async |name: &str| {
            let path = format!(r"{dir}\{name}");
            tree.write_file(&path, &data).await.expect("write");
            assert!(tree.read_file(&path).await.expect("read") == data);
            tree.remove_file(&path).await.expect("remove");
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(transfers("a.bin"), transfers("b.bin"));
        })
        .await
        .expect("no wait for the watches");
        for watcher in watchers {
            watcher.close().await.expect("close");
        }
        tree.remove_directory(&dir).await.expect("rmdir");
        tested += 1;
    }
    assert!(tested > 0, "the server accepted no dialect");
}

/// Deletes a directory with its content, as an application does: what a junction shows is not in it, and stays.
async fn remove_tree(tree: &Tree, path: &str) {
    for entry in tree.list_directory(path).await.expect("list") {
        let child = format!(r"{path}\{}", entry.file_name);
        if !entry.file_attributes.contains(FileAttributes::DIRECTORY) {
            tree.remove_file(&child).await.expect("rm");
        } else if entry.file_attributes.contains(FileAttributes::REPARSE_POINT) {
            tree.remove_directory(&child).await.expect("rmdir of a link");
        } else {
            Box::pin(remove_tree(tree, &child)).await;
        }
    }
    tree.remove_directory(path).await.expect("rmdir");
}

/// What a file manager does: uploads that nobody else opens meanwhile, conflicts, downloads, renames, and directories
/// deleted with their content. With `IRONSMB_TEST_SHARE_PATH`, the path of the share on the server (`C:\data`), a
/// junction is in one of them.
#[tokio::test]
async fn remote_file_management() {
    let Some(target) = target() else { return };
    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    let other = connect(&target, ClientConfig::default()).await.expect("connect");
    let dir = unique_dir("manages");
    tree.create_directory_all(&format!(r"{dir}\sub\deep"))
        .await
        .expect("mkdir");
    let path = format!(r"{dir}\sub\a.bin");
    let data = pattern(20_000_003, 6);
    let alone = OpenOptions::new()
        .write(true)
        .directory(false)
        .share(ShareAccess::empty());
    let replaced = alone.clone().create(true).truncate(true);
    for options in [alone.clone().create_new(true), replaced] {
        let file = tree.open(&path, &options).await.expect("open");
        let error = other.read_file(&path).await.expect_err("in use");
        assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION));
        for (index, part) in data.chunks(1 << 20).enumerate() {
            file.write_all_at((index as u64) << 20, part).await.expect("write");
        }
        file.close().await.expect("close");
    }
    let error = tree.open(&path, &alone.create_new(true)).await.expect_err("it exists");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION));

    let shared = OpenOptions::new().read(true).share(ShareAccess::READ);
    let file = tree.open(&path, &shared).await.expect("open");
    let error = other
        .open(&path, &OpenOptions::new().write(true))
        .await
        .expect_err("only read meanwhile");
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION));
    let mut read = Vec::new();
    loop {
        let part = file.read_at(read.len() as u64, 1 << 20).await.expect("read");
        if part.is_empty() {
            break;
        }
        read.extend(part);
    }
    assert!(read == data);
    file.close().await.expect("close");

    let new = format!("{path}.new");
    tree.write_file(&new, b"saved").await.expect("write");
    let error = tree.rename(&new, &path, false).await.expect_err("it exists");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    tree.rename(&new, &path, true).await.expect("replace");
    assert_eq!(other.read_file(&path).await.expect("read"), b"saved");
    tree.rename(&format!(r"{dir}\sub"), &format!(r"{dir}\moved"), false)
        .await
        .expect("rename a directory");

    if let Ok(root) = std::env::var("IRONSMB_TEST_SHARE_PATH") {
        tree.create_directory(&format!(r"{dir}\kept")).await.expect("mkdir");
        tree.write_file(&format!(r"{dir}\kept\a.txt"), b"kept")
            .await
            .expect("write");
        // A mount point ([MS-FSCC] 2.1.2.5).
        let name: Vec<u8> = format!(r"\??\{root}\{dir}\kept")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let length = name.len() as u16;
        let mut point = 0xA000_0003_u32.to_le_bytes().to_vec();
        for field in [length + 12, 0, 0, length, length + 2, 0] {
            point.extend(field.to_le_bytes());
        }
        point.extend(name);
        point.extend([0; 4]);
        let options = OpenOptions::new().write(true).create(true).directory(true).link(true);
        let link = tree
            .open(&format!(r"{dir}\moved\deep\link"), &options)
            .await
            .expect("open");
        link.fsctl(fsctl::SET_REPARSE_POINT, point, 0).await.expect("junction");
        link.close().await.expect("close");
        let shown = tree.read_file(&format!(r"{dir}\moved\deep\link\a.txt")).await;
        assert_eq!(shown.expect("read"), b"kept");
        remove_tree(&tree, &format!(r"{dir}\moved")).await;
        let kept = tree.read_file(&format!(r"{dir}\kept\a.txt")).await;
        assert_eq!(kept.expect("read"), b"kept");
    }
    remove_tree(&tree, &dir).await;
    assert!(!other.exists(&dir).await.expect("exists"));
}

/// The server copies files itself: with `IRONSMB_TEST_COPY_SIZE` (bytes), one of that size.
#[tokio::test]
async fn remote_server_side_copies() {
    let Some(target) = target() else { return };
    let size = std::env::var("IRONSMB_TEST_COPY_SIZE")
        .ok()
        .and_then(|s| s.parse().ok());
    let mut tested = 0;
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        let dir = unique_dir("copies");
        tree.create_directory(&dir).await.expect("mkdir");
        let (from, to) = (format!(r"{dir}\a.bin"), format!(r"{dir}\b.bin"));
        // More than one request copies.
        let data = pattern(40_000_001, 9);
        tree.write_file(&from, &data).await.expect("write");
        let mut seen = Vec::new();
        tree.copy_file_with(&from, &to, false, |bytes| seen.push(bytes))
            .await
            .expect("copy");
        assert!(
            seen.len() > 1 && seen.is_sorted() && seen.last() == Some(&40_000_001),
            "{seen:?}"
        );
        assert!(tree.read_file(&to).await.expect("read") == data);

        let error = tree.copy_file(&from, &to, false).await.expect_err("it exists");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
        let error = tree.copy_file(&to, &to, true).await.expect_err("itself");
        assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION));
        assert!(tree.read_file(&to).await.expect("read") == data);

        tree.write_file(&from, b"short").await.expect("write");
        tree.copy_file(&from, &to, true).await.expect("replace");
        assert_eq!(tree.read_file(&to).await.expect("read"), b"short");
        tree.write_file(&from, b"").await.expect("write");
        tree.copy_file(&from, &to, true).await.expect("nothing to copy");
        assert_eq!(tree.read_file(&to).await.expect("read"), b"");
        tree.remove_file(&to).await.expect("rm");

        tree.write_file(&from, &data).await.expect("write");
        crate::copy::leave_halfway(&tree, &from, &to).await;
        crate::copy::until_gone(&tree, &to).await;

        if let Some(size) = size.filter(|_| dialect == Dialect::SMB_3_1_1) {
            let big = tree.open(&from, &OpenOptions::new().write(true)).await.expect("open");
            big.set_len(size).await.expect("grow");
            big.write_all_at(size - 5, b"ended").await.expect("write");
            big.close().await.expect("close");
            tree.copy_file(&from, &to, false).await.expect("copy");
            let copy = tree.open(&to, &OpenOptions::new().read(true)).await.expect("open");
            assert_eq!(copy.metadata().await.expect("metadata").end_of_file, size);
            assert_eq!(copy.read_at(0, 1000).await.expect("read"), data[..1000]);
            assert_eq!(copy.read_at(size - 5, 10).await.expect("read"), b"ended");
            copy.close().await.expect("close");
            tree.remove_file(&to).await.expect("rm");
        }
        tree.remove_file(&from).await.expect("rm");
        tree.remove_directory(&dir).await.expect("rmdir");
        tested += 1;
    }
    assert!(tested > 0, "the server accepted no dialect");
}

/// The closings of callers that leave are made, on a connection that stays. With `IRONSMB_TEST_LINGER` (seconds) it
/// stays that long, to look at what the server has open.
#[tokio::test]
async fn remote_closings_whose_callers_leave() {
    let Some(target) = target() else { return };
    let other = connect(&target, ClientConfig::default()).await.expect("connect");
    let dir = unique_dir("closings");
    other.create_directory(&dir).await.expect("mkdir");
    let mut clients = Vec::new();
    for closing in ["file", "tree", "session"] {
        let stream = tcp(&target.address).await;
        let (client, gate) = crate::local::gated_client(stream, &target.host).await;
        let session = client
            .authenticate(&credentials_for(&target.user, &target.password))
            .await
            .expect("authenticate");
        let tree = session.tree_connect(&target.share).await.expect("tree connect");
        let inside = format!("{dir}/");
        crate::local::closes_though_the_caller_leaves(closing, &client, &tree, &inside, &gate, &other).await;
        // A referral given up at any point leaves no IPC$ connected.
        if closing == "file" {
            for micros in [0, 300, 1000, 3000] {
                let referral = session.dfs_referral("\\\\server\\share");
                let _ = tokio::time::timeout(Duration::from_micros(micros), referral).await;
            }
            client.echo().await.expect("the connection goes on");
        }
        clients.push((client, tree));
    }
    if let Some(linger) = std::env::var("IRONSMB_TEST_LINGER").ok().and_then(|s| s.parse().ok()) {
        tokio::time::sleep(Duration::from_secs(linger)).await;
    }
    drop(clients);
    for name in ["alone.bin", "big.bin"] {
        other.remove_file(&format!("{dir}/{name}")).await.expect("rm");
    }
    other.remove_directory(&dir).await.expect("rmdir");
}

/// A client that is dropped while it writes leaves nothing open on the server, whatever was on its way.
#[tokio::test]
async fn remote_dropped_clients_leave_nothing_open() {
    let Some(target) = target() else { return };
    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    let dir = unique_dir("dropped");
    tree.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\file.bin");
    let alone = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share(ShareAccess::empty());
    for millis in [1, 20, 60] {
        let leaving = connect(&target, ClientConfig::default()).await.expect("connect");
        let file = leaving.open(&path, &alone).await.expect("open");
        let data = pattern(40_000_000, 3);
        let writing = tokio::time::timeout(Duration::from_millis(millis), file.write_all_at(0, &data)).await;
        assert!(writing.is_err(), "still writing");
        drop((file, leaving));
        let reopened = async {
            loop {
                match tree.open(&path, &alone).await {
                    Ok(file) => break file.close().await.expect("close"),
                    Err(error) => assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}"),
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), reopened)
            .await
            .expect("the file is closed");
    }
    tree.remove_file(&path).await.expect("remove");
    tree.remove_directory(&dir).await.expect("rmdir");
}

/// Reauthentications over two channels, one of which is then lost with the reauthentication on it.
#[tokio::test]
async fn remote_reauthentication_over_channels() {
    let Some(target) = target() else { return };
    let lose = std::sync::Arc::new(tokio::sync::Notify::new());
    let stream = crate::multichannel::fragile(tcp(&target.address).await, std::sync::Arc::clone(&lose));
    let client = Client::connect_stream(stream, &target.host, patient(ClientConfig::default()))
        .await
        .expect("connect");
    if !client.connection_info().supports_multichannel() {
        return;
    }
    let session = client
        .authenticate(&credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate");
    let address = tokio::net::lookup_host(target.address.as_str())
        .await
        .expect("resolve")
        .next()
        .expect("an address");
    session.add_channel(address).await.expect("add a channel");
    let tree = session.tree_connect(&target.share).await.expect("tree connect");
    let dir = unique_dir("reauthenticated");
    tree.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\file.bin");
    let data = pattern(3_000_000, 4);
    for lost in [false, true] {
        if lost {
            lose.notify_one();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The channels take turns: one of the two meets the loss.
        for _ in 0..2 {
            session.reauthenticate().await.expect("reauthenticate");
        }
        crate::multichannel::wait_for_channels(&session, if lost { 1 } else { 2 }).await;
        tree.write_file(&path, &data).await.expect("write");
        assert!(tree.read_file(&path).await.expect("read") == data);
    }
    tree.remove_file(&path).await.expect("remove");
    tree.remove_directory(&dir).await.expect("rmdir");
    session.logoff().await.expect("logoff");
}

/// A watch and a lock that wait in a session end with it, and the other session of the connection goes on.
#[tokio::test]
async fn remote_logoff_while_requests_wait() {
    let Some(target) = target() else { return };
    for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
        let config = ClientConfig {
            encryption,
            ..patient(ClientConfig::default())
        };
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        let dir = unique_dir("logoff");
        tree.create_directory(&dir).await.expect("mkdir");
        let path = format!(r"{dir}\locked.bin");
        let options = OpenOptions::new().read(true).write(true).create(true);
        let held = tree.open(&path, &options).await.expect("open");
        held.lock(0, 1, true).await.expect("lock");

        let ending = tree
            .session()
            .client()
            .authenticate(&credentials_for(&target.user, &target.password))
            .await
            .expect("a second session");
        let other = ending.tree_connect(&target.share).await.expect("tree connect");
        let watcher = other
            .watch(&dir, CompletionFilter::FILE_NAME, false)
            .await
            .expect("watch");
        let file = other.open(&path, &options).await.expect("open");
        let watching = tokio::spawn(async move { watcher.next().await });
        let locking = tokio::spawn(async move { file.lock(0, 1, true).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!watching.is_finished() && !locking.is_finished(), "they wait");
        ending.logoff().await.expect("logoff");
        let ended = tokio::time::timeout(Duration::from_secs(20), async { (watching.await, locking.await) });
        let (watching, locking) = ended.await.expect("they end");
        assert!(watching.expect("task").is_err(), "{encryption:?}");
        assert!(locking.expect("task").is_err(), "{encryption:?}");

        // Whatever the server still sends for them comes by now.
        tokio::time::sleep(Duration::from_millis(500)).await;
        held.write_all_at(0, b"still here").await.expect("write");
        held.close().await.expect("close");
        tree.remove_file(&path).await.expect("remove");
        tree.remove_directory(&dir).await.expect("rmdir");
    }
}

/// Channels on the interfaces the server reports (those reachable from here), then requests lost with a
/// severed channel replayed on another one, which the server accepts with the new ChannelSequence.
#[tokio::test]
async fn remote_interfaces_and_replay() {
    let Some(target) = target() else { return };
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_1_1);
    let client = match Client::connect(target.address.as_str(), &target.host, config.clone()).await {
        Ok(client) => client,
        Err(error) if error.status() == Some(NtStatus::NOT_SUPPORTED) => return,
        Err(error) => panic!("connect: {error}"),
    };
    if !client.connection_info().supports_multichannel() {
        return;
    }
    let credentials = credentials_for(&target.user, &target.password);
    let session = client.authenticate(&credentials).await.expect("authenticate");
    let added = session.connect_interfaces(4).await.expect("connect interfaces");
    assert_eq!(session.channel_count(), 1 + added.len());
    let tree = session.tree_connect(&target.share).await.expect("tree connect");
    let dir = unique_dir("interfaces");
    tree.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\spread.bin");
    let data = pattern(2_000_000, 6);
    tree.write_file(&path, &data).await.expect("write");
    assert!(tree.read_file(&path).await.expect("read") == data);
    tree.remove_file(&path).await.expect("rm");
    session.logoff().await.expect("logoff");

    // Replay: the first channel goes in the middle of writes.
    let (primary, relay) = severable_client(tcp(&target.address).await, &target.host, config).await;
    let session = primary.authenticate(&credentials).await.expect("authenticate");
    let address = tokio::net::lookup_host(target.address.as_str())
        .await
        .expect("resolve")
        .next()
        .expect("an address");
    session.add_channel(address).await.expect("add a channel");
    let tree = session.tree_connect(&target.share).await.expect("tree connect");
    let path = format!(r"{dir}\replayed.bin");
    let file = std::sync::Arc::new(
        tree.open(&path, &OpenOptions::new().read(true).write(true).create(true))
            .await
            .expect("open"),
    );
    let block = 16 * 1024;
    let count = 128;
    let data = pattern(block * count, 7);
    let mut writes = tokio::task::JoinSet::new();
    let mut relay = Some(relay);
    for i in 0..count {
        let file = std::sync::Arc::clone(&file);
        let chunk = data[i * block..(i + 1) * block].to_vec();
        writes.spawn(async move { file.write_all_at((i * block) as u64, &chunk).await });
        if i == count / 4
            && let Some(relay) = relay.take()
        {
            relay.sever();
        }
    }
    while let Some(result) = writes.join_next().await {
        result.expect("task").expect("write");
    }
    assert!(file.read_to_end().await.expect("read") == data);
    assert_eq!(session.channel_sequence(), 1);
    let file = std::sync::Arc::into_inner(file).expect("the writes ended");
    file.close().await.expect("close");
    tree.remove_file(&path).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
}

/// Durable handles reclaimed on their own after the connection is lost, on SMB 2.1 and 3.x.
#[tokio::test]
async fn remote_automatic_reclaim() {
    use ironsmb_tokio::pdu::oplock::LeaseState;

    let Some(target) = target() else { return };
    let address = tokio::net::lookup_host(target.address.as_str())
        .await
        .expect("resolve")
        .next()
        .expect("an address");
    let credentials = credentials_for(&target.user, &target.password);
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (client, relay) = severable_client(tcp(&target.address).await, &target.host, config).await;
        let client = client.with_reconnect_address(address);
        let session = client.authenticate(&credentials).await.expect("authenticate");
        let tree = session.tree_connect(&target.share).await.expect("tree connect");
        let dir = unique_dir("reclaim");
        tree.create_directory(&dir).await.expect("mkdir");
        let path = format!(r"{dir}\durable.bin");
        let options = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .lease(LeaseState::RWH)
            .durable(true);
        let file = tree.open(&path, &options).await.expect("open");
        assert!(file.durable_handle().is_some(), "{dialect:?}: not durable");
        file.write_all_at(0, b"before").await.expect("write");
        let old_id = file.file_id();

        relay.sever();
        file.write_all_at(6, b" and after").await.expect("write after the loss");
        assert_eq!(
            file.read_to_end().await.expect("read"),
            b"before and after",
            "{dialect:?}"
        );
        assert_ne!(file.file_id(), old_id, "{dialect:?}");
        let tree = file.tree();
        file.close().await.expect("close");
        tree.remove_file(&path).await.expect("rm");
        tree.remove_directory(&dir).await.expect("rmdir");
    }
}

/// A domain-based namespace: `IRONSMB_TEST_DFS_DOMAIN_PATH` is `domain\\namespace\\link`, where the link leads to
/// the test share. The domain and its DCs are reached through DNS.
#[tokio::test]
async fn remote_domain_dfs() {
    let Some(target) = target() else { return };
    let Some(dfs_path) = std::env::var("IRONSMB_TEST_DFS_DOMAIN_PATH")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let resolver = DfsResolver::new(credentials_for(&target.user, &target.password), ClientConfig::default());
    let mut parts = dfs_path.splitn(3, ['\\', '/']);
    let (domain, namespace) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    let root = resolver
        .resolve(&format!("\\\\{domain}\\{namespace}"))
        .await
        .expect("resolve the namespace root");
    assert!(root.tree.is_dfs(), "{} is not a DFS root", root.unc);
    assert!(
        !root
            .unc
            .to_ascii_lowercase()
            .starts_with(&format!("\\\\{}\\", domain.to_ascii_lowercase())),
        "{} still names the domain",
        root.unc
    );

    let name = format!("{}.txt", unique_dir("domain-dfs"));
    let resolved = resolver
        .resolve(&format!("\\\\{dfs_path}\\{name}"))
        .await
        .expect("resolve the link");
    assert_eq!(resolved.path, name);
    resolved
        .tree
        .write_file(&resolved.path, b"via domain dfs")
        .await
        .expect("write through the link");
    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    assert_eq!(
        tree.read_file(&name).await.expect("read through the share"),
        b"via domain dfs"
    );
    // Again, from the referral cache: the same share.
    let again = resolver
        .resolve(&format!("\\\\{dfs_path}\\{name}"))
        .await
        .expect("resolve the link again");
    assert_eq!(again.unc, resolved.unc);
    assert_eq!(
        again.tree.read_file(&again.path).await.expect("read through the link"),
        b"via domain dfs"
    );
    tree.remove_file(&name).await.expect("rm");
}

/// SMB over QUIC to `IRONSMB_TEST_QUIC` (`host` or `host:port`, port 443 by default; the host must be the name
/// in the server's certificate), trusting `IRONSMB_TEST_QUIC_CA` (PEM or DER, or a path to one) on top of the
/// system's roots.
#[tokio::test]
async fn remote_quic() {
    let Some(target) = target() else { return };
    let Some(quic) = std::env::var("IRONSMB_TEST_QUIC").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let (host, address) = match quic.rsplit_once(':') {
        Some((host, _)) if !host.contains(':') => (host.to_owned(), quic.clone()),
        _ => (quic.clone(), format!("{quic}:{}", ironsmb_tokio::quic::DEFAULT_PORT)),
    };
    let mut options = ironsmb_tokio::QuicOptions::default();
    if let Some(ca) = std::env::var("IRONSMB_TEST_QUIC_CA").ok().filter(|s| !s.is_empty()) {
        let ca = if ca.starts_with("-----BEGIN") {
            ca.into_bytes()
        } else {
            std::fs::read(&ca).unwrap_or_else(|e| panic!("cannot read the QUIC CA: {e}"))
        };
        options = options.with_ca_certificate(ca);
    }
    let credentials = credentials_for(&target.user, &target.password);
    // Offering QUIC's security in place of SMB encryption (SMB2_TRANSPORT_CAPABILITIES) too: whether the server
    // accepts depends on its configuration, and an accepted offer leaves the session unencrypted.
    let cases = [
        (EncryptionMode::Disabled, false),
        (EncryptionMode::Required, false),
        (EncryptionMode::Auto, true),
    ];
    for (encryption, offer) in cases {
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default()
        };
        let options = options.clone().with_accept_transport_security(offer);
        let client = Client::connect_quic(address.as_str(), &host, config, &options)
            .await
            .expect("connect over QUIC");
        assert_eq!(client.connection_info().dialect, Dialect::SMB_3_1_1);
        let accepted = client.connection_info().accept_transport_security;
        assert!(offer || !accepted);
        let session = client.authenticate(&credentials).await.expect("authenticate");
        if accepted {
            assert!(!session.is_encrypted());
        }
        let tree = session.tree_connect(&target.share).await.expect("tree connect");
        let dir = unique_dir("quic");
        tree.create_directory(&dir).await.expect("mkdir");
        let path = format!(r"{dir}\over-quic.bin");
        let data = pattern(2_500_000, 9);
        tree.write_file(&path, &data).await.expect("write");
        assert!(tree.read_file(&path).await.expect("read") == data, "{encryption:?}");
        tree.remove_file(&path).await.expect("rm");
        tree.remove_directory(&dir).await.expect("rmdir");
        session.logoff().await.expect("logoff");
    }
}

/// Nobody, and a user that the server does not know: `IRONSMB_TEST_GUEST_SERVER` (`host:port`) lets both into
/// `IRONSMB_TEST_GUEST_SHARE`.
#[tokio::test]
async fn remote_anonymous_and_guest() {
    let Some(server) = std::env::var("IRONSMB_TEST_GUEST_SERVER")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    init_tracing();
    let share = std::env::var("IRONSMB_TEST_GUEST_SHARE").expect("IRONSMB_TEST_GUEST_SHARE is not set");
    let host = server.rsplit_once(':').map_or(server.as_str(), |(host, _)| host);
    for dialect in Dialect::ALL {
        for credentials in [Credentials::anonymous(), credentials_for("no-such-user", "")] {
            let config = ClientConfig::default().with_dialect_range(dialect, dialect);
            let client = Client::connect(server.as_str(), host, config).await.expect("connect");
            let session = client.authenticate(&credentials).await.expect("authenticate");
            let info = session.info();
            assert!(info.keys.is_none());
            assert!(info.is_guest() || (credentials.anonymous && info.is_anonymous()));
            let shares = session.list_shares().await.expect("shares");
            assert!(shares.iter().any(|s| s.name == share), "{shares:?}");
            let tree = session.tree_connect(&share).await.expect("tree connect");
            let path = unique_dir("nobody");
            tree.write_file(&path, b"from nobody").await.expect("write");
            assert_eq!(tree.read_file(&path).await.expect("read"), b"from nobody");
            tree.remove_file(&path).await.expect("remove");
            session.logoff().await.expect("logoff");
        }
    }
}

/// Kerberos only (no NTLM fallback), with the KDC reached directly and through a KDC proxy.
#[tokio::test]
async fn remote_kerberos() {
    let Some(server) = std::env::var("IRONSMB_TEST_KERBEROS_SERVER")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    init_tracing();
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (user, password) = (var("IRONSMB_TEST_KERBEROS_USER"), var("IRONSMB_TEST_KERBEROS_PASSWORD"));
    let (spn, share) = (var("IRONSMB_TEST_KERBEROS_SPN"), var("IRONSMB_TEST_KERBEROS_SHARE"));
    let host = server
        .rsplit_once(':')
        .map_or(server.as_str(), |(host, _)| host)
        .to_owned();

    for kdc_url in var("IRONSMB_TEST_KDC_URLS").split(',') {
        let mut credentials = Credentials::new(&user, &password).with_package(SspiPackage::Kerberos);
        credentials.backend = SspiBackend::Portable;
        credentials.kdc_url = Some(kdc_url.to_owned());
        credentials.spn = Some(spn.clone());
        // Signing, then encryption, with keys derived from the Kerberos session key.
        for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
            let config = ClientConfig {
                encryption,
                ..ClientConfig::default()
            };
            let client = Client::connect(server.as_str(), &host, config).await.expect("connect");
            let session = client
                .authenticate(&credentials)
                .await
                .unwrap_or_else(|error| panic!("Kerberos through {kdc_url}: {error}"));
            let tree = session.tree_connect(&share).await.expect("tree connect");
            let path = unique_dir("kerberos");
            let data = pattern(100_000, 3);
            tree.write_file(&path, &data).await.expect("write");
            assert!(tree.read_file(&path).await.expect("read") == data, "{kdc_url}");
            tree.remove_file(&path).await.expect("remove");
            session.logoff().await.expect("logoff");
        }
    }
}

/// Windows' own SSPI by NTLM, by Kerberos, and by what it chooses: with the account, and with
/// `IRONSMB_TEST_SYSTEM_CURRENT_USER=1` as the user of this process.
#[cfg(windows)]
#[tokio::test]
async fn remote_system_sspi() {
    let Some(target) = target() else { return };
    // Kerberos needs a server of a domain, by its full name, and an account with the DNS name of the domain when this
    // machine is not in it.
    let is_set = |name| std::env::var(name).is_ok_and(|value| value == "1");
    let mut accounts = Vec::new();
    if is_set("IRONSMB_TEST_SYSTEM_SSPI") {
        accounts.push(Credentials {
            backend: SspiBackend::System,
            ..Credentials::new(&target.user, &target.password)
        });
    }
    if is_set("IRONSMB_TEST_SYSTEM_CURRENT_USER") {
        accounts.push(Credentials::current_user());
    }
    for account in accounts {
        for package in [SspiPackage::Ntlm, SspiPackage::Kerberos, SspiPackage::Negotiate] {
            for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
                let name = format!("{package:?}, {encryption:?}, {account:?}");
                let config = ClientConfig {
                    encryption,
                    ..ClientConfig::default()
                };
                let client = Client::connect(target.address.as_str(), &target.host, config)
                    .await
                    .expect("connect");
                let session = client
                    .authenticate(&account.clone().with_package(package))
                    .await
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                let tree = session.tree_connect(&target.share).await.expect("tree connect");
                let second = tokio::net::lookup_host(target.address.as_str())
                    .await
                    .expect("resolve")
                    .next()
                    .expect("address");
                session.add_channel(second).await.expect("add a channel");
                let path = unique_dir("system-sspi");
                let data = pattern(100_000, 3);
                tree.write_file(&path, &data).await.expect("write");
                session.reauthenticate().await.expect("reauthenticate");
                for _ in 0..2 {
                    assert!(tree.read_file(&path).await.expect("read") == data, "{name}");
                }
                tree.remove_file(&path).await.expect("remove");
                session.logoff().await.expect("logoff");
            }
        }
    }
}

/// The CA of `IRONSMB_TEST_KDC_PROXY_CA`: the certificate itself, or a file holding it.
fn kdc_proxy_ca() -> Vec<u8> {
    let value = std::env::var("IRONSMB_TEST_KDC_PROXY_CA").expect("IRONSMB_TEST_KDC_PROXY_CA is not set");
    if value.starts_with("-----BEGIN") {
        value.into_bytes()
    } else {
        std::fs::read(&value).unwrap_or_else(|e| panic!("cannot read the KDC proxy CA: {e}"))
    }
}

/// Kerberos through a KDC proxy whose certificate chains to the given CA only, and refused without it.
#[tokio::test]
async fn remote_kerberos_kdc_proxy() {
    let (Some(server), Some(proxy)) = (
        std::env::var("IRONSMB_TEST_KERBEROS_SERVER")
            .ok()
            .filter(|s| !s.is_empty()),
        std::env::var("IRONSMB_TEST_KDC_PROXY").ok().filter(|s| !s.is_empty()),
    ) else {
        return;
    };
    init_tracing();
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (user, password) = (var("IRONSMB_TEST_KERBEROS_USER"), var("IRONSMB_TEST_KERBEROS_PASSWORD"));
    let (spn, share) = (var("IRONSMB_TEST_KERBEROS_SPN"), var("IRONSMB_TEST_KERBEROS_SHARE"));
    let host = server
        .rsplit_once(':')
        .map_or(server.as_str(), |(host, _)| host)
        .to_owned();
    let mut credentials = Credentials::new(&user, &password).with_package(SspiPackage::Kerberos);
    credentials.backend = SspiBackend::Portable;
    credentials.kdc_url = Some(proxy.clone());
    credentials.spn = Some(spn);

    // Only the lab CA is trusted: the session is set up, encrypted with keys from the Kerberos session key.
    let trusted = KdcProxyOptions::default()
        .with_ca_certificate(kdc_proxy_ca())
        .with_exclude_system_roots(true);
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let client = Client::connect(server.as_str(), &host, config.clone())
        .await
        .expect("connect")
        .with_kdc_proxy(trusted);
    let session = client
        .authenticate(&credentials)
        .await
        .unwrap_or_else(|error| panic!("Kerberos through {proxy}: {error}"));
    let tree = session.tree_connect(&share).await.expect("tree connect");
    let path = unique_dir("kdcproxy");
    let data = pattern(50_000, 5);
    tree.write_file(&path, &data).await.expect("write");
    assert!(tree.read_file(&path).await.expect("read") == data);
    tree.remove_file(&path).await.expect("remove");
    // A reauthentication goes through the same proxy.
    session.reauthenticate().await.expect("reauthenticate");
    session.logoff().await.expect("logoff");

    // No trusted root at all: the TLS handshake with the proxy fails, and so does the authentication.
    let untrusted = KdcProxyOptions::default().with_exclude_system_roots(true);
    let client = Client::connect(server.as_str(), &host, config)
        .await
        .expect("connect")
        .with_kdc_proxy(untrusted);
    let error = client
        .authenticate(&credentials)
        .await
        .expect_err("a proxy with an untrusted certificate");
    assert!(error.to_string().contains("KDC proxy"), "{error}");
}

/// Persistent handles where the share is continuously available, plain durable handles elsewhere; and a
/// replayed CREATE gets its open back.
#[tokio::test]
async fn remote_persistent_handles_and_replay() {
    use ironsmb_tokio::pdu::durable::DurableRequestV2;
    use ironsmb_tokio::pdu::fscc::{AccessMask, CreateDisposition, CreateOptions, ShareAccess};
    use ironsmb_tokio::pdu::oplock::LeaseState;
    use ironsmb_tokio::pdu::{CloseRequest, CreateContext, CreateRequest, HeaderFlags, RequestBody, ResponseBody};

    let Some(target) = target() else { return };
    let Some(tree) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("persistent");
    tree.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\file.txt");
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .lease(LeaseState::RWH)
        .persistent(true);
    let file = tree.open(&path, &options).await.expect("open");
    let handle = file.durable_handle().expect("durable");
    let expected =
        tree.is_continuously_available() && tree.session().client().connection_info().supports_persistent_handles();
    assert_eq!(handle.is_persistent(), expected);
    file.close().await.expect("close");

    let request = CreateRequest {
        desired_access: AccessMask::FILE_READ_DATA | AccessMask::FILE_WRITE_DATA | AccessMask::SYNCHRONIZE,
        share_access: ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE,
        create_disposition: CreateDisposition::OPEN,
        create_options: CreateOptions::NON_DIRECTORY_FILE,
        name: path.clone(),
        contexts: vec![CreateContext::new(
            CreateContext::DURABLE_HANDLE_REQUEST_V2,
            DurableRequestV2 {
                create_guid: ironsmb_tokio::connector::new_lease_key(),
                ..DurableRequestV2::default()
            }
            .encode(),
        )],
        ..CreateRequest::default()
    };
    let session = tree.session();
    let send = |flags| session.request_raw(RequestBody::Create(request.clone()), tree.tree_id(), false, flags);
    let first = send(HeaderFlags::empty()).await.expect("create");
    let ResponseBody::Create(first) = first.body else {
        panic!("CREATE: {:?}", first.header.status);
    };
    let replayed = send(HeaderFlags::REPLAY_OPERATION).await.expect("replay");
    let ResponseBody::Create(replayed) = replayed.body else {
        panic!("replayed CREATE: {:?}", replayed.header.status);
    };
    assert_eq!(replayed.file_id, first.file_id);
    let close = CloseRequest {
        file_id: first.file_id,
        ..CloseRequest::default()
    };
    session
        .request_raw(RequestBody::Close(close), tree.tree_id(), false, HeaderFlags::empty())
        .await
        .expect("close");
    tree.remove_file(&path).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
}
