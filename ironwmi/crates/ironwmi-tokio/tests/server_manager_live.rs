//! Live tests of what administers a server, over DCOM and WinRM. They do nothing unless `IRONWMI_TEST_SERVER`,
//! `IRONWMI_TEST_USER` (`DOMAIN\user`, an administrator) and `IRONWMI_TEST_PASSWORD` are set. They only read, but for that of
//! the shares: with `IRONWMI_TEST_SHARE=1`, it makes a folder in `C:\Windows\Temp`, shares it and removes both.

#![allow(clippy::expect_used, clippy::print_stdout)]

use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{
    AuthPackage, Credentials, DcomClient, NewShare, Result, ServerFeature, ShareChanges, ShareRight, Timeouts,
    WinRmConnector, WmiQueryClient, WmiTransport,
};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// A client of each transport.
async fn clients() -> Vec<WmiQueryClient> {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONWMI_TEST_SERVER"),
        env("IRONWMI_TEST_USER"),
        env("IRONWMI_TEST_PASSWORD"),
    ) else {
        return Vec::new();
    };
    let mut clients = Vec::new();
    for transport in [WmiTransport::WinRm, WmiTransport::Dcom] {
        let credentials = || Credentials::new(&user, &password).with_package(AuthPackage::Ntlm);
        // Nothing listens on the port 1.
        let winrm = match transport {
            WmiTransport::WinRm => WinRmConnector::http(&format!("{server}:5985"), credentials()),
            WmiTransport::Dcom => WinRmConnector::http("127.0.0.1:1", credentials()),
        };
        let dcom = DcomClient::new(&server, credentials());
        let is_dcom = |_: &_| transport == WmiTransport::Dcom;
        let client = WmiQueryClient::connect_if(winrm, dcom, "root\\cimv2", Timeouts::default(), is_dcom).await;
        let client = client.expect("connect");
        assert_eq!(client.transport(), transport);
        clients.push(client);
    }
    clients
}

#[tokio::test(flavor = "multi_thread")]
async fn overview() {
    for mut client in clients().await {
        let start = std::time::Instant::now();
        let overview = client.overview().await.expect("overview");
        println!("{:?} in {:?}: {overview:#?}", client.transport(), start.elapsed());
        assert!(overview.system.contains("Windows") && overview.memory > overview.free_memory);
        assert!(overview.started.is_some() && !overview.uptime.is_zero());
        client.close().await.expect("close");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn features() {
    for mut client in clients().await {
        let start = std::time::Instant::now();
        let all = match client.features().list().await {
            Ok(all) => all,
            // The default of a server.
            Err(error) if client.transport() == WmiTransport::WinRm => {
                assert!(error.to_string().contains("envelope size"), "{error}");
                continue;
            }
            Err(error) => panic!("{error}"),
        };
        println!("{:?} in {:?}: {}", client.transport(), start.elapsed(), all.len());
        let feature = |name: &str| all.iter().find(|feature| feature.name == name).expect("feature");
        assert!(feature("FileAndStorage-Services").is_installed());
        assert_eq!(
            feature("File-Services").parent.as_deref(),
            Some("FileAndStorage-Services")
        );
        println!("{:#?}", feature("Web-Server"));
        let names = |features: Vec<&ServerFeature>| features.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
        for name in ["Web-Asp-Net45", "RDS-Gateway", "Hyper-V"] {
            println!(
                "to add {name}: {:?}",
                names(ServerFeature::to_add(&all, &[name]).expect("names"))
            );
        }
        println!(
            "to remove: {:?}",
            names(ServerFeature::to_remove(&all, &["Web-Server"]).expect("names"))
        );
        client.close().await.expect("close");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn disks_and_volumes() {
    let mut found = Vec::new();
    for mut client in clients().await {
        let mut storage = client.storage();
        let disks = storage.disks().await.expect("disks");
        let partitions = storage.partitions().await.expect("partitions");
        let volumes = storage.volumes().await.expect("volumes");
        assert!(disks[0].size >= partitions[0].size && disks[0].partition_count > 0);
        let windows = partitions
            .iter()
            .find(|partition| partition.is_boot)
            .expect("that of Windows");
        assert_eq!(windows.drive_letter, Some('C'));
        let volume = volumes
            .iter()
            .find(|volume| Some(&volume.name) == windows.volume.as_ref());
        let volume = volume.expect("its volume");
        assert_eq!((volume.drive_letter, volume.file_system.as_str()), (Some('C'), "NTFS"));
        let (least, most) = storage.supported_sizes(windows).await.expect("sizes");
        assert!(least <= windows.size && windows.size <= most, "{least} {most}");
        let letters: Vec<_> = volumes.iter().map(|volume| volume.drive_letter).collect();
        println!("{} of {}, {least} to {most}, {letters:?}", volume.free, volume.size);
        found.push((
            disks[0].name.clone(),
            windows.path.clone(),
            volume.path.clone(),
            letters,
        ));
        client.close().await.expect("close");
    }
    found.dedup();
    assert!(found.len() < 2, "{found:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shares_and_sessions() {
    for mut client in clients().await {
        let transport = client.transport();
        let mut shares = client.shares();
        let list = shares.list().await.expect("shares");
        let system = list.iter().find(|s| s.name == "C$").expect("C$");
        assert!(system.is_special && system.folder.eq_ignore_ascii_case("C:\\"));
        let access = shares.access(system).await.expect("access");
        assert!(access.iter().any(|a| a.right == ShareRight::Full && !a.is_denied));
        let sessions = shares.sessions().await.expect("sessions");
        let files = shares.open_files().await.expect("open files");
        println!(
            "{transport:?}: {} shares, {} sessions, {} open files",
            list.len(),
            sessions.len(),
            files.len()
        );
        client.close().await.expect("close");
    }
}

async fn run(client: &mut WmiQueryClient, command: &str) -> Result<()> {
    let command = CimValue::String(format!("cmd.exe /d /c {command}"));
    let output = client
        .invoke("Win32_Process", "Create", &[("CommandLine", command)])
        .await?;
    assert_eq!(output.return_value(), Some(0));
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_temporary_share() {
    if env("IRONWMI_TEST_SHARE").as_deref() != Some("1") {
        return;
    }
    for mut client in clients().await {
        let name = format!("ironwmi-test-{}", std::process::id());
        let folder = format!("C:\\Windows\\Temp\\{name}");
        run(&mut client, &format!("mkdir {folder}"))
            .await
            .expect("make the folder");
        let used = use_share(&mut client, &name, &folder).await;
        // Whatever happened: only the share of this test and its empty folder.
        let mut shares = client.shares();
        for share in shares.named(&name).await.expect("the share") {
            shares.remove(&share).await.expect("remove the share");
        }
        let left = shares.named(&name).await.expect("the share");
        run(&mut client, &format!("rmdir {folder}"))
            .await
            .expect("remove the folder");
        let query = format!(
            "SELECT Name FROM Win32_Directory WHERE Name='{}'",
            folder.replace('\\', "\\\\")
        );
        let folders = client.query(&query).await.expect("the folder");
        used.expect("use the share");
        assert!(left.is_empty() && folders.is_empty(), "{left:?} {folders:?}");
        client.close().await.expect("close");
    }
}

async fn use_share(client: &mut WmiQueryClient, name: &str, folder: &str) -> Result<()> {
    let mut shares = client.shares();
    let administrators = ["BUILTIN\\Administrators".to_owned()];
    let guests = ["BUILTIN\\Guests".to_owned()];
    let share = shares
        .create(&NewShare {
            name: name.to_owned(),
            folder: folder.to_owned(),
            description: "A test".to_owned(),
            full_access: administrators.to_vec(),
            user_limit: 3,
            is_temporary: true,
            ..NewShare::default()
        })
        .await?;
    assert!(share.is_temporary && !share.hides_unreadable && !share.is_special);
    assert_eq!((share.user_limit, share.description.as_str()), (3, "A test"));

    let access = shares.grant(&share, &guests, ShareRight::Read).await?;
    assert!(access.iter().any(|a| a.right == ShareRight::Read && !a.is_denied));
    let access = shares.block(&share, &guests).await?;
    assert!(access.iter().any(|a| a.is_denied));
    shares.unblock(&share, &guests).await?;
    shares.revoke(&share, &guests).await?;
    let access = shares.access(&share).await?;
    assert_eq!(access.len(), 1, "{access:?}");

    let changes = ShareChanges {
        description: Some("Changed".to_owned()),
        user_limit: Some(4),
        hides_unreadable: Some(true),
        is_encrypted: Some(true),
    };
    shares.change(&share, &changes).await?;
    let changed = shares.named(name).await?.remove(0);
    assert_eq!((changed.user_limit, changed.description.as_str()), (4, "Changed"));
    assert!(changed.hides_unreadable && changed.is_encrypted);
    assert_eq!(changed.folder, share.folder);
    Ok(())
}

/// With `IRONWMI_TEST_DFS=1`, for a server that has DFS.
#[tokio::test(flavor = "multi_thread")]
async fn dfs() {
    if env("IRONWMI_TEST_DFS").as_deref() != Some("1") {
        return;
    }
    for mut client in clients().await {
        println!("{:?}", client.transport());
        let mut dfs = client.dfs_namespaces();
        for namespace in dfs.list().await.expect("namespaces") {
            println!("{:?} {:?}", namespace.kind, namespace.settings);
            let same = dfs.named(&namespace.path).await.expect("the namespace");
            assert_eq!(same.path, namespace.path);
            for target in dfs.targets(&namespace).await.expect("targets") {
                println!("  root {:?} {}", target.priority, target.is_online);
            }
            for folder in dfs.folders(&namespace).await.expect("folders") {
                let targets = dfs.folder_targets(&folder).await.expect("targets");
                let access = dfs.access(&folder).await.expect("access");
                println!("  folder with {} targets, {} accounts", targets.len(), access.len());
                assert!(!targets.is_empty() && targets.iter().all(|target| target.namespace_path == folder.path));
            }
        }
        let mut replication = client.replication();
        let service = replication.service().await.expect("service").expect("running");
        println!("{:?} since {:?}", service.state, service.started);
        let groups = replication.groups().await.expect("groups");
        let members = replication.members().await.expect("members");
        let connections = replication.connections().await.expect("connections");
        println!(
            "{} groups, {} members, {} connections",
            groups.len(),
            members.len(),
            connections.len()
        );
        for folder in replication.folders().await.expect("folders") {
            let vector = replication.version_vector(&folder).await.expect("version vector");
            let backlog = replication.backlog(&folder, &vector).await;
            println!(
                "  {} {:?}, {} octets, backlog {backlog:?}",
                folder.name,
                folder.state,
                vector.0.len()
            );
            let files = replication.backlog_files(&folder, &vector).await;
            println!("  {:?}", files.map(|files| files.len()));
        }
        client.close().await.expect("close");
    }
}
