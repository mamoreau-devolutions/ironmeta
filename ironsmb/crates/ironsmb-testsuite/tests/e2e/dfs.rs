//! DFS namespaces: referrals, `STATUS_PATH_NOT_COVERED` and resolution across servers ([MS-DFSC]).

use ironsmb_server::Share;
use ironsmb_tokio::pdu::dfs::{DfsReferralRequest, DfsReferralResponse, ReferralHeaderFlags};
use ironsmb_tokio::pdu::fscc::fsctl;
use ironsmb_tokio::pdu::{FileId, HeaderFlags, IoctlFlags, IoctlRequest, NtStatus, RequestBody, ResponseBody};
use ironsmb_tokio::{ClientConfig, DfsResolver};
use tempfile::TempDir;

use crate::common::{Fixture, SHARE, credentials};

/// A server with the `data` share and a DFS root `dfs` whose `docs` link points to `\\localhost\data\docs`,
/// and whose `away\deep` link points to `\\elsewhere\data` (resolved to `elsewhere` when given).
async fn namespace(elsewhere: Option<std::net::SocketAddr>) -> (Fixture, TempDir) {
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        let mut dfs = Share::new("dfs", root_path).with_dfs_link("docs", ["\\\\localhost\\data\\docs"]);
        if elsewhere.is_some() {
            dfs = dfs.with_dfs_link("away/deep", ["\\\\elsewhere\\data"]);
        }
        config.with_share(dfs)
    })
    .await;
    std::fs::create_dir(fixture.path("docs")).expect("mkdir");
    (fixture, root)
}

#[tokio::test]
async fn referrals() {
    let (fixture, _root) = namespace(None).await;
    let session = fixture.session(crate::common::patient(ClientConfig::default())).await;

    let link = session
        .dfs_referral("\\\\localhost\\dfs\\docs\\report.txt")
        .await
        .expect("link referral");
    assert_eq!(usize::from(link.path_consumed), "\\localhost\\dfs\\docs".len() * 2);
    assert!(link.header_flags.contains(ReferralHeaderFlags::STORAGE_SERVERS));
    assert_eq!(link.referrals.len(), 1);
    assert!(!link.referrals[0].is_root());
    assert_eq!(link.referrals[0].network_address, "\\localhost\\data\\docs");
    assert_eq!(
        link.remaining_path("\\localhost\\dfs\\docs\\report.txt"),
        "\\report.txt"
    );

    let root = session
        .dfs_referral("\\localhost\\dfs\\other.txt")
        .await
        .expect("root referral");
    assert!(root.referrals[0].is_root());
    assert_eq!(root.referrals[0].network_address, "\\localhost\\dfs");

    let error = session
        .dfs_referral("\\localhost\\data\\file")
        .await
        .expect_err("not a DFS share");
    assert_eq!(error.status(), Some(NtStatus::NOT_FOUND));
}

#[tokio::test]
async fn dfs_share_paths() {
    let (fixture, root) = namespace(None).await;
    let tree = fixture
        .tree_named(crate::common::patient(ClientConfig::default()), "dfs")
        .await;
    assert!(tree.is_dfs());

    // Paths outside links live in the root share (sent as `localhost\dfs\...` with the DFS flag).
    tree.write_file("plain.txt", b"in the root").await.expect("write");
    assert_eq!(
        std::fs::read(root.path().join("plain.txt")).expect("local read"),
        b"in the root"
    );
    assert_eq!(tree.read_file("plain.txt").await.expect("read"), b"in the root");
    let names: Vec<String> = tree
        .list_directory("")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert!(names.contains(&"plain.txt".to_owned()), "{names:?}");

    let error = tree.read_file("docs/report.txt").await.expect_err("under a link");
    assert_eq!(error.status(), Some(NtStatus::PATH_NOT_COVERED));
    let error = tree.metadata("DOCS").await.expect_err("the link itself");
    assert_eq!(error.status(), Some(NtStatus::PATH_NOT_COVERED));
}

#[tokio::test]
async fn resolver_follows_links() {
    let (fixture, _root) = namespace(None).await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| addr.to_string());

    let resolved = resolver
        .resolve(&format!("\\\\localhost:{}\\dfs\\docs\\sub\\report.txt", addr.port()))
        .await
        .expect("resolve a link");
    assert_eq!(resolved.unc, "\\\\localhost\\data\\docs\\sub\\report.txt");
    assert_eq!(resolved.path, "docs\\sub\\report.txt");
    assert!(!resolved.tree.is_dfs());
    resolved
        .tree
        .create_directory("docs/sub")
        .await
        .expect("mkdir through the target");
    resolved
        .tree
        .write_file(&resolved.path, b"report")
        .await
        .expect("write");
    assert_eq!(
        std::fs::read(fixture.path("docs/sub/report.txt")).expect("local read"),
        b"report"
    );

    // A path outside links resolves to the root itself.
    let root = resolver
        .resolve("\\\\localhost\\dfs\\plain.txt")
        .await
        .expect("resolve the root");
    assert!(root.tree.is_dfs());
    assert_eq!(root.path, "plain.txt");

    // Shares that are not DFS resolve to themselves.
    let plain = resolver
        .resolve(&format!("smb://localhost/{SHARE}/x/y"))
        .await
        .expect("resolve a plain share");
    assert_eq!(plain.unc, "\\\\localhost\\data\\x\\y");
}

#[tokio::test]
async fn resolver_follows_links_to_other_servers() {
    let other = Fixture::start().await;
    let other_addr = other.addr();
    let (fixture, _root) = namespace(Some(other_addr)).await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |host| {
            if host.eq_ignore_ascii_case("elsewhere") {
                other_addr.to_string()
            } else {
                addr.to_string()
            }
        });

    let resolved = resolver
        .resolve("\\\\localhost\\dfs\\away\\deep\\file.bin")
        .await
        .expect("resolve");
    assert_eq!(resolved.unc, "\\\\elsewhere\\data\\file.bin");
    resolved.tree.write_file(&resolved.path, b"far").await.expect("write");
    assert_eq!(std::fs::read(other.path("file.bin")).expect("local read"), b"far");
    // `away` alone is not covered by the link.
    let shallow = resolver
        .resolve("\\\\localhost\\dfs\\away\\file.bin")
        .await
        .expect("resolve");
    assert!(shallow.tree.is_dfs());
}

/// A domain-based namespace: a DC referral to the domain name lists its DCs, a root referral from one of them
/// names the namespace root, and the root's link leads to the share ([MS-DFSC] 3.1.4.1).
#[tokio::test]
async fn resolver_follows_domain_namespaces() {
    use ironsmb_server::DfsDomain;

    let (fixture, _root) = {
        let root = tempfile::tempdir().expect("temporary directory");
        let root_path = root.path().to_path_buf();
        let fixture = Fixture::with_config(move |config| {
            config
                .with_share(Share::new("nsroot", root_path).with_dfs_link("docs", ["\\\\files\\data\\docs"]))
                .with_dfs_domain(
                    DfsDomain::new("corp.example", ["dc1.corp.example", "dc2.corp.example"])
                        .with_namespace("ns", ["\\\\nsserver\\nsroot"]),
                )
        })
        .await;
        (fixture, root)
    };
    std::fs::create_dir(fixture.path("docs")).expect("mkdir");
    std::fs::write(fixture.path("docs/report.txt"), b"in the domain").expect("write");
    let addr = fixture.addr();
    let session = fixture.session(crate::common::patient(ClientConfig::default())).await;

    // The referrals as a DC answers them.
    let dcs = session.dfs_referral("\\\\corp.example").await.expect("DC referral");
    assert_eq!(dcs.referrals.len(), 1);
    assert_eq!(dcs.referrals[0].dfs_path, "\\corp.example");
    assert_eq!(
        dcs.referrals[0].expanded_names,
        ["\\dc1.corp.example", "\\dc2.corp.example"]
    );
    let short = session.dfs_referral("\\\\CORP").await.expect("NetBIOS DC referral");
    assert_eq!(short.referrals[0].expanded_names, ["\\dc1", "\\dc2"]);
    let root = session
        .dfs_referral("\\\\corp.example\\ns")
        .await
        .expect("root referral");
    assert!(root.referrals[0].is_root());
    assert_eq!(root.referrals[0].network_address, "\\nsserver\\nsroot");
    let missing = session.dfs_referral("\\\\corp.example\\nothing").await;
    assert_eq!(
        missing.expect_err("no such namespace").status(),
        Some(NtStatus::NOT_FOUND)
    );

    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| addr.to_string());
    let resolved = resolver
        .resolve("\\\\corp.example\\ns\\docs\\report.txt")
        .await
        .expect("resolve a domain path");
    assert_eq!(resolved.unc, "\\\\files\\data\\docs\\report.txt");
    assert_eq!(
        resolved.tree.read_file(&resolved.path).await.expect("read"),
        b"in the domain"
    );
    // The namespace root itself.
    let root = resolver
        .resolve("\\\\CORP\\ns\\plain.txt")
        .await
        .expect("resolve the root");
    assert!(root.tree.is_dfs());
    assert_eq!(root.unc, "\\\\nsserver\\nsroot\\plain.txt");
    // SYSVOL goes to a DC.
    let sysvol = resolver.resolve("\\\\corp.example\\SYSVOL\\policies").await;
    assert!(
        sysvol
            .as_ref()
            .is_err_and(|e| e.status() == Some(NtStatus::BAD_NETWORK_NAME)),
        "the test DC has no SYSVOL share: {sysvol:?}"
    );
    // A name that is no domain is a server.
    let plain = resolver
        .resolve(&format!("\\\\localhost\\{SHARE}\\x.txt"))
        .await
        .expect("plain");
    assert_eq!(plain.unc, format!("\\\\localhost\\{SHARE}\\x.txt"));
    // A domain without the namespace fails with the DC's answer.
    let unknown = resolver.resolve("\\\\corp.example\\nothing\\x.txt").await;
    assert_eq!(
        unknown.expect_err("unknown namespace").status(),
        Some(NtStatus::NOT_FOUND)
    );
}

/// A link with two targets, the first unreachable: the resolver goes on to the second ([MS-DFSC] 3.1.5.1), and
/// tries it first next time (the target hint).
#[tokio::test]
async fn resolver_fails_over_to_the_next_target() {
    let other = Fixture::start().await;
    let other_addr = other.addr();
    // A port nobody listens on.
    // Nothing serves SMB there.
    let down = crate::common::refusing_addr().await;
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config.with_share(Share::new("dfs", root_path).with_dfs_link("pair", ["\\\\down\\data", "\\\\elsewhere\\data"]))
    })
    .await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |host| match host.to_ascii_lowercase().as_str() {
            "down" => down.to_string(),
            "elsewhere" => other_addr.to_string(),
            _ => addr.to_string(),
        });
    for _ in 0..2 {
        let resolved = resolver
            .resolve("\\\\localhost\\dfs\\pair\\file.bin")
            .await
            .expect("resolve");
        assert_eq!(resolved.unc, "\\\\elsewhere\\data\\file.bin");
        resolved
            .tree
            .write_file(&resolved.path, b"second")
            .await
            .expect("write");
    }
    assert_eq!(std::fs::read(other.path("file.bin")).expect("local read"), b"second");
}

/// Referrals are cached for their time to live ([MS-DFSC] 3.1.1 ReferralCache): with the namespace server gone,
/// paths under a link it referred still resolve, until the cache is cleared.
#[tokio::test]
async fn resolver_caches_referrals() {
    let other = Fixture::start().await;
    let other_addr = other.addr();
    let (fixture, _root) = namespace(Some(other_addr)).await;
    let addr = fixture.addr();
    let gone = crate::common::refusing_addr().await;
    let namespace_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver({
            let namespace_up = std::sync::Arc::clone(&namespace_up);
            move |host| {
                if host.eq_ignore_ascii_case("elsewhere") {
                    other_addr.to_string()
                } else if namespace_up.load(std::sync::atomic::Ordering::SeqCst) {
                    addr.to_string()
                } else {
                    // Not the old port: another process may listen there by now.
                    gone.to_string()
                }
            }
        });
    let first = resolver
        .resolve("\\\\localhost\\dfs\\away\\deep\\one.bin")
        .await
        .expect("resolve");
    assert_eq!(first.unc, "\\\\elsewhere\\data\\one.bin");

    fixture.shutdown().await;
    namespace_up.store(false, std::sync::atomic::Ordering::SeqCst);
    let cached = resolver
        .resolve("\\\\LOCALHOST\\dfs\\Away\\deep\\sub\\two.bin")
        .await
        .expect("resolve from the cache");
    assert_eq!(cached.unc, "\\\\elsewhere\\data\\sub\\two.bin");

    resolver.clear_cache().await;
    resolver
        .resolve("\\\\localhost\\dfs\\away\\deep\\one.bin")
        .await
        .expect_err("the namespace server is gone");
}

/// When an expired referral is refreshed ([MS-DFSC] 3.1.5.4.3), the hint stays on the target that worked while the
/// target sets are the same; with `TargetFailback`, it goes back to the first target set.
#[tokio::test]
async fn refreshed_referrals_keep_their_hint_or_fail_back() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let near = Fixture::start().await;
    let far = Fixture::start().await;
    let (near_addr, far_addr) = (near.addr(), far.addr());
    // Nothing serves SMB there.
    let down = crate::common::refusing_addr().await;
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config.with_share(
            Share::new("dfs", root_path)
                .with_dfs_target_sets("once", [["\\\\far\\data"]], 0, false)
                .with_dfs_target_sets("sticky", [["\\\\near\\data"], ["\\\\far\\data"]], 1, false)
                .with_dfs_target_sets("failback", [["\\\\near\\data"], ["\\\\far\\data"]], 1, true),
        )
    })
    .await;
    let addr = fixture.addr();
    let near_up = Arc::new(AtomicBool::new(false));
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver({
            let near_up = Arc::clone(&near_up);
            move |host| match host.to_ascii_lowercase().as_str() {
                "near" if near_up.load(Ordering::SeqCst) => near_addr.to_string(),
                "near" => down.to_string(),
                "far" => far_addr.to_string(),
                _ => addr.to_string(),
            }
        });
    let resolve = |link: &'static str| {
        let resolver = &resolver;
        async move {
            resolver
                .resolve(&format!("\\\\localhost\\dfs\\{link}\\file.bin"))
                .await
                .expect("resolve")
                .unc
        }
    };
    // A referral that may not be kept is still followed.
    assert_eq!(resolve("once").await, "\\\\far\\data\\file.bin");
    // The first set is down: both go to the second.
    assert_eq!(resolve("sticky").await, "\\\\far\\data\\file.bin");
    assert_eq!(resolve("failback").await, "\\\\far\\data\\file.bin");

    near_up.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(resolve("sticky").await, "\\\\far\\data\\file.bin", "the hint stays");
    assert_eq!(
        resolve("failback").await,
        "\\\\near\\data\\file.bin",
        "back to the first set"
    );
}

/// A domain controller that could not be reached is tried again the next time.
#[tokio::test]
async fn an_unreachable_domain_is_not_remembered() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config
            .with_share(Share::new("nsroot", root_path).with_dfs_link("docs", ["\\\\files\\data\\docs"]))
            .with_dfs_domain(
                ironsmb_server::DfsDomain::new("corp.example", ["dc1.corp.example"])
                    .with_namespace("ns", ["\\\\nsserver\\nsroot"]),
            )
    })
    .await;
    std::fs::create_dir(fixture.path("docs")).expect("mkdir");
    let (up, down) = (fixture.addr(), crate::common::refusing_addr().await);
    let reachable = Arc::new(AtomicBool::new(false));
    let switch = Arc::clone(&reachable);
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| {
            let addr = if switch.load(Ordering::SeqCst) { up } else { down };
            addr.to_string()
        });
    let path = "\\\\corp.example\\ns\\docs";
    resolver.resolve(path).await.expect_err("nothing answers");
    reachable.store(true, Ordering::SeqCst);
    let resolved = resolver.resolve(path).await.expect("the domain answers now");
    assert_eq!(resolved.unc, "\\\\files\\data\\docs");
}

/// A session whose connection was lost is made again, not used to fail.
#[tokio::test]
async fn resolver_reconnects_to_a_server_that_restarted() {
    use std::sync::{Arc, Mutex};
    let first = Fixture::start().await;
    // One address, whichever server is behind it.
    let server = Arc::new(Mutex::new(first.addr()));
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = front.local_addr().expect("address");
    tokio::spawn({
        let server = Arc::clone(&server);
        async move {
            while let Ok((mut client, _)) = front.accept().await {
                let server = *server.lock().expect("lock");
                tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(server).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        }
    });
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| address.to_string());
    let path = format!("\\\\localhost\\{SHARE}\\x");
    let before = resolver.resolve(&path).await.expect("the first server");
    let second = Fixture::start().await;
    *server.lock().expect("lock") = second.addr();
    first.shutdown().await;
    // Until the client has seen the end of the connection.
    while before.tree.session().client().echo().await.is_ok() {}
    resolver.resolve(&path).await.expect("the server that came back");
}

/// Two servers with one name on different ports are two servers.
#[tokio::test]
async fn resolver_tells_ports_apart() {
    let (first, second) = (Fixture::start().await, Fixture::start().await);
    std::fs::write(first.path("who.txt"), b"first").expect("write");
    std::fs::write(second.path("who.txt"), b"second").expect("write");
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()));
    for (server, expected) in [(&first, &b"first"[..]), (&second, b"second")] {
        let path = format!("smb://localhost:{}/{SHARE}/who.txt", server.addr().port());
        let resolved = resolver.resolve(&path).await.expect("resolve");
        assert_eq!(resolved.tree.read_file(&resolved.path).await.expect("read"), expected);
    }
}

/// [MS-DFSC] 3.2.5.1: a referral brings the targets that fit in the client's buffer, and fails when none does.
#[tokio::test]
async fn referrals_fit_in_the_buffer() {
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let targets = ["\\\\one\\data", "\\\\two\\data", "\\\\three\\data"];
    let fixture = Fixture::with_config(move |config| {
        config.with_share(Share::new("dfs", root_path).with_dfs_link("docs", targets))
    })
    .await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let ask = |max_output_response| {
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::DFS_GET_REFERRALS,
            file_id: FileId::RELATED,
            input: DfsReferralRequest::new("\\localhost\\dfs\\docs").encode(),
            max_input_response: 0,
            max_output_response,
            flags: IoctlFlags::IS_FSCTL,
        });
        session.request_raw(body, ipc.tree_id(), false, HeaderFlags::empty())
    };
    let ResponseBody::Ioctl(all) = ask(4096).await.expect("referral").body else {
        panic!("no referral");
    };
    let room = u32::try_from(all.output.len()).expect("length") - 1;
    let ResponseBody::Ioctl(some) = ask(room).await.expect("referral").body else {
        panic!("no referral with less room");
    };
    let some = DfsReferralResponse::decode(&some.output).expect("decode");
    assert_eq!(some.referrals.len(), 2);
    assert_eq!(some.referrals[1].network_address, "\\two\\data");
    let none = ask(16).await.expect("answer");
    assert_eq!(none.header.status, NtStatus::BUFFER_OVERFLOW);
}

/// A target that is not a path does not lose the others of its link.
#[tokio::test]
async fn a_target_that_is_not_a_path_is_passed_over() {
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config.with_share(
            Share::new("dfs", root_path).with_dfs_link("pair", ["\\\\odd\\data\\..", "\\\\elsewhere\\data"]),
        )
    })
    .await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| addr.to_string());
    // From the referral, then from the cache with its hint.
    for _ in 0..2 {
        let resolved = resolver
            .resolve("\\\\localhost\\dfs\\pair\\file.bin")
            .await
            .expect("resolve");
        assert_eq!(resolved.unc, "\\\\elsewhere\\data\\file.bin");
    }
}

/// A server that accepts and says nothing holds up its own paths, not those of the others.
#[tokio::test]
async fn a_silent_server_does_not_hold_up_the_others() {
    let fixture = Fixture::start().await;
    let addr = fixture.addr();
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent_addr = silent.local_addr().expect("address");
    let resolver = std::sync::Arc::new(
        DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
            .with_address_resolver(move |host| if host == "silent" { silent_addr } else { addr }.to_string()),
    );
    let waiting = tokio::spawn({
        let resolver = std::sync::Arc::clone(&resolver);
        async move { resolver.resolve("\\\\silent\\data\\x").await }
    });
    let (_held, _) = silent.accept().await.expect("the resolver connects");
    let resolved = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        resolver.resolve(&format!("\\\\localhost\\{SHARE}\\x")),
    )
    .await
    .expect("held up")
    .expect("resolve");
    assert_eq!(resolved.path, "x");
    assert!(!waiting.is_finished());
    waiting.abort();
}

/// A share that is not there says nothing against the session, which others use.
#[tokio::test]
async fn a_missing_share_does_not_end_the_session() {
    let fixture = Fixture::start().await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| addr.to_string());
    let path = format!("\\\\localhost\\{SHARE}\\x");
    let before = resolver.resolve(&path).await.expect("resolve");
    let error = resolver
        .resolve("\\\\localhost\\nothing\\x")
        .await
        .expect_err("no share");
    assert_eq!(error.status(), Some(NtStatus::BAD_NETWORK_NAME));
    let after = resolver.resolve(&path).await.expect("resolve");
    assert_eq!(
        before.tree.session().session_id(),
        after.tree.session().session_id(),
        "logged in again"
    );
}

/// A connection that turns out to be lost when it is used is made again too.
#[tokio::test]
async fn resolver_goes_again_on_a_new_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = Fixture::start().await;
    let addr = fixture.addr();
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = front.local_addr().expect("address");
    // The next thing that a client sends ends its connection.
    let cut = Arc::new(AtomicBool::new(false));
    tokio::spawn({
        let cut = Arc::clone(&cut);
        async move {
            while let Ok((client, _)) = front.accept().await {
                let cut = Arc::clone(&cut);
                tokio::spawn(async move {
                    let server = tokio::net::TcpStream::connect(addr).await.expect("connect");
                    let (mut from_client, mut to_client) = client.into_split();
                    let (mut from_server, mut to_server) = server.into_split();
                    let answers = tokio::spawn(async move { tokio::io::copy(&mut from_server, &mut to_client).await });
                    let mut buffer = vec![0; 65536];
                    while let Ok(n @ 1..) = from_client.read(&mut buffer).await {
                        if cut.swap(false, Ordering::SeqCst) || to_server.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                    answers.abort();
                });
            }
        }
    });
    let resolver = DfsResolver::new(credentials(), crate::common::patient(ClientConfig::default()))
        .with_address_resolver(move |_| address.to_string());
    // With a port, no domain is asked for first.
    let path = format!("\\\\localhost:{}\\{SHARE}\\x", address.port());
    resolver.resolve(&path).await.expect("resolve");
    cut.store(true, Ordering::SeqCst);
    resolver.resolve(&path).await.expect("on a new connection");
}

/// A caller that leaves while a referral is on its way leaves no share connected.
#[tokio::test]
async fn a_dropped_referral_leaves_no_tree() {
    let (fixture, _root) = namespace(None).await;
    let (relay, mut commands) = crate::common::commands_relay(fixture.connect());
    let client =
        ironsmb_tokio::Client::connect_stream(relay, "localhost", crate::common::patient(ClientConfig::default()))
            .await
            .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let ioctl_sent = async { while commands.recv().await.expect("a command") != 11 {} };
    tokio::select! {
        biased;
        () = ioctl_sent => {}
        _ = session.dfs_referral("\\\\localhost\\dfs\\docs") => panic!("answered before it was seen"),
    }
    let disconnected = async { while commands.recv().await.expect("a command") != 4 {} };
    tokio::time::timeout(std::time::Duration::from_secs(10), disconnected)
        .await
        .expect("IPC$ stays connected");
}
