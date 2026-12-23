//! `SftpClient` against `ironssh_sftp`'s `SftpServer` over `MemoryFs`, on an in-memory pipe.
//!
//! The server returns at most [`MAX_READ`] bytes per read (so the client must handle short reads), lists
//! two directory entries per `READDIR`, and answers each batch of requests that arrive together in reverse
//! order (so replies are matched by id, not by order).

mod common;

use std::collections::BTreeMap;

use ironssh_sftp::extensions;
use ironssh_sftp::memory::{MemoryFs, Node};
use ironssh_sftp::server::SftpServer;
use ironssh_sftp::{FileAttributes, Hello, OpenFlags, PacketReader, SftpPath, StatusCode, packet_type};
use ironssh_tokio::{SftpClient, TokioError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

const MAX_READ: usize = 1000;

type Server = SftpServer<MemoryFs>;

/// The reusable server over an in-memory file system, made awkward for clients: short reads, two entries
/// per `READDIR`, and only `posix-rename` announced.
fn mock() -> Server {
    let mut fs = MemoryFs::new();
    fs.set_max_read(MAX_READ);
    fs.set_readdir_batch(2);
    SftpServer::new(fs).with_extensions(&[extensions::POSIX_RENAME])
}

/// Runs the server until the client closes its end; returns the files left, for checks. Replies to the
/// requests that arrive together go out in reverse order.
async fn serve(mut stream: DuplexStream, mut server: Server) -> BTreeMap<SftpPath, Node> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut replies = Vec::new();
        while let Some(reply) = server.poll_reply() {
            replies.push(reply);
        }
        // VERSION is alone in its batch (the client waits for it), so reversing leaves it first.
        for reply in replies.into_iter().rev() {
            if stream.write_all(&reply).await.is_err() {
                return server.into_fs().nodes().clone();
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return server.into_fs().nodes().clone(),
            Ok(n) => server.receive(&buf[..n]).expect("server: request"),
        }
    }
}

async fn start(server: Server) -> (SftpClient, tokio::task::JoinHandle<BTreeMap<SftpPath, Node>>) {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server_end, server));
    let client = SftpClient::start_on(client_end).await.expect("start");
    (client, task)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

fn code(result: Result<impl core::fmt::Debug, TokioError>) -> StatusCode {
    match result {
        Err(TokioError::Sftp { code, .. }) => code,
        other => panic!("expected an SFTP status, got {other:?}"),
    }
}

#[tokio::test]
async fn version_and_extensions() {
    let (client, _server) = start(mock()).await;
    assert_eq!(client.version(), 3);
    assert_eq!(
        client.extensions(),
        [("posix-rename@openssh.com".to_owned(), "1".to_owned())]
    );
    assert_eq!(client.realpath(".").await.unwrap(), "/");
}

#[tokio::test]
async fn large_file_round_trip_with_short_reads() {
    let (client, server) = start(mock()).await;
    // Several pipelined windows of reads and writes, none aligned to the server's short reads.
    let data = pattern(700 * 1024 + 123);
    client.write_file("/big.bin", &data).await.unwrap();
    assert_eq!(client.stat("/big.bin").await.unwrap().size, Some(data.len() as u64));
    assert_eq!(client.read_file("/big.bin").await.unwrap(), data);

    let file = client.open("/big.bin", OpenFlags::READ).await.unwrap();
    assert_eq!(file.read(5000, 100).await.unwrap(), Some(data[5000..5100].to_vec()));
    // At most MAX_READ bytes come back for a larger request.
    assert_eq!(file.read(0, 4096).await.unwrap().map(|d| d.len()), Some(MAX_READ));
    assert_eq!(file.read(data.len() as u64, 10).await.unwrap(), None);
    assert_eq!(file.stat().await.unwrap().size, Some(data.len() as u64));
    file.close().await.unwrap();

    drop(client);
    let nodes = server.await.unwrap();
    assert!(matches!(&nodes[b"/big.bin".as_slice()], Node::File(d) if *d == data));
}

#[tokio::test]
async fn write_at_offsets_and_errors() {
    let (client, _server) = start(mock()).await;
    let file = client
        .open("/f.txt", OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
        .await
        .unwrap();
    file.write_all(0, b"hello world").await.unwrap();
    file.write(6, b"WORLD").await.unwrap();
    // Reading a handle opened for writing only is refused by this server.
    assert_eq!(code(file.read(0, 5).await), StatusCode::PERMISSION_DENIED);
    file.close().await.unwrap();
    assert_eq!(client.read_file("/f.txt").await.unwrap(), b"hello WORLD");

    assert_eq!(
        code(client.open("/missing", OpenFlags::READ).await),
        StatusCode::NO_SUCH_FILE
    );
    assert_eq!(
        code(
            client
                .open("/f.txt", OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE)
                .await
        ),
        StatusCode::FAILURE
    );
    assert_eq!(code(client.remove("/missing").await), StatusCode::NO_SUCH_FILE);
    assert_eq!(code(client.stat("/missing").await), StatusCode::NO_SUCH_FILE);
    let truncate = FileAttributes {
        size: Some(5),
        ..FileAttributes::default()
    };
    client.setstat("/f.txt", truncate).await.unwrap();
    assert_eq!(client.read_file("/f.txt").await.unwrap(), b"hello");
}

#[tokio::test]
async fn directories_links_and_renames() {
    let (client, _server) = start(mock()).await;
    client.mkdir("/d").await.unwrap();
    assert_eq!(code(client.mkdir("/d").await), StatusCode::FAILURE);
    for name in ["a", "b", "c", "d", "e"] {
        client.write_file(&format!("/d/{name}"), name.as_bytes()).await.unwrap();
    }
    // Five entries come in three READDIR replies.
    let mut names: Vec<SftpPath> = client
        .read_dir("/d")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.filename)
        .filter(|name| name != "." && name != "..")
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b", "c", "d", "e"]);
    assert!(client.stat("/d").await.unwrap().is_dir());
    assert_eq!(code(client.rmdir("/d").await), StatusCode::FAILURE);

    client.symlink("/link", "/d/a").await.unwrap();
    assert_eq!(client.readlink("/link").await.unwrap(), "/d/a");
    assert!(client.lstat("/link").await.unwrap().is_symlink());
    assert!(client.stat("/link").await.unwrap().is_file());
    assert_eq!(client.read_file("/link").await.unwrap(), b"a");

    client.rename("/d/b", "/b-moved").await.unwrap();
    assert_eq!(client.read_file("/b-moved").await.unwrap(), b"b");
    assert_eq!(code(client.stat("/d/b").await), StatusCode::NO_SUCH_FILE);
    for name in ["a", "c", "d", "e"] {
        client.remove(&format!("/d/{name}")).await.unwrap();
    }
    client.rmdir("/d").await.unwrap();
}

#[tokio::test]
async fn concurrent_requests_from_clones() {
    let (client, _server) = start(mock()).await;
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                let data = pattern(40 * 1024 + i * 1000);
                let path = format!("/file-{i}");
                client.write_file(&path, &data).await.unwrap();
                assert_eq!(client.read_file(&path).await.unwrap(), data);
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn server_ending_fails_pending_requests() {
    let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        // Answer the version, then read one request and close without answering.
        let mut reader = PacketReader::new();
        let mut buf = vec![0u8; 4096];
        let mut answered = false;
        loop {
            let n = server_end.read(&mut buf).await.unwrap();
            reader.push(&buf[..n]);
            while let Some(packet) = reader.next_packet().unwrap() {
                if answered {
                    return;
                }
                Hello::decode_packet(&packet, packet_type::INIT).unwrap();
                let version = Hello {
                    version: 3,
                    extensions: Vec::new(),
                };
                server_end
                    .write_all(&version.encode_packet(packet_type::VERSION).unwrap())
                    .await
                    .unwrap();
                answered = true;
            }
        }
    });
    let client = SftpClient::start_on(client_end).await.unwrap();
    let result = client.stat("/x").await;
    server.await.unwrap();
    assert!(matches!(result, Err(TokioError::Closed { .. })), "{result:?}");
    // Later requests fail too.
    assert!(client.stat("/y").await.is_err());
}

#[tokio::test]
async fn announced_extensions_only() {
    let (client, server) = start(mock()).await;
    client.write_file("/a", b"a").await.unwrap();
    client.write_file("/b", b"b").await.unwrap();
    assert!(client.rename("/a", "/b").await.is_err());
    client.posix_rename("/a", "/b").await.unwrap();
    assert_eq!(client.read_file("/b").await.unwrap(), b"a");
    // Not announced: refused without asking the server.
    assert!(!client.has_extension("hardlink@openssh.com"));
    let error = client.hardlink("/b", "/c").await.unwrap_err();
    assert!(
        matches!(
            error,
            TokioError::Sftp {
                code: StatusCode::OP_UNSUPPORTED,
                ..
            }
        ),
        "{error}"
    );
    drop(client);
    let nodes = server.await.unwrap();
    assert!(
        nodes.contains_key(b"/b".as_slice())
            && !nodes.contains_key(b"/a".as_slice())
            && !nodes.contains_key(b"/c".as_slice())
    );
}

/// The same server behind a real SSH connection: `Client::sftp` opens a session channel, asks for the
/// `sftp` subsystem, and the test server pipes the channel to it.
#[tokio::test]
async fn over_an_ssh_channel() {
    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(serve(stream, mock()));
        true
    });
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("user", "secret"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let client = common::connect_with_subsystems(common::server_config(&[]), config, handler)
        .await
        .expect("connect");
    let sftp = client.sftp().await.expect("sftp");
    let data = pattern(300_000);
    sftp.write_file("/big", &data).await.expect("write");
    assert!(sftp.read_file("/big").await.expect("read") == data);
    assert_eq!(sftp.stat("/big").await.expect("stat").size, Some(300_000));
    sftp.remove("/big").await.expect("remove");
    // A second SFTP session on the same connection, then an unknown subsystem.
    let second = client.sftp().await.expect("second sftp");
    assert_eq!(code(second.stat("/big").await), StatusCode::NO_SUCH_FILE);
    let mut channel = client.open_session().await.expect("session");
    assert!(channel.subsystem("nope").await.is_ok(), "accepted, then exits 127");
    assert_eq!(channel.collect().await.expect("collect").exit_status, Some(127));
}

/// SFTP through the proxy (`proxy::relay`) to the same server: the proxy sees every request and response,
/// and refuses removals under `/protected` itself.
#[tokio::test]
async fn through_the_proxy() {
    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(serve(stream, mock()));
        true
    });
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy(config, Some(handler), None).await;
    let client = client.expect("login through the proxy");
    let sftp = client.sftp().await.expect("sftp");
    let data = pattern(200_000);
    sftp.write_file("/protected-data", &data).await.expect("write");
    sftp.write_file("/scratch", b"x").await.expect("write");
    assert!(sftp.read_file("/protected-data").await.expect("read") == data);
    assert_eq!(
        code(sftp.remove("/protected-data").await),
        StatusCode::PERMISSION_DENIED
    );
    sftp.remove("/scratch").await.expect("an unprotected path is removed");
    // The refused removal never reached the server: the file is still there.
    assert_eq!(sftp.stat("/protected-data").await.expect("stat").size, Some(200_000));

    let log = log.lock().expect("log");
    assert_eq!(log.sftp_refused, ["Remove /protected-data"]);
    assert!(log.sftp.iter().any(|r| r == "Remove /scratch"), "{:?}", log.sftp);
    assert!(log.sftp.iter().any(|r| r == "Open /protected-data"));
    // Every request let through got its response back through the proxy.
    assert_eq!(log.sftp_responses, log.sftp.len());
}

/// A read-only SFTP policy confined to `/share` through the proxy: reads and listings under it work, writes,
/// removals and paths outside it are refused by the proxy, and the server's files stay as they were.
#[tokio::test]
async fn a_read_only_policy_through_the_proxy() {
    use ironssh_tokio::proxy::{Allow, ProxyPolicy, SftpPolicy};

    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        let mut fs = MemoryFs::new();
        ironssh_sftp::server::FileSystem::mkdir(&mut fs, b"/share", &FileAttributes::default()).expect("dir");
        fs.insert_file("/share/report.txt", b"quarterly".to_vec())
            .expect("file");
        fs.insert_file("/secret.txt", b"keys".to_vec()).expect("file");
        tokio::spawn(serve(
            stream,
            SftpServer::new(fs).with_extensions(&[extensions::POSIX_RENAME]),
        ));
        true
    });
    let policy = ProxyPolicy::deny_all()
        .with_sessions(true)
        .with_subsystems(Allow::only(["sftp"]))
        .with_sftp(SftpPolicy::allow_all().read_only().with_roots(["/share"]));
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy_with_policy(config, Some(handler), policy).await;
    let client = client.expect("login through the proxy");
    let sftp = client.sftp().await.expect("sftp");

    assert_eq!(sftp.read_file("/share/report.txt").await.expect("read"), b"quarterly");
    let names: Vec<SftpPath> = sftp
        .read_dir("/share")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.filename)
        .collect();
    assert!(names.contains(&"report.txt".into()), "{names:?}");
    let denied = StatusCode::PERMISSION_DENIED;
    assert_eq!(code(sftp.read_file("/secret.txt").await), denied);
    assert_eq!(code(sftp.read_file("/share/../secret.txt").await), denied);
    // Only the server knows where a `..` leads: `REALPATH` tells.
    assert_eq!(code(sftp.read_file("/share/../share/report.txt").await), denied);
    let resolved = sftp.realpath("/share/../share/report.txt").await.expect("realpath");
    assert_eq!(sftp.read_file(&resolved).await.expect("read"), b"quarterly");
    assert_eq!(code(sftp.write_file("/share/new.txt", b"x").await), denied);
    assert_eq!(code(sftp.remove("/share/report.txt").await), denied);
    assert_eq!(code(sftp.posix_rename("/share/report.txt", "/share/r").await), denied);
    assert_eq!(code(sftp.mkdir("/share/d").await), denied);

    // The session allows nothing but SFTP: no command, no shell, no forwarding.
    let mut channel = client.open_session().await.expect("session");
    assert!(matches!(channel.exec("echo hi").await, Err(TokioError::RequestRefused)));
    drop(channel);
    assert!(
        client
            .open_direct_tcpip("echo", 7, "127.0.0.1:1".parse().expect("address"))
            .await
            .is_err()
    );

    let log = log.lock().expect("log");
    for refusal in [
        "policy: sftp open /secret.txt",
        "policy: sftp remove /share/report.txt",
        "policy: exec echo hi",
        "policy: channel direct-tcpip",
    ] {
        assert!(
            log.refused.iter().any(|r| r == refusal),
            "{refusal} in {:?}",
            log.refused
        );
    }
    // Refused requests never reached the inner filter.
    assert!(!log.sftp.iter().any(|r| r.contains("secret")), "{:?}", log.sftp);
}

/// Servers may keep the data that comes before the request for a subsystem, and give it to that subsystem: SFTP requests
/// sent that way went past the filter.
#[tokio::test]
async fn sftp_requests_ahead_of_the_subsystem_do_not_pass_the_proxy() {
    for early in [false, true] {
        let handler: common::SubsystemHandler = Box::new(|_, stream| {
            tokio::spawn(serve(stream, SftpServer::new(MemoryFs::new())));
            true
        });
        let mut config = ironssh_tokio::Config::new(
            ironssh_tokio::Credentials::password("alice", "proxy-pass"),
            ironssh_tokio::HostKeyPolicy::AcceptAny,
        );
        config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
        let (client, _) = common::connect_through_proxy(config, Some(handler), None).await;
        let client = client.expect("login through the proxy");
        let mut channel = client.open_session().await.expect("session");
        if early {
            channel.write(b"\0\0\0\x05\x01\0\0\0\x03").await.expect("write");
        }
        let result = channel.subsystem("sftp").await;
        assert_eq!(result.is_err(), early, "{result:?}");
    }
}

/// Names that are not UTF-8 keep their bytes through the proxy, both ways, so what is listed can be used, and the
/// rule on a path compares the same bytes: decoded as text, `caf\xE8` and `caf\xE9` would be one name.
#[tokio::test]
async fn names_that_are_not_utf8_through_the_proxy() {
    use ironssh_tokio::proxy::{Allow, ProxyPolicy, SftpPolicy};

    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        let mut fs = MemoryFs::new();
        for dir in [b"/caf\xE8".as_slice(), b"/caf\xE9"] {
            ironssh_sftp::server::FileSystem::mkdir(&mut fs, dir, &FileAttributes::default()).expect("dir");
            for name in [b"/\xFF".as_slice(), b"/\xFE", "/\u{fffd}".as_bytes()] {
                fs.insert_file([dir, name].concat(), name.to_vec()).expect("file");
            }
        }
        tokio::spawn(serve(stream, SftpServer::new(fs)));
        true
    });
    let policy = ProxyPolicy::deny_all()
        .with_sessions(true)
        .with_subsystems(Allow::only(["sftp"]))
        .with_sftp(SftpPolicy::allow_all().with_roots([b"/caf\xE9"]));
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy_with_policy(config, Some(handler), policy).await;
    let client = client.expect("login through the proxy");
    let sftp = client.sftp().await.expect("sftp");

    let dir = SftpPath::from(b"/caf\xE9".as_slice());
    let mut listed = sftp.read_dir(&dir).await.expect("list");
    listed.sort_by(|a, b| a.filename.cmp(&b.filename));
    let shown: Vec<String> = listed.iter().map(|entry| entry.filename.to_string()).collect();
    assert_eq!(shown, ["\u{fffd}", "\\xFE", "\\xFF"]);
    for entry in &listed {
        let path = dir.join(&entry.filename);
        let content = sftp.read_file(&path).await.expect("read");
        assert_eq!(content, [b"/", entry.filename.as_bytes()].concat());
        assert!(sftp.lstat(&path).await.expect("lstat").is_file());
        let renamed = dir.join([b"new\xF0", entry.filename.as_bytes()].concat());
        sftp.rename(&path, &renamed).await.expect("rename");
        sftp.posix_rename(&renamed, &path).await.expect("posix-rename");
        assert_eq!(sftp.realpath(&path).await.expect("realpath"), path);
        sftp.symlink(dir.join("link"), &path).await.expect("symlink");
        assert_eq!(sftp.readlink(dir.join("link")).await.expect("readlink"), path);
        sftp.remove(dir.join("link")).await.expect("remove the link");
        sftp.remove(&path).await.expect("remove");
    }
    assert!(sftp.read_dir(&dir).await.expect("list").is_empty());

    let other = SftpPath::from(b"/caf\xE8".as_slice());
    let denied = StatusCode::PERMISSION_DENIED;
    assert_eq!(code(sftp.read_dir(&other).await), denied);
    assert_eq!(code(sftp.read_file(other.join([0xFF])).await), denied);
    assert_eq!(code(sftp.rename(other.join([0xFF]), dir.join("a")).await), denied);
    assert_eq!(code(sftp.posix_rename(other.join([0xFF]), dir.join("a")).await), denied);
    assert_eq!(code(sftp.read_dir("/caf\u{fffd}").await), denied);
    let log = log.lock().expect("log");
    let refusal = "policy: sftp opendir /caf\\xE8";
    assert!(log.refused.iter().any(|r| r == refusal), "{:?}", log.refused);
}

/// Round 2 bug: the proxy passed the first packet of an SFTP stream on uninspected, whatever its type, so a
/// REMOVE sent in place of INIT slipped past a read-only policy (to a server that does not insist on INIT,
/// like this one). Anything but INIT first now closes the channel.
#[tokio::test]
async fn the_proxy_inspects_a_first_packet_that_is_not_init() {
    use ironssh_tokio::proxy::{Allow, ProxyPolicy, SftpPolicy};

    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        let mut fs = MemoryFs::new();
        fs.insert_file("/keep.txt", b"kept".to_vec()).expect("file");
        // Initialized up front: this server takes requests without an INIT.
        let mut server = SftpServer::new(fs);
        let init = Hello {
            version: 3,
            extensions: Vec::new(),
        };
        server
            .receive(&init.encode_packet(packet_type::INIT).expect("init"))
            .expect("init");
        let _ = server.poll_reply();
        tokio::spawn(serve(stream, server));
        true
    });
    let policy = ProxyPolicy::deny_all()
        .with_sessions(true)
        .with_subsystems(Allow::only(["sftp"]))
        .with_sftp(SftpPolicy::allow_all().read_only());
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy_with_policy(config, Some(handler), policy).await;
    let client = client.expect("login through the proxy");
    let mut channel = client.open_session().await.expect("session");
    channel.subsystem("sftp").await.expect("subsystem");
    let remove = ironssh_sftp::Request::Remove {
        path: "/keep.txt".into(),
    };
    channel
        .write(&remove.encode_packet(1).expect("remove"))
        .await
        .expect("write");
    // The proxy closes the channel; nothing is answered.
    let output = channel.collect().await.expect("closed");
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(!log.lock().expect("log").sftp.iter().any(|r| r.contains("remove")));
}

/// Round 3 bug: a request the proxy refused was answered at once, even in the middle of a server response
/// still arriving in pieces, which corrupted the client's SFTP stream. The refusal now waits for the
/// response's end.
#[tokio::test]
async fn a_refusal_does_not_split_a_response() {
    use ironssh_sftp::{Request, Response};
    use ironssh_tokio::proxy::{Allow, ProxyPolicy, SftpPolicy};

    let ok = |id: u32| {
        let status = Response::Status {
            code: StatusCode::OK,
            message: "a long enough message".to_owned(),
            language_tag: String::new(),
        };
        status.encode_packet(id).expect("status")
    };
    let handler: common::SubsystemHandler = Box::new(move |name, mut stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(async move {
            // VERSION for the INIT, then the answer to the first request in two pieces, far apart.
            let mut reader = PacketReader::new();
            let mut buf = vec![0u8; 4096];
            let mut packets = 0;
            while packets < 2 {
                let n = stream.read(&mut buf).await.expect("read");
                reader.push(&buf[..n]);
                while reader.next_packet().expect("packet").is_some() {
                    packets += 1;
                }
            }
            let version = Hello {
                version: 3,
                extensions: Vec::new(),
            };
            stream
                .write_all(&version.encode_packet(packet_type::VERSION).expect("version"))
                .await
                .expect("write");
            let answer = ok(1);
            stream.write_all(&answer[..10]).await.expect("write");
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            stream.write_all(&answer[10..]).await.expect("write");
            let _ = stream.read(&mut buf).await;
        });
        true
    });
    let policy = ProxyPolicy::deny_all()
        .with_sessions(true)
        .with_subsystems(Allow::only(["sftp"]))
        .with_sftp(SftpPolicy::allow_all().read_only());
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, _log) = common::connect_through_proxy_with_policy(config, Some(handler), policy).await;
    let client = client.expect("login through the proxy");
    let mut channel = client.open_session().await.expect("session");
    channel.subsystem("sftp").await.expect("subsystem");
    let mut stream = channel.into_stream();
    let init = Hello {
        version: 3,
        extensions: Vec::new(),
    };
    stream
        .write_all(&init.encode_packet(packet_type::INIT).expect("init"))
        .await
        .expect("write");
    let stat = Request::Stat { path: "/x".into() };
    stream
        .write_all(&stat.encode_packet(1).expect("stat"))
        .await
        .expect("write");
    // While the answer to the STAT is half-way, a REMOVE the read-only policy refuses.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let remove = Request::Remove { path: "/x".into() };
    stream
        .write_all(&remove.encode_packet(2).expect("remove"))
        .await
        .expect("write");
    let mut reader = PacketReader::new();
    let mut packets = Vec::new();
    let mut buf = vec![0u8; 4096];
    while packets.len() < 3 {
        let n = stream.read(&mut buf).await.expect("read");
        assert!(n > 0, "closed early");
        reader.push(&buf[..n]);
        while let Some(packet) = reader.next_packet().expect("framing") {
            packets.push(packet);
        }
    }
    Hello::decode_packet(&packets[0], packet_type::VERSION).expect("version");
    let ids: Vec<u32> = packets[1..]
        .iter()
        .map(|packet| Response::decode_packet(packet).expect("response").0)
        .collect();
    assert_eq!(ids, [1, 2]);
}

/// With every extension it serves announced, the server answers OpenSSH's extensions: a hard link,
/// `copy-data` (whole file, a range within one file, and the refusals), `statvfs` / `fstatvfs` and
/// `home-directory`.
#[tokio::test]
async fn every_extension_served() {
    let (client, server) = start(SftpServer::new(MemoryFs::new())).await;
    for name in ironssh_sftp::server::EXTENSIONS {
        assert!(client.has_extension(name), "{name}");
    }
    client.write_file("/a", b"data").await.unwrap();
    client.hardlink("/a", "/b").await.unwrap();
    assert_eq!(client.read_file("/b").await.unwrap(), b"data");

    // copy-data on the server: a whole file into another, then a range within one file.
    let content: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    client.write_file("/big", &content).await.unwrap();
    let source = client.open("/big", OpenFlags::READ | OpenFlags::WRITE).await.unwrap();
    let create = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
    let target = client.open("/copy", create).await.unwrap();
    client.copy_data(&source, 0, 0, &target, 0).await.unwrap();
    // 10 bytes from the start to the end of the same file; overlapping ranges are refused.
    client.copy_data(&source, 0, 10, &source, 200_000).await.unwrap();
    assert!(client.copy_data(&source, 0, 100, &source, 50).await.is_err());
    // A 10-byte request starting 5 bytes before the end (200 010 bytes now): the source runs out.
    let scratch = client.open("/scratch", create).await.unwrap();
    assert!(client.copy_data(&source, 200_005, 10, &scratch, 0).await.is_err());
    scratch.close().await.unwrap();
    assert_eq!(source.statvfs().await.unwrap().block_size, 4096);
    source.close().await.unwrap();
    target.close().await.unwrap();
    assert!(client.read_file("/copy").await.unwrap() == content);

    let stats = client.statvfs("/").await.unwrap();
    assert!(stats.blocks_free < stats.blocks && stats.name_max == 255, "{stats:?}");
    assert_eq!(code(client.statvfs("/missing").await), StatusCode::NO_SUCH_FILE);
    assert_eq!(client.home_directory("").await.unwrap(), "/home/user");
    assert_eq!(client.home_directory("alice").await.unwrap(), "/home/alice");
    drop(client);
    let nodes = server.await.unwrap();
    assert_eq!(nodes.get(b"/b".as_slice()), Some(&Node::File(b"data".to_vec())));
    let mut grown = content.clone();
    grown.extend_from_slice(&content[..10]);
    assert_eq!(nodes.get(b"/big".as_slice()), Some(&Node::File(grown)));
}

/// The SFTP client against `SftpServer` over `LocalFs`: a scratch directory of this machine served as `/`.
#[tokio::test]
async fn a_local_directory() {
    use ironssh_sftp::local::LocalFs;

    let root = std::env::temp_dir().join(format!("ironssh-sftp-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    std::fs::write(root.join("existing.txt"), b"on disk").expect("write");

    let (client_end, mut server_end) = tokio::io::duplex(256 * 1024);
    let mut server = SftpServer::new(LocalFs::new(&root).expect("root"));
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let output = server.take_output();
            if !output.is_empty() && server_end.write_all(&output).await.is_err() {
                return;
            }
            match server_end.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => server.receive(&buf[..n]).expect("server: request"),
            }
        }
    });
    let client = SftpClient::start_on(client_end).await.expect("start");
    assert_eq!(client.realpath(".").await.expect("realpath"), "/");
    assert_eq!(client.read_file("/existing.txt").await.expect("read"), b"on disk");
    let data = pattern(500_000);
    client.mkdir("/dir").await.expect("mkdir");
    client.write_file("/dir/big", &data).await.expect("write");
    assert!(client.read_file("/dir/big").await.expect("read") == data);
    assert!(std::fs::read(root.join("dir").join("big")).expect("on disk") == data);
    let names: Vec<SftpPath> = client
        .read_dir("/dir")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.filename)
        .collect();
    assert!(names.contains(&"big".into()), "{names:?}");
    // `..` stops at the root.
    assert_eq!(client.read_file("/../../existing.txt").await.expect("read"), b"on disk");
    assert_eq!(client.home_directory("").await.expect("home"), "/");
    assert!(!client.has_extension(extensions::STATVFS));
    client.posix_rename("/dir/big", "/moved").await.expect("rename");
    client.remove("/moved").await.expect("remove");
    client.rmdir("/dir").await.expect("rmdir");
    assert_eq!(code(client.stat("/moved").await), StatusCode::NO_SUCH_FILE);
    drop(client);
    task.await.expect("server");
    let _ = std::fs::remove_dir_all(&root);
}

/// Round 2 bug: a server answering READ with empty DATA (not EOF) made `read_to_end` ask again at the same
/// offset forever; it is now an error.
#[tokio::test]
async fn an_empty_data_reply_is_an_error() {
    use ironssh_sftp::{Request, Response};

    let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut reader = PacketReader::new();
        let mut buf = vec![0u8; 4096];
        let mut initialized = false;
        loop {
            let Ok(n) = server_end.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            reader.push(&buf[..n]);
            while let Some(packet) = reader.next_packet().unwrap() {
                let reply = if initialized {
                    let (id, request) = Request::decode_packet(&packet).unwrap();
                    let response = match request {
                        Request::Open { .. } => Response::Handle(b"h".to_vec()),
                        Request::Read { .. } => Response::Data(Vec::new()),
                        _ => Response::Status {
                            code: StatusCode::OK,
                            message: String::new(),
                            language_tag: String::new(),
                        },
                    };
                    response.encode_packet(id).unwrap()
                } else {
                    initialized = true;
                    let version = Hello {
                        version: 3,
                        extensions: Vec::new(),
                    };
                    version.encode_packet(packet_type::VERSION).unwrap()
                };
                if server_end.write_all(&reply).await.is_err() {
                    return;
                }
            }
        }
    });
    let client = SftpClient::start_on(client_end).await.unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(60), client.read_file("/f"))
        .await
        .expect("read_file must not loop forever");
    assert!(result.is_err(), "{result:?}");
    drop(client);
    server.await.unwrap();
}

/// Round 13 bug: a request of a type that the proxy does not know (`SSH_FXP_LINK` of later versions) closed the channel,
/// with everything in progress on it, where a server answers that it does not support it. And what the proxy answers
/// itself came before the server's version when the client had not waited for that.
#[tokio::test]
async fn a_request_the_proxy_does_not_know_is_answered() {
    use ironssh_sftp::{PacketReader, Request, Response};
    use ironssh_tokio::proxy::ProxyPolicy;

    let handler: common::SubsystemHandler = Box::new(|name, mut stream| {
        if name == "sftp" {
            // In order, unlike `serve`.
            tokio::spawn(async move {
                let mut server = SftpServer::new(MemoryFs::new());
                let mut buf = [0; 1000];
                while let Ok(n @ 1..) = stream.read(&mut buf).await {
                    server.receive(&buf[..n]).expect("requests");
                    while let Some(reply) = server.poll_reply() {
                        stream.write_all(&reply).await.expect("write");
                    }
                }
            });
        }
        name == "sftp"
    });
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, _log) =
        common::connect_through_proxy_with_policy(config, Some(handler), ProxyPolicy::allow_all()).await;
    let client = client.expect("login through the proxy");
    let mut channel = client.open_session().await.expect("session");
    channel.subsystem("sftp").await.expect("subsystem");
    let mut stream = channel.into_stream();
    let mut sent = Hello::init().encode_packet(packet_type::INIT).expect("init");
    sent.extend([0, 0, 0, 5, 21, 0, 0, 0, 8]);
    let stat = Request::Stat { path: "/".into() };
    sent.extend(stat.encode_packet(9).expect("stat"));
    tokio::io::AsyncWriteExt::write_all(&mut stream, &sent)
        .await
        .expect("write");
    let mut reader = PacketReader::new();
    let mut packets = Vec::new();
    while packets.len() < 3 {
        let mut buf = [0; 1000];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .expect("read");
        assert_ne!(n, 0, "the proxy closed the channel");
        reader.push(&buf[..n]);
        while let Some(packet) = reader.next_packet().expect("framing") {
            packets.push(packet);
        }
    }
    let mut answers: Vec<_> = packets[1..]
        .iter()
        .map(|packet| Response::decode_packet(packet).expect("answer"))
        .collect();
    answers.sort_by_key(|(id, _)| *id);
    assert!(
        matches!(
            &answers[0],
            (
                8,
                Response::Status {
                    code: StatusCode::OP_UNSUPPORTED,
                    ..
                }
            )
        ),
        "{answers:?}"
    );
    assert!(matches!(&answers[1], (9, Response::Attrs(_))), "{answers:?}");
}
