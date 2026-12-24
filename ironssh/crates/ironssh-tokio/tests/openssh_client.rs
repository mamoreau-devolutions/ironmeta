//! The real OpenSSH tools (`ssh`, `sftp`, `scp`, `ssh-agent`) against the test server, for interoperability
//! the lab server cannot check: the server side of every algorithm, OpenSSH's client behaviour, and methods
//! newer than the lab's OpenSSH.
//!
//! Skipped unless `IRONSSH_TEST_OPENSSH` names an `ssh` executable (OpenSSH 9.9 or later for
//! `mlkem768x25519-sha256`); `sftp`, `scp`, `ssh-add` and `ssh-agent` are taken from its directory. Each
//! case logs in with a key written to a scratch directory and checks what the tool printed.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

mod common;

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use ironssh_connector::{ServerConfig, UserKey};
use ironssh_sftp::memory::MemoryFs;
use ironssh_sftp::server::SftpServer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

/// One file system for every SFTP session of a test, as a real server's disk.
type SharedFs = Arc<Mutex<Option<MemoryFs>>>;

/// Serves SFTP over `stream` on the shared file system, putting it back when the session ends.
async fn serve_sftp(mut stream: DuplexStream, shared: SharedFs) {
    let fs = shared.lock().unwrap().take().unwrap_or_default();
    let mut server = SftpServer::new(fs);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(reply) = server.poll_reply() {
            if stream.write_all(&reply).await.is_err() {
                *shared.lock().unwrap() = Some(server.into_fs());
                return;
            }
        }
        match stream.read(&mut buf).await {
            Ok(n) if n > 0 && server.receive(&buf[..n]).is_ok() => {}
            _ => break,
        }
    }
    *shared.lock().unwrap() = Some(server.into_fs());
}

/// Serves the test server on a local port, each connection bridged to the in-memory harness, with the
/// `sftp` subsystem on `fs`.
async fn listen(config: ServerConfig, fs: SharedFs) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut ours = common::spawn_server_with(config.clone(), Some(sftp_handler(&fs)));
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut ours).await;
            });
        }
    });
    port
}

/// The SFTP subsystem on `fs`, for a test server.
fn sftp_handler(fs: &SharedFs) -> common::SubsystemHandler {
    let fs = Arc::clone(fs);
    Box::new(move |name, stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(serve_sftp(stream, Arc::clone(&fs)));
        true
    })
}

/// The test proxy ([`common::TestFilter`]: `alice` with `alice_key` logs in, the proxy logs in upstream as
/// `user`) on a local port, in front of a test server with the SFTP subsystem on `fs`.
async fn listen_proxy(alice_key: Vec<u8>, fs: SharedFs) -> (u16, Arc<Mutex<common::ProxyLog>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(common::ProxyLog::default()));
    let proxy_log = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let fs = Arc::clone(&fs);
            let filter = common::TestFilter {
                log: Arc::clone(&proxy_log),
                alice_key: Some(alice_key.clone()),
                upstream: Box::new(move || {
                    let server = common::spawn_server_with(common::server_config(&[]), Some(sftp_handler(&fs)));
                    Some(ironssh_tokio::proxy::Upstream::new(
                        Box::new(server),
                        common::injected_config(),
                    ))
                }),
                recorders: std::collections::HashMap::new(),
            };
            tokio::spawn(ironssh_tokio::proxy::relay(socket, common::proxy_config(), filter));
        }
    });
    (port, log)
}

/// A test server (or the test proxy in front of one) on a local port, a user key it accepts, and the
/// OpenSSH tools.
struct OpenSsh {
    ssh: PathBuf,
    dir: PathBuf,
    key_path: PathBuf,
    port: u16,
    fs: SharedFs,
    /// `user@127.0.0.1`, or `alice@127.0.0.1` through the proxy.
    destination: String,
    proxy_log: Option<Arc<Mutex<common::ProxyLog>>>,
}

impl Drop for OpenSsh {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl OpenSsh {
    /// `None` when `IRONSSH_TEST_OPENSSH` is not set.
    async fn start(configure: impl FnOnce(&mut ServerConfig)) -> Option<Self> {
        Self::start_with(configure, false).await
    }

    /// Through the test proxy.
    async fn through_proxy() -> Option<Self> {
        Self::start_with(|_| {}, true).await
    }

    async fn start_with(configure: impl FnOnce(&mut ServerConfig), proxy: bool) -> Option<Self> {
        let ssh = PathBuf::from(std::env::var_os("IRONSSH_TEST_OPENSSH")?);
        let key = picky::ssh::SshPrivateKey::generate_ed25519(None, Some("openssh-test-key".to_owned())).unwrap();
        let user_key = UserKey::from_picky(key.clone()).unwrap();
        let fs = SharedFs::default();
        let (port, destination, proxy_log) = if proxy {
            let (port, log) = listen_proxy(user_key.public_key_blob().to_vec(), Arc::clone(&fs)).await;
            (port, "alice@127.0.0.1", Some(log))
        } else {
            let mut config = common::server_config(&[&user_key]);
            configure(&mut config);
            (listen(config, Arc::clone(&fs)).await, "user@127.0.0.1", None)
        };

        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ironssh-openssh-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("id_ed25519");
        std::fs::write(&key_path, key.to_string().unwrap()).unwrap();
        // OpenSSH refuses a private key others can read.
        let _ = Command::new("chmod").arg("600").arg(&key_path).status();
        Some(Self {
            ssh,
            dir,
            key_path,
            port,
            fs,
            destination: destination.to_owned(),
            proxy_log,
        })
    }

    /// The key exchange methods this `ssh` offers (`ssh -Q kex`): ML-KEM needs OpenSSH 9.9 or later, sntrup761
    /// 8.5.
    fn supported_kex(&self) -> Vec<String> {
        Command::new(&self.ssh)
            .args(["-Q", "kex"])
            .output()
            .map(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The method both sides should settle on: our first post-quantum one that this `ssh` has, or
    /// `curve25519-sha256`.
    fn best_kex(&self) -> String {
        let supported = self.supported_kex();
        ironssh_connector::Algorithms::default()
            .kex
            .into_iter()
            .find(|name| {
                supported.contains(name)
                    && ironssh_connector::KexMethod::from_name(name).is_some_and(|kex| kex.is_post_quantum())
            })
            .unwrap_or_else(|| "curve25519-sha256".to_owned())
    }

    /// Another tool of the same installation.
    fn tool(&self, name: &str) -> PathBuf {
        let mut path = self.ssh.with_file_name(name);
        if let Some(extension) = self.ssh.extension() {
            path.set_extension(extension);
        }
        path
    }

    /// The options every tool gets, then `extra` as `-o` options.
    fn options(&self, extra: &[&str]) -> Vec<String> {
        // OpenSSH keeps the first value of an option: a default is left out when `extra` sets it.
        let mut args = vec!["-F".to_owned(), "none".to_owned()];
        for default in [
            "BatchMode=yes",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "LogLevel=ERROR",
            "IdentitiesOnly=yes",
        ] {
            let key = default.split('=').next().unwrap_or_default();
            if !extra.iter().any(|option| option.starts_with(&format!("{key}="))) {
                args.push("-o".to_owned());
                args.push(default.to_owned());
            }
        }
        args.push("-i".to_owned());
        args.push(self.key_path.to_string_lossy().into_owned());
        for option in extra {
            args.push("-o".to_owned());
            args.push((*option).to_owned());
        }
        args
    }

    async fn run(mut command: Command, stdin: Vec<u8>) -> Output {
        tokio::task::spawn_blocking(move || {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            let writer = std::thread::spawn(move || {
                use std::io::Write as _;
                let _ = input.write_all(&stdin);
            });
            let output = child.wait_with_output().unwrap();
            writer.join().unwrap();
            output
        })
        .await
        .unwrap()
    }

    /// `ssh` with `options` and `args` (before the destination), running `command` with `stdin`.
    async fn ssh_with(&self, options: &[&str], args: &[&str], command: &str, stdin: &[u8]) -> Output {
        let mut ssh = Command::new(&self.ssh);
        ssh.args(self.options(options))
            .arg("-p")
            .arg(self.port.to_string())
            .args(args)
            .arg(&self.destination);
        if !command.is_empty() {
            ssh.arg(command);
        }
        Self::run(ssh, stdin.to_vec()).await
    }

    /// `ssh` running `command`; checks that it succeeded and returns its standard output.
    async fn ssh(&self, options: &[&str], command: &str) -> String {
        let output = self.ssh_with(options, &[], command, b"").await;
        assert!(
            output.status.success(),
            "ssh {options:?} {command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// `sftp` running the commands of `batch`; checks that it succeeded and returns its standard output.
    async fn sftp(&self, batch: &str) -> String {
        self.sftp_with(&[], batch).await
    }

    /// With `args` before the destination.
    async fn sftp_with(&self, args: &[&str], batch: &str) -> String {
        let batch_path = self.dir.join("batch");
        std::fs::write(&batch_path, batch).unwrap();
        let mut sftp = Command::new(self.tool("sftp"));
        sftp.args(self.options(&[]))
            .arg("-S")
            .arg(&self.ssh)
            .arg("-P")
            .arg(self.port.to_string())
            .arg("-b")
            .arg(&batch_path)
            .args(args)
            .arg(&self.destination)
            .current_dir(&self.dir);
        let output = Self::run(sftp, Vec::new()).await;
        assert!(
            output.status.success(),
            "sftp: {}\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// `scp` with `args`, run in the scratch directory; checks that it succeeded.
    async fn scp(&self, args: &[&str]) {
        let mut scp = Command::new(self.tool("scp"));
        scp.args(self.options(&[]))
            .arg("-S")
            .arg(&self.ssh)
            .arg("-P")
            .arg(self.port.to_string())
            .args(args)
            .current_dir(&self.dir);
        let output = Self::run(scp, Vec::new()).await;
        assert!(
            output.status.success(),
            "scp {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

/// The post-quantum hybrid key exchange, our server against OpenSSH's client.
#[tokio::test]
async fn mlkem768x25519_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    if !openssh.supported_kex().iter().any(|kex| kex == "mlkem768x25519-sha256") {
        return; // OpenSSH before 9.9.
    }
    let output = openssh
        .ssh(&["KexAlgorithms=mlkem768x25519-sha256"], "echo post-quantum")
        .await;
    assert_eq!(output, "post-quantum\n");
}

/// OpenSSH before 9.9 has sntrup761 alone as its post-quantum method, ahead of the classical ones: reproduced
/// with newer versions by leaving their ML-KEM out.
#[tokio::test]
async fn sntrup761_by_default_with_openssh_before_9_9() {
    for proxy in [false, true] {
        let openssh = if proxy {
            OpenSsh::through_proxy().await
        } else {
            OpenSsh::start(|_| {}).await
        };
        let Some(openssh) = openssh else {
            return;
        };
        let supported = openssh.supported_kex();
        let old = "sntrup761x25519-sha512@openssh.com";
        if !supported.iter().any(|kex| kex == old) {
            return; // OpenSSH before 8.5.
        }
        let mut options = vec!["LogLevel=DEBUG1"];
        if supported.iter().any(|kex| kex.starts_with("mlkem")) {
            options.push("KexAlgorithms=-mlkem*");
        }
        let output = openssh.ssh_with(&options, &[], "echo ok", b"").await;
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"ok\n", "{log}");
        assert!(
            log.contains("kex: algorithm: sntrup761x25519-sha512"),
            "proxy {proxy}: {log}"
        );
    }
}

/// With nothing configured on either side, OpenSSH's client gets a post-quantum key exchange when it has one
/// of ours, from the server and from the proxy; without its own, a classical one.
#[tokio::test]
async fn post_quantum_by_default_with_openssh() {
    for proxy in [false, true] {
        let openssh = if proxy {
            OpenSsh::through_proxy().await
        } else {
            OpenSsh::start(|_| {}).await
        };
        let Some(openssh) = openssh else {
            return;
        };
        for (options, expected) in [
            (vec!["LogLevel=DEBUG1"], openssh.best_kex()),
            (
                vec!["LogLevel=DEBUG1", "KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256"],
                "curve25519-sha256".to_owned(),
            ),
        ] {
            let output = openssh.ssh_with(&options, &[], "echo ok", b"").await;
            let log = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.stdout, b"ok\n", "{log}");
            assert!(
                log.lines()
                    .any(|line| line.trim_end().ends_with(&format!("kex: algorithm: {expected}"))),
                "proxy {proxy}, expected {expected}: {log}"
            );
        }
    }
}

/// Every key exchange method the client offers, each alone, served to OpenSSH's client.
#[tokio::test]
async fn every_key_exchange_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let supported = openssh.supported_kex();
    for kex in ironssh_connector::Algorithms::default().kex {
        if !supported.contains(&kex) {
            continue;
        }
        let output = openssh.ssh(&[&format!("KexAlgorithms={kex}")], "echo ok").await;
        assert_eq!(output, "ok\n", "{kex}");
    }
}

/// Every cipher, every MAC with a non-AEAD cipher, and every host key algorithm, each alone.
#[tokio::test]
async fn every_cipher_mac_and_host_key_with_openssh() {
    use picky::key::EcCurve;

    let generate = |key: picky::ssh::SshPrivateKey| UserKey::from_picky(key).expect("key");
    let Some(openssh) = OpenSsh::start(|config| {
        config.extra_host_keys = vec![
            generate(picky::ssh::SshPrivateKey::generate_rsa(2048, None, None).unwrap()),
            generate(picky::ssh::SshPrivateKey::generate_ec(EcCurve::NistP256, None, None).unwrap()),
            generate(picky::ssh::SshPrivateKey::generate_ec(EcCurve::NistP384, None, None).unwrap()),
            generate(picky::ssh::SshPrivateKey::generate_ec(EcCurve::NistP521, None, None).unwrap()),
        ];
    })
    .await
    else {
        return;
    };
    let algorithms = ironssh_connector::Algorithms::default();
    for cipher in &algorithms.ciphers {
        let output = openssh.ssh(&[&format!("Ciphers={cipher}")], "echo ok").await;
        assert_eq!(output, "ok\n", "{cipher}");
    }
    for mac in &algorithms.macs {
        let options = ["Ciphers=aes128-ctr".to_owned(), format!("MACs={mac}")];
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        let output = openssh.ssh(&options, "echo ok").await;
        assert_eq!(output, "ok\n", "{mac}");
    }
    for host_key in [
        "ssh-ed25519",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ] {
        let output = openssh
            .ssh(&[&format!("HostKeyAlgorithms={host_key}")], "echo ok")
            .await;
        assert_eq!(output, "ok\n", "{host_key}");
    }
}

/// `zlib@openssh.com` with OpenSSH's client (`Compression yes`), through a transfer large enough to span
/// many packets of one zlib stream.
#[tokio::test]
async fn compression_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let output = openssh.ssh(&["Compression=yes"], "flood 1048576").await;
    assert_eq!(output.len(), 1 << 20);
}

/// Exit statuses, standard input streamed to `cat`, and a shell on a pseudo-terminal (`ssh -tt`).
#[tokio::test]
async fn exec_stdin_and_pty_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let output = openssh.ssh_with(&[], &[], "exit 42", b"").await;
    assert_eq!(output.status.code(), Some(42));

    let input = pattern(300_000);
    let output = openssh.ssh_with(&[], &[], "cat", &input).await;
    assert!(output.status.success());
    assert!(
        output.stdout == input,
        "echoed {} of {} bytes",
        output.stdout.len(),
        input.len()
    );

    let output = openssh
        .ssh_with(&["SetEnv=LANG=C.UTF-8"], &["-tt"], "", b"echo typed\npty\nexit 3\n")
        .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "{stdout}");
    assert!(stdout.contains("typed"), "{stdout}");
    // The test shell answers `pty` with the terminal type and size; without one it says `no pty`.
    assert!(!stdout.contains("no pty"), "{stdout}");
}

/// Stdio forwarding (`ssh -W`, as `ProxyJump` uses) and local port forwarding (`ssh -L`) to the test
/// server's `direct-tcpip` echo service.
#[tokio::test]
async fn forwarding_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let input = pattern(100_000);
    let output = openssh.ssh_with(&[], &["-W", "echo:7"], "", &input).await;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        output.stdout == input,
        "echoed {} of {} bytes",
        output.stdout.len(),
        input.len()
    );

    // `-L` on a free port while the session runs `cat`, which ends when ssh's standard input closes.
    let local = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let socks = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let forward = format!("{local}:echo:7");
    let mut ssh = Command::new(&openssh.ssh);
    ssh.args(openssh.options(&["ExitOnForwardFailure=yes"]))
        .arg("-p")
        .arg(openssh.port.to_string())
        .args([
            "-N",
            "-D",
            &format!("127.0.0.1:{socks}"),
            "-L",
            &forward,
            "user@127.0.0.1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = ssh.spawn().unwrap();
    let mut stream = None;
    for _ in 0..300 {
        if let Ok(connected) = tokio::net::TcpStream::connect(("127.0.0.1", local)).await {
            stream = Some(connected);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut stream = stream.expect("ssh -L listens");
    stream.write_all(b"through -L").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();

    // The SOCKS server of ssh as a proxy of this client.
    for kind in [
        ironssh_tokio::OutboundProxyKind::Socks4a,
        ironssh_tokio::OutboundProxyKind::Socks5,
    ] {
        let proxy = ironssh_tokio::OutboundProxy::new(kind, "127.0.0.1", socks);
        let mut stream = proxy.connect("echo", 7).await.unwrap();
        stream.write_all(b"proxied").await.unwrap();
        let mut proxied = [0; 7];
        stream.read_exact(&mut proxied).await.unwrap();
        assert_eq!(&proxied, b"proxied");
        let error = proxy.connect("other", 7).await.unwrap_err().to_string();
        assert!(error.starts_with(&format!("the proxy 127.0.0.1:{socks} ")), "{error}");
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(echoed, b"through -L");
}

/// `sftp` in batch mode: upload, listing, rename, download, directories, `df` (`statvfs@openssh.com`)
/// and removal, on the test server's SFTP subsystem.
#[tokio::test]
async fn sftp_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let data = pattern(1_500_000);
    std::fs::write(openssh.file("upload.bin"), &data).unwrap();
    let output = openssh
        .sftp(
            "mkdir /dir\n\
             put upload.bin /dir/file.bin\n\
             ls -l /dir\n\
             rename /dir/file.bin /dir/renamed.bin\n\
             get /dir/renamed.bin download.bin\n\
             df -h /\n\
             pwd\n",
        )
        .await;
    assert!(
        output.contains("renamed.bin") || output.contains("file.bin"),
        "{output}"
    );
    assert!(std::fs::read(openssh.file("download.bin")).unwrap() == data);
    openssh.sftp("rm /dir/renamed.bin\nrmdir /dir\n").await;
    let fs = openssh.fs.lock().unwrap();
    let nodes = fs.as_ref().unwrap().nodes();
    assert!(
        !nodes.contains_key(b"/dir".as_slice()),
        "{:?}",
        nodes.keys().collect::<Vec<_>>()
    );
}

/// Each file and directory under `path`, by relative name: its mode, modification time and contents.
#[cfg(unix)]
fn tree(path: &std::path::Path) -> std::collections::BTreeMap<PathBuf, (u32, i64, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt as _;
    let mut found = std::collections::BTreeMap::new();
    let mut pending = vec![path.to_owned()];
    while let Some(next) = pending.pop() {
        let metadata = std::fs::metadata(&next).unwrap();
        let contents = if metadata.is_dir() {
            pending.extend(std::fs::read_dir(&next).unwrap().map(|entry| entry.unwrap().path()));
            Vec::new()
        } else {
            std::fs::read(&next).unwrap()
        };
        found.insert(
            next.strip_prefix(path).unwrap().to_owned(),
            (metadata.mode(), metadata.mtime(), contents),
        );
    }
    found
}

/// Trees with their modes and times, resumed transfers and small and large requests, with files on the disk.
#[cfg(unix)]
#[tokio::test]
async fn trees_and_resumed_transfers_with_openssh() {
    use std::os::unix::fs::PermissionsExt as _;

    let mut config = None;
    let Some(mut openssh) = OpenSsh::start(|server| config = Some(server.clone())).await else {
        return;
    };
    let root = openssh.file("root");
    std::fs::create_dir(&root).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    openssh.port = listener.local_addr().unwrap().port();
    let served = root.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let served = served.clone();
            let handler: common::SubsystemHandler = Box::new(move |_, mut stream| {
                let mut server = SftpServer::new(ironssh_sftp::local::LocalFs::new(&served).unwrap());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n @ 1..) = stream.read(&mut buf).await {
                        server.receive(&buf[..n]).unwrap();
                        while let Some(reply) = server.poll_reply() {
                            if stream.write_all(&reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
                true
            });
            let mut ours = common::spawn_server_with(config.clone().unwrap(), Some(handler));
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut ours).await;
            });
        }
    });

    let data: Vec<u8> = (0..5_000_001u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let source = openssh.file("tree");
    std::fs::create_dir_all(source.join("sub/empty")).unwrap();
    for (name, contents, mode) in [
        ("big", &data[..], 0o640),
        ("nothing", &[][..], 0o600),
        ("sub/read only", &data[..100_000], 0o400),
        ("sub/données 文件", &data[..1], 0o755),
    ] {
        std::fs::write(source.join(name), contents).unwrap();
        std::fs::set_permissions(source.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::fs::set_permissions(source.join("sub"), std::fs::Permissions::from_mode(0o750)).unwrap();
    for (i, name) in ["big", "sub/read only", "sub/empty", "sub", ""].iter().enumerate() {
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000 + i as u64);
        let file = std::fs::File::open(source.join(name)).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(time).set_accessed(time))
            .unwrap();
    }
    let expected = tree(&source);
    for (i, args) in [&[][..], &["-B", "261120", "-R", "128"], &["-B", "1000", "-R", "3"]]
        .into_iter()
        .enumerate()
    {
        let half = &data[..data.len() / 2];
        std::fs::write(root.join(format!("up{i}")), half).unwrap();
        std::fs::write(openssh.file(&format!("down{i}")), half).unwrap();
        let output = openssh
            .sftp_with(
                args,
                &format!(
                    "put -rp tree /tree{i}\nget -rp /tree{i} back{i}\nreput tree/big /up{i}\nreget /tree{i}/big down{i}\n\
                     ls -la /tree{i}/sub\nls -1 /tree{i}/*g\nchmod 604 /up{i}\nln /up{i} /hard{i}\n"
                ),
            )
            .await;
        assert!(output.contains("données 文件"), "{output}");
        for copy in [root.join(format!("tree{i}")), openssh.file(&format!("back{i}"))] {
            let actual = tree(&copy);
            assert_eq!(actual.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
            for (name, (mode, time, contents)) in &expected {
                let actual = &actual[name];
                assert_eq!(
                    (actual.0, actual.1),
                    (*mode, *time),
                    "{args:?} {} {name:?}",
                    copy.display()
                );
                assert!(actual.2 == *contents, "{args:?} {} {name:?}", copy.display());
            }
        }
        assert!(std::fs::read(root.join(format!("hard{i}"))).unwrap() == data);
        assert!(std::fs::read(openssh.file(&format!("down{i}"))).unwrap() == data);
        let mode = std::fs::metadata(root.join(format!("up{i}")))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o604);
    }
}

/// `scp` (over SFTP, OpenSSH 9's default) both ways, a file and a directory tree.
#[tokio::test]
async fn scp_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let data = pattern(700_000);
    std::fs::write(openssh.file("a.bin"), &data).unwrap();
    std::fs::create_dir_all(openssh.file("tree/sub")).unwrap();
    std::fs::write(openssh.file("tree/sub/b.txt"), b"nested").unwrap();
    openssh.scp(&["a.bin", "user@127.0.0.1:/a.bin"]).await;
    openssh.scp(&["-r", "tree", "user@127.0.0.1:/tree"]).await;
    openssh.scp(&["user@127.0.0.1:/a.bin", "back.bin"]).await;
    openssh.scp(&["-r", "user@127.0.0.1:/tree", "tree-back"]).await;
    assert!(std::fs::read(openssh.file("back.bin")).unwrap() == data);
    assert_eq!(std::fs::read(openssh.file("tree-back/sub/b.txt")).unwrap(), b"nested");
}

/// Agent forwarding (`ssh -A`): the test server lists the forwarded agent's keys through an
/// `auth-agent@openssh.com` channel. Needs `ssh-agent` and `ssh-add` beside `ssh`.
#[tokio::test]
async fn agent_forwarding_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let socket = openssh.file("agent.sock");
    let mut agent = Command::new(openssh.tool("ssh-agent"))
        .arg("-D")
        .arg("-a")
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..300 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let added = Command::new(openssh.tool("ssh-add"))
        .arg(&openssh.key_path)
        .env("SSH_AUTH_SOCK", &socket)
        .output()
        .unwrap();
    let output = if added.status.success() {
        let mut ssh = Command::new(&openssh.ssh);
        ssh.args(openssh.options(&[]))
            .arg("-p")
            .arg(openssh.port.to_string())
            .args(["-A", "user@127.0.0.1", "ssh-add"])
            .env("SSH_AUTH_SOCK", &socket);
        Some(OpenSsh::run(ssh, Vec::new()).await)
    } else {
        None
    };
    let _ = agent.kill();
    let _ = agent.wait();
    let added_stderr = String::from_utf8_lossy(&added.stderr);
    let output = output.unwrap_or_else(|| panic!("ssh-add: {added_stderr}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("openssh-test-key"), "{stdout}");
}

/// Remote port forwarding (`ssh -R`): the test server answers each `tcpip-forward` with one connection,
/// which ssh carries to a local listener.
#[tokio::test]
async fn remote_forwarding_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward = format!("7000:127.0.0.1:{}", target.local_addr().unwrap().port());
    let mut ssh = Command::new(&openssh.ssh);
    ssh.args(openssh.options(&["ExitOnForwardFailure=yes"]))
        .arg("-p")
        .arg(openssh.port.to_string())
        .args(["-N", "-R", &forward, "user@127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ssh.spawn().unwrap();
    let accepted = tokio::time::timeout(std::time::Duration::from_secs(20), target.accept()).await;
    let mut received = Vec::new();
    if let Ok(Ok((mut stream, _))) = accepted {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_to_end(&mut received)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    let received = String::from_utf8_lossy(&received);
    assert!(
        received.starts_with("forwarded to ") && received.trim_end().ends_with(":7000"),
        "{received:?}"
    );
}

/// OpenSSH's client through the proxy: the login (alice's key, injected upstream credentials), commands
/// and a refused one, a recorded pty session, the SFTP filter refusing removals under `/protected`, and
/// the forwarding policy (`direct-tcpip` to `blocked` and `tcpip-forward` on 7777 refused).
#[tokio::test]
async fn through_the_proxy_with_openssh() {
    let Some(openssh) = OpenSsh::through_proxy().await else {
        return;
    };
    let log = Arc::clone(openssh.proxy_log.as_ref().unwrap());
    assert_eq!(openssh.ssh(&[], "echo proxied").await, "proxied\n");
    // The proxy's own side compresses with OpenSSH's client (and negotiates ML-KEM by default).
    let output = openssh
        .ssh(
            &["Compression=yes", &format!("KexAlgorithms={}", openssh.best_kex())],
            "flood 300000",
        )
        .await;
    assert_eq!(output.len(), 300_000);
    let refused = openssh.ssh_with(&[], &[], "forbidden", b"").await;
    assert!(!refused.status.success());

    let output = openssh.ssh_with(&[], &["-tt"], "", b"echo recorded\nexit 4\n").await;
    assert_eq!(output.status.code(), Some(4));

    std::fs::write(openssh.file("x.txt"), b"keep me").unwrap();
    let output = openssh
        .sftp(
            "mkdir /protected\n\
             put x.txt /protected/x.txt\n\
             -rm /protected/x.txt\n\
             put x.txt /free.txt\n\
             rm /free.txt\n\
             ls /protected\n",
        )
        .await;
    assert!(output.contains("x.txt"), "{output}");

    let input = pattern(50_000);
    let output = openssh.ssh_with(&[], &["-W", "echo:7"], "", &input).await;
    assert!(
        output.stdout == input,
        "echoed {} of {} bytes",
        output.stdout.len(),
        input.len()
    );
    let output = openssh.ssh_with(&[], &["-W", "blocked:7"], "", b"").await;
    assert!(!output.status.success());
    let output = openssh
        .ssh_with(
            &["ExitOnForwardFailure=yes"],
            &["-N", "-R", "7777:127.0.0.1:9"],
            "",
            b"",
        )
        .await;
    assert!(!output.status.success());

    // The proxy logs a recording when its channel closes, which may come after ssh exits.
    for _ in 0..300 {
        let recorded = log
            .lock()
            .unwrap()
            .recordings
            .iter()
            .any(|recording| recording.contains("recorded"));
        if recorded {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let log = log.lock().unwrap();
    assert!(
        log.logins
            .iter()
            .all(|(user, method)| user == "alice" && *method == "publickey"),
        "{:?}",
        log.logins
    );
    assert!(
        log.refused.iter().any(|entry| entry.contains("forbidden")),
        "{:?}",
        log.refused
    );
    assert!(
        log.refused.iter().any(|entry| entry.contains("blocked")),
        "{:?}",
        log.refused
    );
    assert!(
        log.refused.iter().any(|entry| entry.contains("7777")),
        "{:?}",
        log.refused
    );
    assert_eq!(log.sftp_refused, ["Remove /protected/x.txt"]);
    assert!(
        log.sftp.iter().any(|entry| entry == "Remove /free.txt"),
        "{:?}",
        log.sftp
    );
    assert!(
        log.recordings.iter().any(|recording| recording.contains("recorded")),
        "{:?}",
        log.recordings
    );
    drop(log);
    let fs = openssh.fs.lock().unwrap();
    let nodes = fs.as_ref().unwrap().nodes();
    assert!(nodes.contains_key(b"/protected/x.txt".as_slice()) && !nodes.contains_key(b"/free.txt".as_slice()));
}

/// A host certificate signed by `ssh-keygen -h`, served by the test server and trusted by OpenSSH's client
/// through an `@cert-authority` line alone (strict host key checking, no known key).
#[tokio::test]
async fn host_certificate_with_openssh() {
    if std::env::var_os("IRONSSH_TEST_OPENSSH").is_none() {
        return;
    }
    let host = picky::ssh::SshPrivateKey::generate_ed25519(None, Some("host".to_owned())).unwrap();
    let ca = picky::ssh::SshPrivateKey::generate_ed25519(None, Some("host-ca".to_owned())).unwrap();
    let work = std::env::temp_dir().join(format!("ironssh-hostcert-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("ca"), ca.to_string().unwrap()).unwrap();
    let _ = Command::new("chmod").arg("600").arg(work.join("ca")).status();
    let host_public = host.public_key().to_string().unwrap();
    std::fs::write(work.join("host.pub"), &host_public).unwrap();
    let ssh = PathBuf::from(std::env::var_os("IRONSSH_TEST_OPENSSH").unwrap());
    let keygen = {
        let mut path = ssh.with_file_name("ssh-keygen");
        if let Some(extension) = ssh.extension() {
            path.set_extension(extension);
        }
        path
    };
    let signed = Command::new(keygen)
        .args(["-q", "-s"])
        .arg(work.join("ca"))
        .args(["-h", "-I", "test-host", "-n", "127.0.0.1", "-V", "-1d:+1d"])
        .arg(work.join("host.pub"))
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "ssh-keygen: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let certificate_line = std::fs::read_to_string(work.join("host-cert.pub")).unwrap();
    let certificate = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        certificate_line.split_whitespace().nth(1).unwrap(),
    )
    .unwrap();
    let ca_public = ca.public_key().to_string().unwrap();
    let _ = std::fs::remove_dir_all(&work);

    let host_key = UserKey::from_picky(host).unwrap();
    let Some(openssh) = OpenSsh::start(|config| {
        config.host_key = host_key;
        config.host_certificates = vec![certificate];
    })
    .await
    else {
        return;
    };
    let known_hosts = openssh.file("known_hosts");
    std::fs::write(
        &known_hosts,
        format!("@cert-authority [127.0.0.1]:{} {}\n", openssh.port, ca_public.trim()),
    )
    .unwrap();
    let known_hosts_option = format!("UserKnownHostsFile={}", known_hosts.display());
    let output = openssh
        .ssh(&["StrictHostKeyChecking=yes", &known_hosts_option], "echo certified")
        .await;
    assert_eq!(output, "certified\n");

    // Another CA: refused.
    let other = picky::ssh::SshPrivateKey::generate_ed25519(None, None).unwrap();
    std::fs::write(
        &known_hosts,
        format!(
            "@cert-authority [127.0.0.1]:{} {}\n",
            openssh.port,
            other.public_key().to_string().unwrap().trim()
        ),
    )
    .unwrap();
    let output = openssh
        .ssh_with(
            &["StrictHostKeyChecking=yes", &known_hosts_option],
            &[],
            "echo certified",
            b"",
        )
        .await;
    assert!(!output.status.success());
}

impl OpenSsh {
    /// `ssh` answering password prompts with `secret` through `SSH_ASKPASS`, with `options`.
    async fn ssh_with_password(&self, options: &[&str], command: &str) -> Output {
        let askpass = self.file("askpass.sh");
        std::fs::write(&askpass, "#!/bin/sh\necho secret\n").unwrap();
        let _ = Command::new("chmod").arg("700").arg(&askpass).status();
        let mut all = vec!["BatchMode=no", "NumberOfPasswordPrompts=1"];
        all.extend_from_slice(options);
        let mut ssh = Command::new(&self.ssh);
        ssh.args(self.options(&all))
            .arg("-p")
            .arg(self.port.to_string())
            .arg(&self.destination)
            .arg(command)
            .env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "none:0");
        Self::run(ssh, Vec::new()).await
    }
}

/// `password` and `keyboard-interactive` with OpenSSH's client (answers through `SSH_ASKPASS`), and a
/// wrong password refused.
#[tokio::test]
async fn password_and_keyboard_interactive_with_openssh() {
    let Some(openssh) = OpenSsh::start(|config| {
        config.keyboard_interactive = vec![("Password: ".to_owned(), false)];
    })
    .await
    else {
        return;
    };
    for method in ["password", "keyboard-interactive"] {
        let option = format!("PreferredAuthentications={method}");
        let output = openssh.ssh_with_password(&[&option], "echo in").await;
        assert!(
            output.status.success(),
            "{method}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"in\n", "{method}");
    }
    let Some(refusing) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let askpass = refusing.file("askpass.sh");
    let mut ssh = Command::new(&refusing.ssh);
    std::fs::write(&askpass, "#!/bin/sh\necho wrong\n").unwrap();
    let _ = Command::new("chmod").arg("700").arg(&askpass).status();
    ssh.args(refusing.options(&[
        "BatchMode=no",
        "NumberOfPasswordPrompts=1",
        "PreferredAuthentications=password",
    ]))
    .arg("-p")
    .arg(refusing.port.to_string())
    .arg(&refusing.destination)
    .arg("echo in")
    .env("SSH_ASKPASS", &askpass)
    .env("SSH_ASKPASS_REQUIRE", "force")
    .env("DISPLAY", "none:0");
    let output = OpenSsh::run(ssh, Vec::new()).await;
    assert!(!output.status.success());
}

/// A user certificate signed by `ssh-keygen -s`, presented by OpenSSH's client (it loads `<key>-cert.pub`
/// beside the key) to a server that trusts the CA and not the key itself.
#[tokio::test]
async fn user_certificate_with_openssh() {
    if std::env::var_os("IRONSSH_TEST_OPENSSH").is_none() {
        return;
    }
    let ca = picky::ssh::SshPrivateKey::generate_ed25519(None, Some("user-ca".to_owned())).unwrap();
    let ca_blob = UserKey::from_picky(ca.clone()).unwrap().public_key_blob().to_vec();
    let Some(openssh) = OpenSsh::start(move |config| {
        config.authorized_keys.clear();
        config.trusted_user_ca_keys = vec![ca_blob];
    })
    .await
    else {
        return;
    };
    // Without the certificate: refused.
    let refused = openssh.ssh_with(&[], &[], "echo in", b"").await;
    assert!(!refused.status.success());

    let ca_path = openssh.file("user_ca");
    std::fs::write(&ca_path, ca.to_string().unwrap()).unwrap();
    let _ = Command::new("chmod").arg("600").arg(&ca_path).status();
    let public = Command::new(openssh.tool("ssh-keygen"))
        .arg("-y")
        .arg("-f")
        .arg(&openssh.key_path)
        .output()
        .unwrap();
    assert!(public.status.success());
    std::fs::write(openssh.file("id_ed25519.pub"), &public.stdout).unwrap();
    let signed = Command::new(openssh.tool("ssh-keygen"))
        .args(["-q", "-s"])
        .arg(&ca_path)
        .args(["-I", "test-user", "-n", "user", "-V", "-1d:+1d"])
        .arg(openssh.file("id_ed25519.pub"))
        .output()
        .unwrap();
    assert!(signed.status.success(), "{}", String::from_utf8_lossy(&signed.stderr));
    assert!(openssh.file("id_ed25519-cert.pub").exists());
    assert_eq!(openssh.ssh(&[], "echo certified").await, "certified\n");

    // A certificate for another principal: refused.
    let other = Command::new(openssh.tool("ssh-keygen"))
        .args(["-q", "-s"])
        .arg(&ca_path)
        .args(["-I", "test-user", "-n", "someone-else", "-V", "-1d:+1d"])
        .arg(openssh.file("id_ed25519.pub"))
        .output()
        .unwrap();
    assert!(other.status.success());
    let refused = openssh.ssh_with(&[], &[], "echo in", b"").await;
    assert!(!refused.status.success());
}

/// Unix socket forwarding with OpenSSH's client: `-L port:/socket` (`direct-streamlocal@openssh.com`) to
/// the test server's echo socket, and `-R /socket:host:port` (`streamlocal-forward@openssh.com`), which the
/// test server answers with one connection.
#[tokio::test]
async fn unix_socket_forwarding_with_openssh() {
    let Some(openssh) = OpenSsh::start(|_| {}).await else {
        return;
    };
    let local = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let forward = format!("{local}:/run/echo.sock");
    let mut ssh = Command::new(&openssh.ssh);
    ssh.args(openssh.options(&["ExitOnForwardFailure=yes"]))
        .arg("-p")
        .arg(openssh.port.to_string())
        .args(["-N", "-L", &forward, &openssh.destination])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ssh.spawn().unwrap();
    let mut stream = None;
    for _ in 0..300 {
        if let Ok(connected) = tokio::net::TcpStream::connect(("127.0.0.1", local)).await {
            stream = Some(connected);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut stream = stream.expect("ssh -L listens");
    stream.write_all(b"to a socket").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(echoed, b"to a socket");

    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward = format!("/run/remote.sock:127.0.0.1:{}", target.local_addr().unwrap().port());
    let mut ssh = Command::new(&openssh.ssh);
    ssh.args(openssh.options(&["ExitOnForwardFailure=yes"]))
        .arg("-p")
        .arg(openssh.port.to_string())
        .args(["-N", "-R", &forward, &openssh.destination])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ssh.spawn().unwrap();
    let accepted = tokio::time::timeout(std::time::Duration::from_secs(20), target.accept()).await;
    let mut received = Vec::new();
    if let Ok(Ok((mut stream, _))) = accepted {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_to_end(&mut received)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(String::from_utf8_lossy(&received), "forwarded to /run/remote.sock\n");
}

/// Key exchanges in the middle of transfers both ways, with compression, from OpenSSH's side (`RekeyLimit`),
/// from the server's, and through the proxy; then `scp` through the proxy.
#[tokio::test]
async fn rekeys_under_load_with_openssh() {
    let input = pattern(6 << 20);
    let limits = [
        ("RekeyLimit=1M", None),
        ("RekeyLimit=1G", Some(1 << 20)),
        ("RekeyLimit=1M", Some(1 << 20)),
    ];
    let mut cases = Vec::new();
    for (client, server) in limits {
        let Some(openssh) = OpenSsh::start(|config| config.rekey_after_bytes = server).await else {
            return;
        };
        cases.push((client, openssh));
    }
    cases.push(("RekeyLimit=1M", OpenSsh::through_proxy().await.unwrap()));
    let mut runs = tokio::task::JoinSet::new();
    let input = Arc::new(input);
    let cases: Vec<_> = cases
        .into_iter()
        .map(|(limit, openssh)| (limit, Arc::new(openssh)))
        .collect();
    for (limit, openssh) in &cases {
        for compression in ["Compression=no", "Compression=yes"] {
            let (options, openssh, input) = ([*limit, compression], Arc::clone(openssh), Arc::clone(&input));
            runs.spawn(async move {
                let output = openssh.ssh_with(&options, &[], "cat", &input).await;
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{options:?}: {error}");
                assert!(
                    output.stdout == *input,
                    "{options:?}: {} bytes, {error}",
                    output.stdout.len()
                );
            });
        }
    }
    while let Some(result) = runs.join_next().await {
        result.unwrap();
    }

    let (_, proxied) = cases.last().unwrap();
    std::fs::write(proxied.file("a.bin"), &*input).unwrap();
    proxied.scp(&["a.bin", "alice@127.0.0.1:/a.bin"]).await;
    proxied.scp(&["alice@127.0.0.1:/a.bin", "back.bin"]).await;
    assert!(std::fs::read(proxied.file("back.bin")).unwrap() == *input);
}

/// One connection shared by many `ssh` (`ControlMaster`), to the test server and through the proxy: sessions
/// side by side, and remote forwards added and cancelled while it runs.
#[cfg(unix)]
#[tokio::test]
async fn multiplexing_with_openssh() {
    for proxy in [false, true] {
        let openssh = if proxy {
            OpenSsh::through_proxy().await
        } else {
            OpenSsh::start(|_| {}).await
        };
        let Some(openssh) = openssh else {
            return;
        };
        let openssh = Arc::new(openssh);
        let control = format!("ControlPath={}", openssh.file("control").display());
        let mut master = Command::new(&openssh.ssh)
            .args(openssh.options(&["ControlMaster=yes", &control]))
            .arg("-p")
            .arg(openssh.port.to_string())
            .args(["-N", &openssh.destination])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..300 {
            if openssh.file("control").exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let input = Arc::new(pattern(1 << 20));
        let mut sessions = tokio::task::JoinSet::new();
        for i in 0..6 {
            let (openssh, control, input) = (Arc::clone(&openssh), control.clone(), Arc::clone(&input));
            sessions.spawn(async move {
                let output = openssh.ssh_with(&[&control], &[], "cat", &input).await;
                assert!(
                    output.status.success() && output.stdout == *input,
                    "session {i}: {output:?}"
                );
                assert_eq!(openssh.ssh(&[&control], &format!("echo {i}")).await, format!("{i}\n"));
            });
        }
        while let Some(result) = sessions.join_next().await {
            result.unwrap();
        }

        // The test server opens one connection for each forward it is asked for.
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forward = format!("7000:127.0.0.1:{}", target.local_addr().unwrap().port());
        for round in 0..3 {
            let output = openssh
                .ssh_with(&[&control], &["-O", "forward", "-R", &forward], "", b"")
                .await;
            assert!(output.status.success(), "{round}: {output:?}");
            let (mut stream, _) = tokio::time::timeout(std::time::Duration::from_secs(10), target.accept())
                .await
                .unwrap_or_else(|_| panic!("proxy {proxy}, round {round}: no connection"))
                .unwrap();
            let mut received = String::new();
            stream.read_to_string(&mut received).await.unwrap();
            assert!(received.starts_with("forwarded to "), "{received}");
            let output = openssh
                .ssh_with(&[&control], &["-O", "cancel", "-R", &forward], "", b"")
                .await;
            assert!(output.status.success(), "{round}: {output:?}");
        }
        assert_eq!(openssh.ssh(&[&control], "echo still here").await, "still here\n");
        let _ = openssh.ssh_with(&[&control], &["-O", "exit"], "", b"").await;
        let _ = master.kill();
        let _ = master.wait();
    }
}
