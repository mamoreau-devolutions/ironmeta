//! The client and the proxy with OpenSSH's server.
//!
//! Skipped unless `IRONSSH_TEST_SSHD` has the absolute path of `sshd`, and `IRONSSH_TEST_SSH_KEYGEN` that of `ssh-keygen`,
//! next to which the other tools are. Each test starts an `sshd` of its own, as the current user, on a port of 127.0.0.1,
//! with its configuration and keys in a temporary folder.

#![cfg(unix)]
#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironssh_tokio::proxy::Upstream;
use ironssh_tokio::{
    Agent, AuthMethodKind, ChannelEvent, Client, Config, ConnectOptions, ConnectorError, Credentials, FileAttributes,
    HostKeyPolicy, KnownHostStatus, KnownHosts, OpenFlags, PtyRequest, ScpEntry, ScpOptions, ScpReceiver, ScpSender,
    SftpPath, StatusCode, TerminalModes, TokioError, TokioResult, UserCertificateOptions, UserKey,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

async fn limited<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(LIMIT, future).await.expect("in time")
}

/// A server, which ends with it.
struct Sshd {
    dir: PathBuf,
    tools: PathBuf,
    port: u16,
    process: Child,
    log: Arc<Mutex<String>>,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.process.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn save(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn user() -> String {
    std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).unwrap()
}

impl Sshd {
    /// `None` when the variables are not set. `settings` come first in `sshd_config`, where the first value of a keyword
    /// wins, with `{0}` for the folder; `prepare` writes files there before.
    async fn start(settings: &str, prepare: impl AsyncFnOnce(&Self)) -> Option<Self> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

        let program = std::env::var_os("IRONSSH_TEST_SSHD")?;
        let tools = PathBuf::from(std::env::var_os("IRONSSH_TEST_SSH_KEYGEN")?)
            .parent()?
            .to_owned();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ironssh-sshd-{}-{n}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Until the real one runs.
        let mut server = Self {
            dir,
            tools,
            port: 0,
            process: Command::new("true").spawn().unwrap(),
            log: Arc::default(),
        };
        server.keygen(&["-t", "ed25519", "-N", "", "-f", "host"]).await;
        server.keygen(&["-t", "ed25519", "-N", "", "-f", "user"]).await;
        std::fs::copy(server.path("user.pub"), server.path("authorized")).unwrap();
        prepare(&server).await;
        for _ in 0..3 {
            // Somebody else may take the port meanwhile.
            server.port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let dir = server.dir.display().to_string();
            save(
                &server.path("config"),
                &format!(
                    "ListenAddress 127.0.0.1:{}\n{}\nHostKey {dir}/host\nAuthorizedKeysFile {dir}/authorized\nPidFile none\n\
                     UsePAM no\nStrictModes no\nPermitUserRC no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                     PrintLastLog no\nPrintMotd no\nMaxStartups 100\nLogLevel VERBOSE\nSubsystem sftp internal-sftp\n",
                    server.port,
                    settings.replace("{0}", &dir)
                ),
            );
            let mut process = Command::new(&program)
                .args(["-D", "-e", "-f"])
                .arg(server.path("config"))
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut errors = process.stderr.take().unwrap();
            server.process = process;
            let log = Arc::clone(&server.log);
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                while let Ok(n @ 1..) = errors.read(&mut buf).await {
                    log.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            });
            for _ in 0..200 {
                if server.log().contains("Server listening") {
                    return Some(server);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        panic!("sshd does not start: {}", server.log());
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn at(&self, name: &str) -> String {
        self.path(name).display().to_string()
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    async fn keygen(&self, args: &[&str]) {
        let output = Command::new(self.tools.join("ssh-keygen"))
            .arg("-q")
            .args(args)
            .current_dir(&self.dir)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn key(&self, name: &str) -> UserKey {
        UserKey::from_openssh(&self.read(name), None).unwrap()
    }

    fn config_with(&self, keys: Vec<UserKey>) -> Config {
        let mut credentials = Credentials::password(user(), "");
        credentials.password = None;
        credentials.private_keys = keys;
        let fingerprint = {
            let (known, _) = KnownHosts::parse(&format!("server {}", self.read("host.pub")));
            HostKeyPolicy::KnownHosts {
                known_hosts: known,
                host: "server".to_owned(),
                port: 22,
            }
        };
        let mut config = Config::new(credentials, fingerprint);
        config.auth_methods = vec![AuthMethodKind::PublicKey];
        config
    }

    fn config(&self) -> Config {
        self.config_with(vec![self.key("user")])
    }

    async fn connect(&self, config: Config) -> TokioResult<Client> {
        limited(Client::connect(("127.0.0.1", self.port), config)).await
    }

    async fn login(&self) -> Client {
        self.connect(self.config()).await.unwrap()
    }
}

async fn check(client: &Client) {
    let output = limited(client.exec("echo ok; exit 3")).await.unwrap();
    assert_eq!((output.stdout, output.exit_status), (b"ok\n".to_vec(), Some(3)));
}

fn is_login_refused(result: &TokioResult<Client>) -> bool {
    matches!(
        result,
        Err(TokioError::Connector(ConnectorError::AuthenticationFailed { .. }))
    )
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Bytes that do not repeat in blocks.
fn bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[1]
        })
        .collect()
}

/// `data` through `cat`, both ways at once.
async fn echo(client: &Client, data: &[u8]) {
    let mut channel = client.open_session().await.unwrap();
    channel.exec("cat").await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
    let mut echoed = Vec::new();
    let (written, read) = limited(async {
        tokio::join!(
            async {
                writer.write_all(data).await?;
                writer.shutdown().await
            },
            reader.read_to_end(&mut echoed)
        )
    })
    .await;
    written.unwrap();
    read.unwrap();
    assert!(echoed == data, "{} of {}", echoed.len(), data.len());
}

/// Keys of PEM files, encrypted too, and the questions about the host key.
#[tokio::test]
async fn pem_keys_and_host_key_questions() {
    let forms = [
        ("rsa", "PEM"),
        ("rsa", "PKCS8"),
        ("ecdsa", "PEM"),
        ("ecdsa", "PKCS8"),
        ("ed25519", "RFC4716"),
    ];
    let Some(server) = Sshd::start("", async |server| {
        let mut authorized = String::new();
        for (kind, form) in forms {
            let name = format!("{kind}-{form}");
            server
                .keygen(&["-t", kind, "-m", form, "-N", "a secret", "-f", &name])
                .await;
            authorized += &server.read(&format!("{name}.pub"));
        }
        save(&server.path("authorized"), &authorized);
    })
    .await
    else {
        return;
    };
    let mut known = String::new();
    for (kind, form) in forms {
        let key = UserKey::parse(&server.read(&format!("{kind}-{form}")), Some("a secret")).unwrap();
        let mut config = server.config_with(vec![key]);
        config.host_key_policy = HostKeyPolicy::Ask {
            known_hosts: KnownHosts::parse(&known).0,
            host: "server".to_owned(),
            port: 22,
        };
        let expected = if known.is_empty() {
            KnownHostStatus::Unknown
        } else {
            KnownHostStatus::Trusted
        };
        let (tell, asked) = std::sync::mpsc::channel();
        let options = ConnectOptions::new(config).on_host_key(move |question| {
            tell.send(question).unwrap();
            async { true }
        });
        let client = limited(Client::connect_with(("127.0.0.1", server.port), options))
            .await
            .unwrap();
        check(&client).await;
        let question = asked.recv().unwrap();
        assert_eq!(question.status, expected);
        known = KnownHosts::remember(&known, "server", &question.key).unwrap();
        assert!(
            server
                .read("host.pub")
                .starts_with(known.trim_start_matches("server ").trim_end())
        );
    }
}

// ---- Algorithms ----

/// Each algorithm that both have, on its own, with a second key exchange.
#[tokio::test]
async fn each_algorithm() {
    let settings = "HostKey {0}/rsa\nHostKey {0}/ec256\nHostKey {0}/ec384\nHostKey {0}/ec521";
    let Some(server) = Sshd::start(settings, async |server| {
        server.keygen(&["-t", "rsa", "-N", "", "-f", "rsa"]).await;
        let mut authorized = format!("{}{}", server.read("authorized"), server.read("rsa.pub"));
        for bits in ["256", "384", "521"] {
            let name = format!("ec{bits}");
            server.keygen(&["-t", "ecdsa", "-b", bits, "-N", "", "-f", &name]).await;
            authorized += &server.read(&format!("{name}.pub"));
        }
        std::fs::write(server.path("authorized"), authorized).unwrap();
    })
    .await
    else {
        return;
    };
    let mut config = server.config();
    config.host_key_policy = HostKeyPolicy::AcceptAny;
    let mut cases = Vec::new();
    let mut add = |name: &str, change: &dyn Fn(&mut Config)| {
        let mut config = config.clone();
        change(&mut config);
        cases.push((name.to_owned(), config));
    };
    let one = |name: &str| vec![name.to_owned()];
    for name in &config.algorithms.kex {
        add(name, &|c| c.algorithms.kex = one(name));
    }
    for name in &config.algorithms.ciphers {
        add(name, &|c| c.algorithms.ciphers = one(name));
    }
    for name in &config.algorithms.macs {
        add(name, &|c| {
            c.algorithms.macs = one(name);
            c.algorithms.ciphers = one("aes256-ctr");
        });
    }
    for name in &config.algorithms.host_key {
        add(name, &|c| c.algorithms.host_key = one(name));
    }
    for name in ["rsa", "ec256", "ec384", "ec521"] {
        add(name, &|c| c.credentials.private_keys = vec![server.key(name)]);
    }
    let mut tested = Vec::new();
    for (name, config) in cases {
        match server.connect(config).await {
            Ok(client) => {
                check(&client).await;
                client.rekey().await.unwrap();
                check(&client).await;
                tested.push(name);
            }
            // This version does not have it, or the server no certificate.
            Err(TokioError::Connector(ConnectorError::NoCommonAlgorithm { .. })) => {}
            Err(e) => panic!("{name}: {e}"),
        }
    }
    assert!(tested.len() >= 25, "{tested:?}");
}

#[tokio::test]
async fn compression() {
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    let mut config = server.config();
    config.algorithms.prefer_compression();
    let client = server.connect(config).await.unwrap();
    let lines: String = (0..200_000).map(|i| format!("line {i}\n")).collect();
    echo(&client, lines.as_bytes()).await;
    client.rekey().await.unwrap();
    echo(&client, lines.as_bytes()).await;
}

/// Input in many small writes while the output comes: OpenSSH for Windows hangs in some runs, this server must not.
#[tokio::test]
async fn small_writes_and_output_at_once() {
    const LINES: usize = 20_000;
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    for _ in 0..5 {
        let client = server.login().await;
        let mut channel = client.open_session().await.unwrap();
        channel.exec("grep ironssh").await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
        let writing = tokio::spawn(async move {
            for i in 0..LINES {
                writer
                    .write_all(format!("line {i} ironssh\n").as_bytes())
                    .await
                    .unwrap();
            }
            writer.shutdown().await.unwrap();
        });
        let mut output = String::new();
        limited(reader.read_to_string(&mut output)).await.unwrap();
        writing.await.unwrap();
        assert_eq!(output.lines().count(), LINES);
    }
}

// ---- Certificates ----

/// Certificates of this library and of `ssh-keygen`, and those that the server must refuse.
#[tokio::test]
async fn user_certificates() {
    let Some(server) = Sshd::start("TrustedUserCAKeys {0}/ca.pub", async |server| {
        server.keygen(&["-t", "ed25519", "-N", "", "-f", "ca"]).await;
    })
    .await
    else {
        return;
    };
    let ca = server.key("ca");
    let valid = UserCertificateOptions::new("a test", vec![user()], now(), 3600);
    for (kind, bits) in [("ed25519", "256"), ("ecdsa", "256"), ("ecdsa", "521"), ("rsa", "2048")] {
        let name = format!("{kind}{bits}");
        server.keygen(&["-t", kind, "-b", bits, "-N", "", "-f", &name]).await;
        let key = server.key(&name);
        let connect = async |change: &dyn Fn(&mut UserCertificateOptions)| {
            let mut options = valid.clone();
            change(&mut options);
            let line = ca.sign_user_certificate(&key, &options).unwrap();
            server
                .connect(server.config_with(vec![key.clone().with_certificate(&line).unwrap()]))
                .await
        };
        check(&connect(&|_| {}).await.unwrap()).await;
        let client = connect(&|o| {
            o.force_command = Some("echo forced".to_owned());
            o.source_address = Some("127.0.0.0/8".to_owned());
        })
        .await
        .unwrap();
        assert_eq!(client.exec("echo other").await.unwrap().stdout, b"forced\n");

        let names = format!("other,{}", user());
        let public = format!("{name}.pub");
        server
            .keygen(&["-s", "ca", "-I", "id", "-n", &names, "-V", "-5m:+1h", &public])
            .await;
        let line = server.read(&format!("{name}-cert.pub"));
        let certified = key.clone().with_certificate(&line).unwrap();
        check(&server.connect(server.config_with(vec![certified])).await.unwrap()).await;

        for refused in [
            connect(&|o| o.principals = vec!["somebody".to_owned()]).await,
            connect(&|o| o.valid_before = now() - 60).await,
            connect(&|o| (o.valid_after, o.valid_before) = (now() + 3600, now() + 7200)).await,
            connect(&|o| o.source_address = Some("192.0.2.1".to_owned())).await,
            server.connect(server.config_with(vec![key.clone()])).await,
        ] {
            assert!(is_login_refused(&refused), "{name}: {refused:?}");
        }
    }
}

/// Host certificates of `ssh-keygen`, against the lines of a `known_hosts` file.
#[tokio::test]
async fn host_certificates() {
    for kind in ["ed25519", "ecdsa", "rsa"] {
        let settings = "HostKey {0}/key\nHostCertificate {0}/key-cert.pub";
        let Some(server) = Sshd::start(settings, async |server| {
            server.keygen(&["-t", "ecdsa", "-N", "", "-f", "ca"]).await;
            server.keygen(&["-t", "ecdsa", "-N", "", "-f", "other"]).await;
            server.keygen(&["-t", kind, "-N", "", "-f", "key"]).await;
            let names = "server.example,127.0.0.1";
            server
                .keygen(&["-s", "ca", "-h", "-I", "host", "-n", names, "-V", "-5m:+1h", "key.pub"])
                .await;
        })
        .await
        else {
            return;
        };
        let connect = async |known: String, host: &str| {
            let mut config = server.config();
            config.host_key_policy = HostKeyPolicy::KnownHosts {
                known_hosts: KnownHosts::parse(&known).0,
                host: host.to_owned(),
                port: 22,
            };
            server.connect(config).await
        };
        let (ca, other, plain) = (server.read("ca.pub"), server.read("other.pub"), server.read("key.pub"));
        let client = connect(format!("@cert-authority *.example {ca}"), "server.example")
            .await
            .unwrap();
        assert!(client.info().negotiated.host_key.ends_with("-cert-v01@openssh.com"));
        check(&client).await;
        client.rekey().await.unwrap();
        check(&client).await;
        let client = connect(format!("server.example {plain}"), "server.example")
            .await
            .unwrap();
        assert!(!client.info().negotiated.host_key.contains("-cert-"));
        for refused in [
            connect(format!("@cert-authority * {other}"), "server.example").await,
            connect(format!("@cert-authority * {ca}"), "elsewhere.example").await,
            connect(format!("@cert-authority * {ca}@revoked * {ca}"), "server.example").await,
            connect(format!("@cert-authority * {ca}@revoked * {plain}"), "server.example").await,
        ] {
            let e = refused.expect_err("refused");
            assert!(format!("{e:?}").contains("HostKey"), "{kind}: {e:?}");
        }
    }
}

// ---- The agent ----

/// OpenSSH's agent with keys of each type and certificates, for the login and forwarded to a session.
#[tokio::test]
async fn the_agent() {
    let Some(server) = Sshd::start("TrustedUserCAKeys {0}/ca.pub", async |server| {
        server.keygen(&["-t", "ed25519", "-N", "", "-f", "ca"]).await;
    })
    .await
    else {
        return;
    };
    let socket = server.at("agent");
    let _agent = Command::new(server.tools.join("ssh-agent"))
        .args(["-D", "-a", &socket])
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    limited(async {
        while UnixStream::connect(&socket).await.is_err() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    let add = async |arg: &str| {
        let status = Command::new(server.tools.join("ssh-add"))
            .args(["-q", arg])
            .env("SSH_AUTH_SOCK", &socket)
            .stderr(Stdio::null())
            .status();
        assert!(status.await.unwrap().success(), "{arg}");
    };
    for (kind, certified) in [
        ("ed25519", false),
        ("ecdsa", false),
        ("rsa", false),
        ("rsa", true),
        ("ed25519", true),
    ] {
        let name = format!("{kind}-{certified}");
        server.keygen(&["-t", kind, "-N", "", "-C", &name, "-f", &name]).await;
        let public = format!("{name}.pub");
        if certified {
            server
                .keygen(&["-s", "ca", "-I", "id", "-n", &user(), "-V", "-5m:+1h", &public])
                .await;
        }
        let known = if certified { String::new() } else { server.read(&public) };
        std::fs::write(server.path("authorized"), known).unwrap();
        add("-D").await;
        add(&server.at(&name)).await;
        let agent = Agent::connect(&socket).await.unwrap();
        let connect = Client::connect_with_agent(("127.0.0.1", server.port), server.config_with(Vec::new()), agent);
        let client = limited(connect).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        let path = socket.clone();
        let forwarding = client.forward_agent(move || {
            let path = path.clone();
            async move { Agent::connect(&path).await }
        });
        let mut channel = client.open_session().await.unwrap();
        channel.request_agent_forwarding().await.unwrap();
        channel
            .exec(&format!("{} -l", server.tools.join("ssh-add").display()))
            .await
            .unwrap();
        let output = limited(channel.collect()).await.unwrap();
        assert!(String::from_utf8_lossy(&output.stdout).contains(&name), "{output:?}");
        assert_eq!(output.exit_status, Some(0));
        forwarding.abort();
    }
}

// ---- Transfers ----

/// Large transfers both ways while the server, the client or both keep changing the keys.
#[tokio::test(flavor = "multi_thread")]
async fn rekeying_during_transfers() {
    for (theirs, ours) in [("1M", None), ("default", Some(1 << 20)), ("700K", Some(1_000_000))] {
        let Some(server) = Sshd::start(&format!("RekeyLimit {theirs}\nLogLevel DEBUG1"), async |_| {}).await else {
            return;
        };
        let mut config = server.config();
        config.rekey_after_bytes = ours;
        let client = server.connect(config).await.unwrap();
        let sftp = client.sftp().await.unwrap();
        let data = bytes(16 << 20);
        let path = server.at("large");
        tokio::join!(echo(&client, &data), echo(&client, &data), async {
            sftp.write_file(&path, &data).await.unwrap();
            assert!(sftp.read_file(&path).await.unwrap() == data);
        });
        assert!(std::fs::read(&path).unwrap() == data);
        let exchanges = server.log().matches("SSH2_MSG_NEWKEYS sent").count();
        assert!(exchanges > 50, "{theirs} {ours:?}: {exchanges}");
    }
}

/// Commands that end before their input, output that nobody reads, and channels that are given up, at once.
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_transfers() {
    let Some(server) = Sshd::start("MaxSessions 120", async |_| {}).await else {
        return;
    };
    let client = server.login().await;
    let data = vec![0u8; 8 << 20];
    std::fs::write(server.path("zeros"), &data).unwrap();
    let mut unread = client.open_session().await.unwrap();
    unread.exec("head -c 20000000 /dev/zero").await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..20usize {
        let (client, data, path) = (client.clone(), data.clone(), server.at("zeros"));
        tasks.push(tokio::spawn(async move {
            let mut early = client.open_session().await.unwrap();
            early.exec("exit 5").await.unwrap();
            // It fails once the server closed the channel, or it all went into the window.
            let _ = limited(early.write(&data)).await;
            assert_eq!(limited(early.collect()).await.unwrap().exit_status, Some(5));

            let mut abandoned = client.open_session().await.unwrap();
            abandoned.exec("cat /dev/zero").await.unwrap();
            let mut stream = abandoned.into_stream();
            limited(stream.read_exact(&mut vec![0; 100_000 * i])).await.unwrap();
            drop(stream);

            let sftp = client.sftp().await.unwrap();
            // Given up in the middle.
            let _ = tokio::time::timeout(Duration::from_millis(5), sftp.read_file(&path)).await;
            assert_eq!(limited(sftp.read_file(&path)).await.unwrap().len(), data.len());
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(limited(unread.collect()).await.unwrap().stdout.len(), 20_000_000);
    let mut tasks = Vec::new();
    for i in 0..100 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            client.exec(&format!("sleep 0.3; echo {i}")).await
        }));
    }
    for (i, task) in tasks.into_iter().enumerate() {
        assert_eq!(
            limited(task).await.unwrap().unwrap().stdout,
            format!("{i}\n").into_bytes()
        );
    }
}

// ---- Forwardings ----

async fn round_trip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite>(stream: S) {
    let data = bytes(3_000_000);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut echoed = Vec::new();
    let (written, read) = limited(async {
        tokio::join!(
            async {
                writer.write_all(&data).await?;
                writer.shutdown().await
            },
            reader.read_to_end(&mut echoed)
        )
    })
    .await;
    written.unwrap();
    read.unwrap();
    assert!(echoed == data, "{} of {}", echoed.len(), data.len());
}

/// Local, remote and dynamic, over TCP and Unix sockets, several at once, each to its end.
#[tokio::test(flavor = "multi_thread")]
async fn forwardings() {
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    let client = server.login().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let unix_target = UnixListener::bind(server.path("target")).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = target.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = unix_target.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    let bind = async || {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    };
    let (listener, local) = bind().await;
    client.forward_local(listener, "127.0.0.1", port);
    let (listener, to_socket) = bind().await;
    client.forward_local_to_socket(listener, &server.at("target"));
    let (listener, dynamic) = bind().await;
    client.forward_dynamic(listener);
    let (remote, _task) = client
        .forward_remote_to("127.0.0.1", 0, format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let remote = std::net::SocketAddr::from(([127, 0, 0, 1], u16::try_from(remote).unwrap()));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        for address in [local, to_socket, remote] {
            tasks.push(tokio::spawn(async move {
                round_trip(TcpStream::connect(address).await.unwrap()).await;
            }));
        }
        tasks.push(tokio::spawn(async move {
            let mut socket = TcpStream::connect(dynamic).await.unwrap();
            socket.write_all(&[5, 1, 0]).await.unwrap();
            socket.read_exact(&mut [0; 2]).await.unwrap();
            let [high, low] = port.to_be_bytes();
            socket.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low]).await.unwrap();
            let mut answer = [0; 10];
            socket.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[1], 0);
            round_trip(socket).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    // A socket of the server that comes back here.
    let mut listener = client.forward_remote_socket(&server.at("listener")).await.unwrap();
    let mut socket = UnixStream::connect(server.path("listener")).await.unwrap();
    let (channel, _) = limited(listener.accept()).await.unwrap();
    let mut stream = channel.into_stream();
    socket.write_all(b"ping").await.unwrap();
    let mut received = [0; 4];
    limited(stream.read_exact(&mut received)).await.unwrap();
    assert_eq!(&received, b"ping");

    // Nothing listens there, and the address that the server already has.
    let refused = client.open_direct_tcpip("127.0.0.1", 1, local).await;
    assert!(matches!(refused, Err(TokioError::ChannelOpenFailed { .. })));
    let refused = client.forward_remote("127.0.0.1", u32::from(server.port)).await;
    assert!(matches!(refused, Err(TokioError::RequestRefused)));
    check(&client).await;
}

// ---- SFTP ----

#[tokio::test]
async fn files() {
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    let client = server.login().await;
    let sftp = client.sftp().await.unwrap();
    let at = |name: &str| server.at(&format!("files/{name}"));
    let read = |name: &str| std::fs::read(at(name)).unwrap();
    let is = |code: StatusCode, result: Result<(), TokioError>| match result {
        Err(TokioError::Sftp { code: actual, .. }) => assert_eq!(actual, code),
        other => panic!("{other:?}"),
    };
    sftp.mkdir(&server.at("files")).await.unwrap();

    for len in [0, 1, 32767, 32768, 32769, 261_120, 261_121, 7_000_001] {
        let data = bytes(len);
        let name = "données 文件";
        sftp.write_file(&at(name), &data).await.unwrap();
        assert!(read(name) == data, "{len}");
        assert!(sftp.read_file(&at(name)).await.unwrap() == data, "{len}");
    }

    // Names that are not UTF-8, used as they are listed: decoded as text, they would be one.
    sftp.mkdir(&at("bytes")).await.unwrap();
    let dir = SftpPath::from(at("bytes"));
    for name in [b"caf\xE8", b"caf\xE9"] {
        sftp.write_file(dir.join(name), name).await.unwrap();
        let local = Path::new(&at("bytes")).join::<&OsStr>(OsStrExt::from_bytes(name));
        assert_eq!(std::fs::read(local).unwrap(), name);
    }
    let listed = sftp.read_dir(&dir).await.unwrap();
    assert_eq!(listed.len(), 2);
    for entry in listed {
        let path = dir.join(&entry.filename);
        assert_eq!(sftp.read_file(&path).await.unwrap(), entry.filename.as_bytes());
        assert_eq!(sftp.realpath(&path).await.unwrap(), path);
        let renamed = dir.join(b"\xFF");
        sftp.rename(&path, &renamed).await.unwrap();
        sftp.symlink(dir.join("link"), &renamed).await.unwrap();
        assert_eq!(sftp.readlink(dir.join("link")).await.unwrap(), renamed);
        sftp.remove(dir.join("link")).await.unwrap();
        sftp.remove(&renamed).await.unwrap();
    }
    sftp.rmdir(&dir).await.unwrap();

    // A listing in many answers.
    sftp.mkdir(&at("many")).await.unwrap();
    let names: Vec<_> = (0..3000).map(|i| format!("file-{i:05}")).collect();
    for name in &names {
        std::fs::write(at(&format!("many/{name}")), "").unwrap();
    }
    let mut listed: Vec<_> = sftp
        .read_dir(&at("many"))
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.filename)
        .collect();
    listed.retain(|name| name != "." && name != "..");
    listed.sort();
    assert_eq!(listed, names);

    // Attributes.
    std::fs::write(at("a"), "0123456789").unwrap();
    let attributes = FileAttributes {
        permissions: Some(0o600),
        atime_mtime: Some((1_000_000_000, 1_100_000_000)),
        ..FileAttributes::default()
    };
    sftp.setstat(&at("a"), attributes).await.unwrap();
    assert_eq!(sftp.stat(&at("a")).await.unwrap().atime_mtime.unwrap().1, 1_100_000_000);
    let size = FileAttributes {
        size: Some(4),
        ..FileAttributes::default()
    };
    sftp.setstat(&at("a"), size).await.unwrap();
    let stat = sftp.stat(&at("a")).await.unwrap();
    assert_eq!(
        (stat.size, stat.permissions.unwrap() & 0o7777, stat.is_file()),
        (Some(4), 0o600, true)
    );
    assert_eq!(read("a"), b"0123");

    // Links.
    sftp.symlink(&at("link"), "a").await.unwrap();
    assert_eq!(std::fs::read_link(at("link")).unwrap(), Path::new("a"));
    assert_eq!(sftp.readlink(&at("link")).await.unwrap(), "a");
    assert_eq!(sftp.realpath(&at("link")).await.unwrap(), at("a"));
    let times = FileAttributes {
        atime_mtime: Some((1, 2)),
        ..FileAttributes::default()
    };
    sftp.lsetstat(&at("link"), times).await.unwrap();
    assert_eq!(sftp.lstat(&at("link")).await.unwrap().atime_mtime.unwrap().1, 2);
    assert_ne!(sftp.stat(&at("link")).await.unwrap().atime_mtime.unwrap().1, 2);
    sftp.hardlink(&at("a"), &at("hard")).await.unwrap();
    assert_eq!(read("hard"), b"0123");

    // Names that exist.
    sftp.write_file(&at("b"), b"b").await.unwrap();
    is(StatusCode::FAILURE, sftp.rename(&at("b"), &at("a")).await);
    sftp.posix_rename(&at("b"), &at("a")).await.unwrap();
    assert_eq!(read("a"), b"b");

    // One file, in place.
    let flags = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0 | OpenFlags::CREATE.0);
    let file = sftp.open(&at("c"), flags).await.unwrap();
    file.write(100_000, b"end").await.unwrap();
    assert_eq!(file.read(5, 10).await.unwrap(), Some(vec![0; 10]));
    assert_eq!(file.read(100_000, 10).await.unwrap(), Some(b"end".to_vec()));
    assert_eq!(file.read(200_000, 10).await.unwrap(), None);
    file.fsync().await.unwrap();
    assert_ne!(file.statvfs().await.unwrap().block_size, 0);
    assert_eq!(file.stat().await.unwrap().size, Some(100_003));
    let copy = sftp.open(&at("copy"), flags).await.unwrap();
    sftp.copy_data(&file, 99_999, 4, &copy, 0).await.unwrap();
    copy.close().await.unwrap();
    file.close().await.unwrap();
    assert_eq!(read("copy"), b"\0end");

    // The rest of the extensions.
    assert_eq!(sftp.limits().await.unwrap().max_read_length, 261_120);
    assert_ne!(sftp.statvfs(&server.at("files")).await.unwrap().blocks, 0);
    let home = std::env::var("HOME").unwrap();
    assert_eq!(sftp.expand_path("~/x").await.unwrap(), format!("{home}/x"));
    if sftp.has_extension("home-directory") {
        assert_eq!(sftp.home_directory(&user()).await.unwrap(), home);
    }

    // A file without a size, a full disk, and a file that grows while it is read.
    let expected = std::fs::read("/proc/filesystems").unwrap();
    assert_eq!(sftp.read_file("/proc/filesystems").await.unwrap(), expected);
    is(
        StatusCode::FAILURE,
        sftp.write_file("/dev/full", &bytes(3_000_000)).await,
    );
    std::fs::write(at("log"), bytes(1_000_000)).unwrap();
    let mut log = std::fs::OpenOptions::new().append(true).open(at("log")).unwrap();
    let growing = std::thread::spawn(move || {
        for _ in 0..2000 {
            std::io::Write::write_all(&mut log, &[b'x'; 777]).unwrap();
        }
    });
    let seen = sftp.read_file(&at("log")).await.unwrap();
    growing.join().unwrap();
    assert!(seen.len() >= 1_000_000 && read("log").starts_with(&seen));

    // Errors, after which the session goes on.
    is(StatusCode::NO_SUCH_FILE, sftp.read_file(&at("missing")).await.map(drop));
    is(StatusCode::NO_SUCH_FILE, sftp.read_dir(&at("missing")).await.map(drop));
    is(StatusCode::FAILURE, sftp.mkdir(&at("many")).await);
    is(StatusCode::FAILURE, sftp.rmdir(&at("many")).await);
    is(
        StatusCode::PERMISSION_DENIED,
        sftp.write_file("/ironssh-test", b"").await,
    );
    is(StatusCode::FAILURE, sftp.read_file(&server.at("files")).await.map(drop));
    sftp.remove(&at("a")).await.unwrap();
    assert!(!Path::new(&at("a")).exists());
}

// ---- Sessions ----

/// The terminal gets the modes that were asked for, and a break.
#[tokio::test]
async fn terminal_modes_and_break() {
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    let client = server.login().await;
    let mut channel = client.open_session().await.unwrap();
    // No ECHO, and Ctrl+X as VINTR.
    let request = PtyRequest {
        term: "xterm".to_owned(),
        width_chars: 90,
        height_rows: 30,
        modes: TerminalModes {
            modes: vec![(53, 0), (1, 24)],
        },
        ..PtyRequest::default()
    };
    limited(channel.request_pty_with(request)).await.unwrap();
    limited(channel.exec("stty -a; read line")).await.unwrap();
    assert!(limited(channel.send_break(Duration::from_millis(500))).await.unwrap());
    channel.write(b"\n").await.unwrap();
    let output = String::from_utf8(limited(channel.collect()).await.unwrap().stdout).unwrap();
    for part in ["rows 30; columns 90;", "intr = ^X;", " -echo "] {
        assert!(output.contains(part), "{output}");
    }
}

/// Files and directories both ways, with OpenSSH's `scp` on the server.
#[tokio::test]
async fn scp() {
    let Some(server) = Sshd::start("", async |_| {}).await else {
        return;
    };
    let client = server.login().await;
    let plain = ScpOptions::default();
    let all = ScpOptions {
        recursive: true,
        preserve: true,
        ..plain.clone()
    };
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let time = |path: &Path| std::fs::metadata(path).unwrap().modified().unwrap();
    let old = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);

    // One file: its new name, a directory to put it in, a size of zero.
    let data = bytes(1_000_003);
    std::fs::write(server.path("a"), &data).unwrap();
    std::fs::write(server.path("empty"), "").unwrap();
    std::fs::create_dir(server.path("into")).unwrap();
    for (from, to, result) in [
        ("a", "it's a \"$HOME\" *;b", "it's a \"$HOME\" *;b"),
        ("a", "into", "into/a"),
        ("empty", "into", "into/empty"),
    ] {
        limited(client.scp_upload(server.path(from), server.at(to), &plain))
            .await
            .unwrap();
        assert!(std::fs::read(server.path(result)).unwrap() == std::fs::read(server.path(from)).unwrap());
        limited(client.scp_download(server.at(result), server.path("back"), &plain))
            .await
            .unwrap();
        assert!(std::fs::read(server.path("back")).unwrap() == std::fs::read(server.path(from)).unwrap());
    }

    // A tree, with names that the shell, the protocol or UTF-8 could trip over.
    let odd = OsStr::from_bytes(b"caf\xe9 \\ -r");
    let tree = server.path("tree");
    std::fs::create_dir_all(tree.join("empty")).unwrap();
    std::fs::create_dir(tree.join("sub dir")).unwrap();
    std::fs::write(tree.join("sub dir").join(odd), &data).unwrap();
    std::fs::write(tree.join("run"), "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(tree.join("run"), std::fs::Permissions::from_mode(0o751)).unwrap();
    std::os::unix::fs::symlink("run", tree.join("link")).unwrap();
    for path in [tree.join("run"), tree.join("sub dir").join(odd), tree.join("sub dir")] {
        std::fs::File::open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old).set_accessed(old))
            .unwrap();
    }
    limited(client.scp_upload(&tree, server.at("sent"), &all))
        .await
        .unwrap();
    limited(client.scp_download(server.at("tree"), server.path("received"), &all))
        .await
        .unwrap();
    for copy in ["sent", "received"].map(|name| server.path(name)) {
        assert!(std::fs::read(copy.join("sub dir").join(odd)).unwrap() == data);
        assert!(copy.join("empty").is_dir());
        assert_eq!(mode(&copy.join("run")), 0o751);
        assert_eq!(std::fs::read(copy.join("link")).unwrap(), b"#!/bin/sh\n");
        for path in [copy.join("run"), copy.join("sub dir").join(odd), copy.join("sub dir")] {
            assert_eq!(time(&path), old, "{}", path.display());
        }
    }

    // One that cannot be read, a pipe and a link in a circle: the others are copied.
    std::os::unix::fs::symlink("..", tree.join("sub dir/circle")).unwrap();
    std::os::unix::fs::symlink("nothing", tree.join("broken")).unwrap();
    let error = limited(client.scp_upload(&tree, server.at("partly"), &all))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("circle") && error.contains("broken"), "{error}");
    std::fs::remove_file(tree.join("sub dir/circle")).unwrap();
    let error = limited(client.scp_download(server.at("tree"), server.path("partly back"), &all))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("broken") && !error.contains("run"), "{error}");
    for copy in ["partly", "partly back"].map(|name| server.path(name)) {
        assert_eq!(std::fs::read(copy.join("run")).unwrap(), b"#!/bin/sh\n");
        assert!(std::fs::read(copy.join("sub dir").join(odd)).unwrap() == data);
    }

    // What the server refuses, and what it should not send.
    let error = |result: TokioResult<()>| result.unwrap_err().to_string();
    let missing = limited(client.scp_download(server.at("missing"), server.path("x"), &plain)).await;
    assert!(error(missing).contains("No such file"));
    let missing = limited(client.scp_upload(server.path("a"), server.at("missing/x"), &plain)).await;
    assert!(error(missing).contains("No such file"));
    let full = limited(client.scp_upload(server.path("a"), "/dev/full", &plain)).await;
    assert!(error(full).contains("No space left"));
    let directory = limited(client.scp_download(server.at("tree"), server.path("x"), &plain)).await;
    assert!(error(directory).contains("not a regular file"));
    assert!(error(limited(client.scp_upload(&tree, server.at("x"), &plain)).await).contains("a directory"));
    let program = |program: &str| ScpOptions {
        program: program.to_owned(),
        ..all.clone()
    };
    let none = limited(client.scp_download("a", server.path("x"), &program("no-such-scp"))).await;
    assert!(error(none).contains("no-such-scp"));
    for (says, expected) in [
        (r"D0755 0 d\nC0644 1 ../../escaped\n", "something else"),
        (r"D0755 0 d\nC0644 9 cut\nabc", "ended"),
        (r"Welcome!\n", "Welcome!"),
        ("", "ended"),
    ] {
        let program = program(&format!("printf '{says}'; exit 3 #"));
        let result = limited(client.scp_download("a", server.path("hostile"), &program)).await;
        let error = error(result);
        assert!(error.contains(expected), "{says}: {error}");
    }
    assert!(!server.path("escaped").exists());
    check(&client).await;

    // One by one, without the disk.
    let mut sender = ScpSender::start(&client, server.at("into"), &plain).await.unwrap();
    let too_long = "n".repeat(300);
    assert!(sender.file(&too_long, 0o644, 1, None, &mut &b"1"[..]).await.is_err());
    assert!(sender.is_usable());
    sender.file("one", 0o600, 3, None, &mut &b"123"[..]).await.unwrap();
    assert!(sender.finish().await.is_err());
    let mut receiver = ScpReceiver::start(&client, server.at("into"), &all).await.unwrap();
    let mut names = Vec::new();
    while let Some(entry) = limited(receiver.next_entry()).await.unwrap() {
        if let ScpEntry::File { name, size, .. } = entry {
            // The contents of the others are skipped.
            if size == 3 {
                let mut contents = Vec::new();
                receiver.copy_to(&mut contents).await.unwrap();
                assert_eq!(contents, b"123");
            }
            names.push(name.to_string());
        }
    }
    names.sort();
    assert_eq!(names, ["a", "empty", "one"]);
}

#[tokio::test]
async fn sessions() {
    let settings = "AcceptEnv IRONSSH_*\nBanner {0}/banner\nMaxSessions 3\nClientAliveInterval 1\nClientAliveCountMax 2\nMaxAuthTries 3\nHostKey {0}/host\nHostKey {0}/second";
    let Some(server) = Sshd::start(settings, async |server| {
        std::fs::write(server.path("banner"), "Bonjour à tous\n").unwrap();
        server.keygen(&["-t", "ecdsa", "-N", "", "-f", "second"]).await;
    })
    .await
    else {
        return;
    };
    let mut config = server.config();
    config.update_host_keys = true;
    let client = server.connect(config).await.unwrap();
    assert_eq!(client.banners(), ["Bonjour à tous\n"]);
    let keys = limited(client.wait_host_keys()).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&server.key("second").public_key_blob().to_vec()));

    let mut channel = client.open_session().await.unwrap();
    assert!(channel.env("IRONSSH_X", "é 1").await.unwrap());
    assert!(!channel.env("OTHER", "x").await.unwrap());
    channel
        .exec("printf '%s' \"$IRONSSH_X\"; echo err >&2; kill -TERM $$")
        .await
        .unwrap();
    let output = limited(channel.collect()).await.unwrap();
    assert_eq!((output.stdout, output.stderr), ("é 1".into(), b"err\n".to_vec()));
    assert_eq!(
        (output.exit_status, output.exit_signal.as_deref()),
        (None, Some("TERM"))
    );
    drop(channel);

    let mut channel = client.open_session().await.unwrap();
    channel.request_pty("xterm", 101, 33).await.unwrap();
    channel
        .exec("stty size; read x; stty size; echo $TERM; sleep 60")
        .await
        .unwrap();
    let mut seen = String::new();
    let mut signal = None;
    let mut step = 0;
    while let Some(event) = limited(channel.next_event()).await {
        match event {
            ChannelEvent::Data(data) => seen += &String::from_utf8_lossy(&data),
            ChannelEvent::ExitSignal { signal: name, .. } => signal = Some(name),
            _ => {}
        }
        if step == 0 && seen.contains("33 101") {
            step = 1;
            channel.window_change(90, 20).await.unwrap();
            channel.write(b"\r").await.unwrap();
        } else if step == 1 && seen.contains("20 90") && seen.contains("xterm") {
            step = 2;
            channel.signal("INT").await.unwrap();
        }
    }
    assert_eq!((step, signal.as_deref()), (2, Some("INT")), "{seen}");
    drop(channel);

    // More sessions than the server allows: the others go on.
    let mut open = Vec::new();
    for _ in 0..3 {
        let mut channel = client.open_session().await.unwrap();
        channel.exec("cat").await.unwrap();
        open.push(channel);
    }
    assert!(matches!(
        client.open_session().await,
        Err(TokioError::ChannelOpenFailed { .. })
    ));
    for mut channel in open {
        channel.eof().await.unwrap();
        assert_eq!(limited(channel.collect()).await.unwrap().exit_status, Some(0));
    }

    // The server asks whether an idle client is still there, and closes after 2 seconds without an answer.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    check(&client).await;

    // Too many wrong keys.
    let mut wrong = Vec::new();
    for i in 0..8 {
        let name = format!("wrong{i}");
        server.keygen(&["-t", "ed25519", "-N", "", "-f", &name]).await;
        wrong.push(server.key(&name));
    }
    assert!(is_login_refused(
        &server.connect(server.config_with(vec![wrong[0].clone()])).await
    ));
    let e = server.connect(server.config_with(wrong)).await.unwrap_err();
    assert!(e.to_string().contains("Too many authentication failures"), "{e}");

    // The server's process dies in the middle of a transfer.
    let mut channel = client.open_session().await.unwrap();
    channel.exec("kill -9 $PPID; cat /dev/zero").await.unwrap();
    let mut stream = channel.into_stream();
    let ended = limited(tokio::io::copy(&mut stream, &mut tokio::io::sink())).await;
    assert!(ended.is_err(), "{ended:?}");
    assert!(limited(client.exec("echo")).await.is_err());
}

// ---- The proxy, between OpenSSH's client and server ----

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy() {
    let Some(server) = Sshd::start("RekeyLimit 2M", async |_| {}).await else {
        return;
    };
    server.keygen(&["-t", "ed25519", "-N", "", "-f", "alice"]).await;
    let alice = server.key("alice").public_key_blob().to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (upstream_port, upstream_config) = (server.port, server.config());
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = upstream_config.clone();
            let filter = common::TestFilter {
                log: Arc::default(),
                alice_key: Some(alice.clone()),
                upstream: Box::new(move || {
                    let tcp = std::net::TcpStream::connect(("127.0.0.1", upstream_port)).ok()?;
                    tcp.set_nonblocking(true).ok()?;
                    let stream = TcpStream::from_std(tcp).ok()?;
                    Some(Upstream::new(Box::new(stream), config.clone()))
                }),
                recorders: std::collections::HashMap::new(),
            };
            tokio::spawn(ironssh_tokio::proxy::relay(socket, common::proxy_config(), filter));
        }
    });
    let run = async |tool: &str, args: &[&str], input: &str| {
        let mut process = Command::new(server.tools.join(tool))
            .args([
                "-F",
                "none",
                "-i",
                &server.at("alice"),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
            ])
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "RekeyLimit=3M",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = process.stdin.take().unwrap();
        let (_, output) = limited(async {
            tokio::join!(
                async move {
                    let _ = stdin.write_all(input.as_bytes()).await;
                },
                process.wait_with_output()
            )
        })
        .await;
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let data = bytes(20_000_000);
    std::fs::write(server.path("from"), &data).unwrap();
    let (from, up, down) = (server.at("from"), server.at("up"), server.at("down"));
    let batch = format!("put {from} {up}\nget {up} {down}\nls -l {up}\n");
    run("sftp", &["-b", "-", "-P", &port, "alice@127.0.0.1"], &batch).await;
    assert!(std::fs::read(down).unwrap() == data);
    for (i, size) in [("1", "261120"), ("2", "1000")] {
        let (from, up, down) = (
            server.at("from"),
            server.at(&format!("up{i}")),
            server.at(&format!("down{i}")),
        );
        std::fs::write(&up, &data[..19_000_000]).unwrap();
        std::fs::write(&down, &data[..19_000_000]).unwrap();
        let batch = format!("reput {from} {up}\nreget {up} {down}\n");
        run(
            "sftp",
            &["-B", size, "-R", "128", "-b", "-", "-P", &port, "alice@127.0.0.1"],
            &batch,
        )
        .await;
        assert!(std::fs::read(up).unwrap() == data);
        assert!(std::fs::read(down).unwrap() == data);
    }

    let lines: String = (0..300_000).map(|i| format!("line {i}\n")).collect();
    assert!(run("ssh", &["-p", &port, "alice@127.0.0.1", "cat"], &lines).await == lines.as_bytes());

    // The server's own first line, through a forwarding of the client.
    let target = format!("127.0.0.1:{}", server.port);
    let greeting = run("ssh", &["-p", &port, "-W", &target, "alice@127.0.0.1"], "SSH-2.0-x\r\n").await;
    assert!(greeting.starts_with(b"SSH-2.0-OpenSSH"), "{greeting:?}");
}
