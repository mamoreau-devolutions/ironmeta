//! Live tests against a real SSH server.
//!
//! Skipped unless `IRONSSH_TEST_SERVER` (`host` or `host:port`, port 22 by default), `RDP_USERNAME` and
//! `RDP_PASSWORD` are set. The credentials are only sent to the server, never printed.

use ironssh_tokio::{ChannelEvent, Client, Config, Credentials, HostKeyPolicy, TokioError, UserKey};

fn setup() -> Option<(String, Config)> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let server = var("IRONSSH_TEST_SERVER")?;
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let config = Config::new(
        Credentials {
            username: var("RDP_USERNAME")?,
            password: Some(var("RDP_PASSWORD")?.into()),
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    Some((server, config))
}

/// Connects, retrying a connection the server resets or closes before the login: with the default
/// `MaxStartups 10:30:100`, sshd drops some new connections while more than 10 are unauthenticated, which
/// these tests, run in parallel, reach.
async fn connect(server: &str, config: Config) -> Result<Client, TokioError> {
    let mut attempt = 0;
    loop {
        match Client::connect(server, config.clone()).await {
            Err(TokioError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset && attempt < 5 => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(200 * attempt)).await;
            }
            // The same, seen as a close once the identification lines were exchanged.
            Err(TokioError::Closed { .. }) if attempt < 5 => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(200 * attempt)).await;
            }
            result => return result,
        }
    }
}

#[tokio::test]
async fn exec_streams_and_exit_status() {
    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    assert!(client.info().server_identification.starts_with("SSH-2.0-"));
    assert_eq!(client.info().host_key_fingerprint_sha256.len(), 32);

    // The default shell on Windows is cmd.exe.
    let output = client.exec("echo out & echo err 1>&2 & exit 7").await.expect("exec");
    assert_eq!(output.exit_status, Some(7));
    assert!(String::from_utf8_lossy(&output.stdout).contains("out"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("err"));

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn concurrent_channels_on_one_connection() {
    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let tasks: Vec<_> = (0..4)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move { (i, client.exec(&format!("echo channel{i}")).await) })
        })
        .collect();
    for task in tasks {
        let (i, output) = task.await.expect("task");
        let output = output.expect("exec");
        assert_eq!(output.exit_status, Some(0));
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("channel{i}")));
    }
    client.rekey().await.expect("rekey");
    let output = client.exec("echo after-rekey").await.expect("exec after rekey");
    assert!(String::from_utf8_lossy(&output.stdout).contains("after-rekey"));
}

#[tokio::test]
async fn stdin_is_streamed() {
    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let mut channel = client.open_session().await.expect("open");
    // `findstr` echoes the matching lines of its input.
    channel.exec("findstr ironssh").await.expect("exec");
    let input: Vec<u8> = (0..2000)
        .flat_map(|i| format!("line {i} ironssh\r\n").into_bytes())
        .collect();
    channel.write(&input).await.expect("write");
    channel.eof().await.expect("eof");
    let mut stdout = Vec::new();
    let mut status = None;
    while let Some(event) = channel.next_event().await {
        match event {
            ChannelEvent::Data(data) => stdout.extend_from_slice(&data),
            ChannelEvent::ExitStatus(s) => status = Some(s),
            _ => {}
        }
    }
    assert_eq!(status, Some(0));
    let text = String::from_utf8_lossy(&stdout);
    assert_eq!(text.matches("ironssh").count(), 2000);
}

#[tokio::test]
async fn wrong_password_is_reported() {
    let Some((server, mut config)) = setup() else {
        return;
    };
    config.credentials.password = Some("not the password".to_owned().into());
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let error = connect(&server, config).await.expect_err("wrong password");
    assert!(
        matches!(
            error,
            TokioError::Connector(ironssh_tokio::ConnectorError::AuthenticationFailed { .. })
        ),
        "{error}"
    );
}

#[tokio::test]
async fn large_output_read_slowly_through_a_stream() {
    use tokio::io::AsyncReadExt;

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let mut channel = client.open_session().await.expect("open");
    const LEN: usize = 8 * 1024 * 1024;
    channel
        .exec(&format!(
            "powershell -NoProfile -Command \"[Console]::Out.Write('x' * {LEN}); [Console]::Out.Flush()\""
        ))
        .await
        .expect("exec");
    let mut stream = channel.into_stream();
    // Stall first: the server must stop at the window rather than the client buffering everything.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.expect("read");
    assert_eq!(output.len(), LEN);
    assert!(output.iter().all(|&b| b == b'x'));
    assert_eq!(stream.wait().await.expect("wait"), Some(0));
}

#[tokio::test]
async fn stream_write_and_read_concurrently() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let mut channel = client.open_session().await.expect("open");
    channel.exec("findstr ironssh").await.expect("exec");
    let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
    // About 390 KB. With larger inputs (1 MB), Windows OpenSSH 9.5 running findstr intermittently loses the
    // output past about 640 KB and never closes the channel, OpenSSH's own client included.
    const LINES: usize = 20_000;
    let writer = tokio::spawn(async move {
        for i in 0..LINES {
            writer
                .write_all(format!("line {i} ironssh\r\n").as_bytes())
                .await
                .expect("write");
        }
        writer.shutdown().await.expect("shutdown");
    });
    let mut output = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(120), reader.read_to_end(&mut output))
        .await
        .unwrap_or_else(|_| panic!("stalled after {} bytes", output.len()))
        .expect("read");
    writer.await.expect("writer");
    assert_eq!(String::from_utf8_lossy(&output).matches("ironssh").count(), LINES);
}

/// `publickey` with each key of `IRONSSH_TEST_KEYS` (OpenSSH private key files, unencrypted, separated like
/// `PATH`), with no password. Skipped when unset; the keys must be authorized for `RDP_USERNAME`.
#[tokio::test]
async fn publickey_with_each_key() {
    let Some((server, config)) = setup() else {
        return;
    };
    let Some(paths) = std::env::var_os("IRONSSH_TEST_KEYS") else {
        return;
    };
    let mut tested = 0;
    for path in std::env::split_paths(&paths) {
        let pem = std::fs::read_to_string(&path).expect("key file");
        let key = UserKey::from_openssh(&pem, None).expect("OpenSSH private key");
        let key_type = key.key_type();
        let mut config = config.clone();
        config.credentials.password = None;
        config.credentials.private_keys = vec![key];
        config.auth_methods = vec![ironssh_tokio::AuthMethodKind::PublicKey];
        let client = connect(&server, config)
            .await
            .unwrap_or_else(|e| panic!("{key_type}: {e}"));
        let output = client.exec("echo key-ok").await.expect("exec");
        assert!(String::from_utf8_lossy(&output.stdout).contains("key-ok"), "{key_type}");
        tested += 1;
    }
    assert!(tested > 0);
}

/// `publickey` with an OpenSSH user certificate: `IRONSSH_TEST_CERT_KEY` is an unencrypted private key file
/// whose certificate is beside it (`<path>-cert.pub`), signed by a CA the server trusts
/// (`TrustedUserCAKeys`) for `RDP_USERNAME`. The key alone must not be authorized, so only the certificate
/// can let the client in. Skipped when unset.
#[tokio::test]
async fn publickey_with_certificate() {
    let Some((server, config)) = setup() else {
        return;
    };
    let Some(path) = std::env::var_os("IRONSSH_TEST_CERT_KEY") else {
        return;
    };
    let pem = std::fs::read_to_string(&path).expect("key file");
    let mut cert_path = path.clone();
    cert_path.push("-cert.pub");
    let line = std::fs::read_to_string(&cert_path).expect("certificate file");
    let key = UserKey::from_openssh(&pem, None).expect("OpenSSH private key");
    let mut config = config.clone();
    config.credentials.password = None;
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::PublicKey];

    // Without the certificate the key is refused.
    config.credentials.private_keys = vec![key.clone()];
    assert!(connect(&server, config.clone()).await.is_err());

    config.credentials.private_keys = vec![key.with_certificate(&line).expect("certificate")];
    let client = connect(&server, config).await.unwrap_or_else(|e| panic!("{e}"));
    let output = client.exec("echo cert-ok").await.expect("exec");
    assert!(String::from_utf8_lossy(&output.stdout).contains("cert-ok"));
}

/// A certificate minted on the spot (as a proxy injecting credentials would): `IRONSSH_TEST_USER_CA` is an
/// unencrypted OpenSSH private key of a CA the server trusts (`TrustedUserCAKeys`). The test makes a new key,
/// certifies it for 5 minutes for the account of `RDP_USERNAME` (in its usual spellings), and logs in with it
/// only. Skipped when unset.
#[tokio::test]
async fn publickey_with_a_minted_certificate() {
    let Some((server, config)) = setup() else {
        return;
    };
    let Some(path) = std::env::var_os("IRONSSH_TEST_USER_CA") else {
        return;
    };
    let ca = UserKey::from_openssh(&std::fs::read_to_string(path).expect("CA file"), None).expect("CA key");
    let username = config.credentials.username.clone();
    let mut principals = vec![username.clone()];
    if let Some((domain, account)) = username.split_once('\\') {
        principals.extend([account.to_owned(), format!("{account}@{domain}")]);
    }
    principals.extend(principals.clone().iter().map(|p| p.to_lowercase()));
    principals.dedup();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let options = ironssh_tokio::UserCertificateOptions::new("ironssh live test", principals, now, 300);
    let key = UserKey::generate_ed25519().expect("key");
    let line = ca.sign_user_certificate(&key, &options).expect("certificate");
    let mut config = config.clone();
    config.credentials.password = None;
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::PublicKey];
    config.credentials.private_keys = vec![key.clone()];
    assert!(connect(&server, config.clone()).await.is_err());
    config.credentials.private_keys = vec![key.with_certificate(&line).expect("certificate")];
    let client = connect(&server, config).await.unwrap_or_else(|e| panic!("{e}"));
    let output = client.exec("echo minted-ok").await.expect("exec");
    assert!(String::from_utf8_lossy(&output.stdout).contains("minted-ok"));
}

/// `gssapi-with-mic` with Kerberos. Needs `IRONSSH_TEST_KERBEROS_HOST` (the server's DNS name, for the
/// `host/` service principal) and `IRONSSH_TEST_KERBEROS_REALM`; the KDC is `IRONSSH_TEST_KDC`
/// (`tcp://host:88`), by default port 88 of the realm's name. The principal is the account of `RDP_USERNAME`
/// at the realm.
#[tokio::test]
async fn kerberos_gssapi_with_mic() {
    let Some((server, mut config)) = setup() else {
        return;
    };
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(host), Some(realm)) = (var("IRONSSH_TEST_KERBEROS_HOST"), var("IRONSSH_TEST_KERBEROS_REALM")) else {
        return;
    };
    let account = config
        .credentials
        .username
        .rsplit_once('\\')
        .map_or_else(|| config.credentials.username.clone(), |(_, user)| user.to_owned());
    config.kerberos = Some(ironssh_tokio::KerberosSettings {
        principal: format!("{account}@{}", realm.to_uppercase()),
        password: config.credentials.password.clone().expect("password"),
        service_host: host,
        kdc_url: Some(var("IRONSSH_TEST_KDC").unwrap_or_else(|| format!("tcp://{realm}:88"))),
        client_computer_name: "ironssh-test".to_owned(),
        kdc_proxy_ca_certificate: None,
        kdc_proxy_exclude_system_roots: false,
    });
    // Kerberos only: no password fallback.
    config.credentials.password = None;
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::GssapiWithMic];
    let client = connect(&server, config).await.unwrap_or_else(|e| panic!("{e}"));
    let output = client.exec("whoami").await.expect("exec");
    assert_eq!(output.exit_status, Some(0));
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&account.to_lowercase())
    );
}

/// Local port forwarding: a listener on this machine forwarded to the server's own SSH port, so the server's
/// version line comes back through the tunnel, plus a `direct-tcpip` channel to a port nothing listens on.
#[tokio::test]
async fn local_port_forwarding() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let local = listener.local_addr().expect("local address");
    let forwarder = client.forward_local(listener, "127.0.0.1", 22);
    // Two connections in a row through the same listener.
    for _ in 0..2 {
        let mut socket = tokio::net::TcpStream::connect(local)
            .await
            .expect("connect to the forwarder");
        let mut banner = Vec::new();
        while !banner.ends_with(b"\n") {
            let mut byte = [0u8; 1];
            assert_eq!(socket.read(&mut byte).await.expect("read"), 1, "tunnel closed early");
            banner.push(byte[0]);
        }
        assert!(banner.starts_with(b"SSH-2.0-"));
        // Our own version line goes the other way; the far side then waits for a KEXINIT.
        socket
            .write_all(b"SSH-2.0-ironssh_forward_test\r\n")
            .await
            .expect("write");
        socket.shutdown().await.expect("shutdown");
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await.expect("read to end");
    }
    let refused = client
        .open_direct_tcpip("127.0.0.1", 1, "127.0.0.1:1".parse().expect("address"))
        .await;
    // OpenSSH refuses the open; Windows OpenSSH confirms it, then closes the channel without data.
    match refused {
        Err(TokioError::ChannelOpenFailed { .. }) => {}
        Ok(channel) => {
            let mut rest = Vec::new();
            channel.into_stream().read_to_end(&mut rest).await.expect("read to end");
            assert!(rest.is_empty());
        }
        Err(e) => panic!("{e}"),
    }
    forwarder.abort();
    // The connection still works after the forwarded channels closed.
    assert_eq!(client.exec("whoami").await.expect("exec").exit_status, Some(0));
}

/// Remote port forwarding: the server listens on a loopback port it chooses and forwards connections to an
/// uppercasing service on this machine; PowerShell on the server connects and reads the answer. Windows
/// servers only (the command is PowerShell).
#[tokio::test]
async fn remote_port_forwarding() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some((server, config)) = setup() else {
        return;
    };
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = service.local_addr().expect("local address").to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = service.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = socket.read(&mut buf).await {
                    let _ = socket.write_all(&buf[..n].to_ascii_uppercase()).await;
                }
            });
        }
    });
    let client = connect(&server, config).await.expect("connect");
    let (port, forwarder) = client
        .forward_remote_to("127.0.0.1", 0, target)
        .await
        .expect("tcpip-forward");
    assert_ne!(port, 0);
    let script = format!(
        "$c = New-Object Net.Sockets.TcpClient('127.0.0.1', {port}); $s = $c.GetStream(); \
         $b = [Text.Encoding]::ASCII.GetBytes('ping'); $s.Write($b, 0, 4); $r = New-Object byte[] 16; \
         $n = $s.Read($r, 0, 16); [Text.Encoding]::ASCII.GetString($r, 0, $n)"
    );
    let output = client
        .exec(&format!("powershell -NoProfile -Command \"{script}\""))
        .await
        .expect("exec");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "PING", "{output:?}");
    forwarder.abort();
}

/// Automatic rekeying: with a 128 KiB limit, 4 MiB of output and 256 KiB of input echoed back go through many
/// key exchanges started by the client, with nothing lost.
#[tokio::test]
async fn rekeys_by_data_volume() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some((server, mut config)) = setup() else {
        return;
    };
    config.rekey_after_bytes = Some(128 * 1024);
    let client = connect(&server, config).await.expect("connect");
    let mut channel = client.open_session().await.expect("open");
    const LEN: usize = 4 * 1024 * 1024;
    channel
        .exec(&format!(
            "powershell -NoProfile -Command \"[Console]::Out.Write('x' * {LEN}); [Console]::Out.Flush()\""
        ))
        .await
        .expect("exec");
    let mut stream = channel.into_stream();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.expect("read");
    assert_eq!(output.len(), LEN);
    assert_eq!(stream.wait().await.expect("wait"), Some(0));

    // The other way: lines through `findstr`, which echoes them back.
    let mut channel = client.open_session().await.expect("open");
    channel.exec("findstr ironssh").await.expect("exec");
    let stream = channel.into_stream();
    // 256 KiB, written 8 KiB at a time: Windows OpenSSH 9.5 stops forwarding a streaming command's output
    // after about 600 KiB when input and output flow at once (OpenSSH's own client stalls the same way), and
    // its whole session can freeze when a burst of input lands right after a rekey while the command's output
    // is backed up (seen with the 256 KiB as one write; the client side was traced and is valid).
    const LINES: usize = 256 * 1024 / 8;
    let input = b"ironssh\n".repeat(LINES);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        for chunk in input.chunks(8 * 1024) {
            writer.write_all(chunk).await.expect("write");
        }
        writer.shutdown().await.expect("shutdown");
    };
    let mut output = Vec::new();
    let read = reader.read_to_end(&mut output);
    let ((), read) = tokio::join!(write, read);
    read.expect("read");
    let echoed = String::from_utf8_lossy(&output);
    assert_eq!(echoed.lines().filter(|line| line.trim() == "ironssh").count(), LINES);
}

/// An interactive shell on a pseudo-terminal: a command typed into it runs and its output comes back, a
/// `window-change` is accepted, and `exit` ends the session.
#[tokio::test]
async fn shell_on_a_pty() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let mut channel = client.open_session().await.expect("open");
    channel.request_pty("xterm-256color", 120, 40).await.expect("pty-req");
    channel.env("IRONSSH_TEST", "1").await.expect("env");
    channel.shell().await.expect("shell");
    channel.window_change(100, 30).await.expect("window-change");
    let mut stream = channel.into_stream();
    stream
        .write_all(b"echo ironssh-$((6*7))-marker\r\n")
        .await
        .expect("write");
    // Bash expands the arithmetic, cmd.exe and PowerShell print it as typed; either way the marker returns.
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    let found = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let n = stream.read(&mut buf).await.expect("read");
            assert_ne!(n, 0, "the shell ended early");
            output.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&output).matches("-marker").count() >= 2 {
                break;
            }
        }
    })
    .await;
    assert!(found.is_ok(), "{}", String::from_utf8_lossy(&output));
    stream.write_all(b"exit\r\n").await.expect("write");
    let mut rest = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(20), stream.read_to_end(&mut rest))
        .await
        .expect("the shell exits")
        .expect("read");
}

/// SFTP in a scratch directory of the user's home: a file over a megabyte written and read back (twice at
/// once), its attributes, the directory listing, ranged reads, a rename, a missing file, then cleanup.
#[tokio::test]
async fn sftp_round_trip() {
    use ironssh_tokio::{OpenFlags, StatusCode};

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let sftp = client.sftp().await.expect("sftp");
    assert!(sftp.version() >= 3);
    let home = sftp.realpath(".").await.expect("realpath");
    assert!(!home.is_empty());
    let dir = format!("ironssh-sftp-test-{}", std::process::id());
    sftp.mkdir(&dir).await.expect("mkdir");

    let data: Vec<u8> = (0..1024 * 1024 + 123).map(|i: u32| (i % 251) as u8).collect();
    let file = format!("{dir}/data.bin");
    sftp.write_file(&file, &data).await.expect("write_file");
    let other = sftp.clone();
    let (a, b) = tokio::join!(sftp.read_file(&file), other.read_file(&file));
    assert!(a.expect("read_file") == data);
    assert!(b.expect("read_file") == data);
    let attrs = sftp.stat(&file).await.expect("stat");
    assert_eq!(attrs.size, Some(data.len() as u64));
    assert!(attrs.is_file());
    assert!(sftp.stat(&dir).await.expect("stat").is_dir());

    let listing = sftp.read_dir(&dir).await.expect("read_dir");
    assert_eq!(listing.len(), 1);
    assert_eq!(listing[0].filename, "data.bin");

    let handle = sftp.open(&file, OpenFlags::READ).await.expect("open");
    assert_eq!(
        handle.read(1000, 10).await.expect("read").expect("data"),
        data[1000..1010]
    );
    assert_eq!(handle.read(data.len() as u64, 10).await.expect("read"), None);
    assert_eq!(handle.stat().await.expect("fstat").size, Some(data.len() as u64));
    handle.close().await.expect("close");

    let renamed = format!("{dir}/renamed.bin");
    sftp.rename(&file, &renamed).await.expect("rename");
    match sftp.stat(&file).await {
        Err(TokioError::Sftp { code, .. }) => assert_eq!(code, StatusCode::NO_SUCH_FILE),
        other => panic!("{other:?}"),
    }
    sftp.remove(&renamed).await.expect("remove");
    sftp.rmdir(&dir).await.expect("rmdir");
    assert!(sftp.stat(&dir).await.is_err());
}

/// Keepalives: an idle connection with a short interval stays usable (the server answers each one), and one
/// whose server goes silent (a local proxy stops relaying its bytes) is closed after `keepalive_count_max`
/// unanswered keepalives.
#[tokio::test]
async fn keepalives() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some((server, mut config)) = setup() else {
        return;
    };
    config.keepalive_interval = Some(Duration::from_millis(200));
    config.keepalive_count_max = 2;

    let client = connect(&server, config.clone()).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let output = client.exec("echo alive").await.expect("exec after idle keepalives");
    assert!(String::from_utf8_lossy(&output.stdout).contains("alive"));
    drop(client);

    // A proxy that drops the server's bytes once `silent` is set, keeping the connection open.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_address = listener.local_addr().expect("address").to_string();
    let silent = Arc::new(AtomicBool::new(false));
    let silent_flag = Arc::clone(&silent);
    let upstream_address = server.clone();
    tokio::spawn(async move {
        let (downstream, _) = listener.accept().await.expect("accept");
        let upstream = tokio::net::TcpStream::connect(&upstream_address)
            .await
            .expect("upstream");
        let (mut down_read, mut down_write) = downstream.into_split();
        let (mut up_read, mut up_write) = upstream.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut down_read, &mut up_write).await;
        });
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = up_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if !silent_flag.load(Ordering::Relaxed) && down_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        // Hold the client side open until the client gives up.
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let client = connect(&proxy_address, config)
        .await
        .expect("connect through the proxy");
    silent.store(true, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(10), client.exec("echo never")).await;
    let error = result
        .expect("the client must give up before the timeout")
        .expect_err("silent server");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert!(error.to_string().contains("keepalive"), "{error}");
}

/// A jump host: a second connection to the same server through a `direct-tcpip` channel of the first, to
/// its own SSH port (as `ProxyJump` does). Both see the same host key, and the inner one runs commands.
#[tokio::test]
async fn connect_via_a_jump_host() {
    let Some((server, config)) = setup() else {
        return;
    };
    let jump = connect(&server, config.clone())
        .await
        .expect("connect to the jump host");
    let port = server
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .expect("port");
    let inner = jump
        .connect_via("localhost", port, config)
        .await
        .expect("connect through the jump host");
    assert_eq!(
        inner.info().host_key_fingerprint_sha256,
        jump.info().host_key_fingerprint_sha256
    );
    let output = inner.exec("echo jumped").await.expect("exec through the jump host");
    assert!(String::from_utf8_lossy(&output.stdout).contains("jumped"));
    inner.disconnect().await.expect("disconnect the inner connection");
    let output = jump
        .exec("echo still-here")
        .await
        .expect("the jump connection outlives the inner one");
    assert!(String::from_utf8_lossy(&output.stdout).contains("still-here"));
}

/// OpenSSH's SFTP extensions, each one the server announces: posix-rename over an existing file, hardlink,
/// fsync, copy-data, statvfs, limits, expand-path and home-directory.
#[tokio::test]
async fn sftp_extensions() {
    use ironssh_tokio::OpenFlags;

    let Some((server, config)) = setup() else {
        return;
    };
    let client = connect(&server, config).await.expect("connect");
    let sftp = client.sftp().await.expect("sftp");
    let dir = format!("ironssh-sftp-ext-{}", std::process::id());
    sftp.mkdir(&dir).await.expect("mkdir");
    let (a, b) = (format!("{dir}/a.txt"), format!("{dir}/b.txt"));
    sftp.write_file(&a, b"first").await.expect("write a");
    sftp.write_file(&b, b"second").await.expect("write b");
    let mut checked = Vec::new();

    if sftp.has_extension("posix-rename@openssh.com") {
        // A plain version 3 rename refuses an existing target; posix-rename replaces it.
        assert!(sftp.rename(&a, &b).await.is_err());
        sftp.posix_rename(&a, &b).await.expect("posix-rename");
        assert_eq!(sftp.read_file(&b).await.expect("read b"), b"first");
        sftp.write_file(&a, b"first").await.expect("write a again");
        checked.push("posix-rename");
    }
    if sftp.has_extension("hardlink@openssh.com") {
        let link = format!("{dir}/link.txt");
        sftp.hardlink(&a, &link).await.expect("hardlink");
        assert_eq!(sftp.read_file(&link).await.expect("read link"), b"first");
        sftp.remove(&link).await.expect("remove link");
        checked.push("hardlink");
    }
    if sftp.has_extension("copy-data") && sftp.has_extension("fsync@openssh.com") {
        let copy = format!("{dir}/copy.txt");
        let from = sftp.open(&a, OpenFlags::READ).await.expect("open a");
        let to = sftp
            .open(&copy, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
            .await
            .expect("open copy");
        to.write(0, b">>").await.expect("write prefix");
        sftp.copy_data(&from, 1, 0, &to, 2).await.expect("copy-data");
        to.fsync().await.expect("fsync");
        from.close().await.expect("close a");
        to.close().await.expect("close copy");
        assert_eq!(sftp.read_file(&copy).await.expect("read copy"), b">>irst");
        sftp.remove(&copy).await.expect("remove copy");
        checked.push("copy-data, fsync");
    }
    if sftp.has_extension("statvfs@openssh.com") {
        let stat = sftp.statvfs(&dir).await.expect("statvfs");
        assert!(
            stat.total_bytes() > 0 && stat.available_bytes() <= stat.total_bytes(),
            "{stat:?}"
        );
        checked.push("statvfs");
    }
    if sftp.has_extension("limits@openssh.com") {
        let limits = sftp.limits().await.expect("limits");
        assert!(limits.max_read_length >= 32 * 1024, "{limits:?}");
        checked.push("limits");
    }
    let home = sftp.realpath(".").await.expect("realpath").to_string();
    if sftp.has_extension("expand-path@openssh.com") {
        // Windows paths may come back in another case.
        let expanded = sftp.expand_path("~").await.expect("expand-path").to_string();
        assert!(expanded.eq_ignore_ascii_case(&home), "{expanded} {home}");
        checked.push("expand-path");
    }
    if sftp.has_extension("home-directory") {
        // The account name, without the domain of `DOMAIN\user`.
        let username = std::env::var("RDP_USERNAME").expect("user");
        let user = username.rsplit('\\').next().unwrap_or(&username);
        let home_directory = sftp.home_directory(user).await.expect("home-directory");
        // Windows OpenSSH answers with a native path (`C:\Users\...`), realpath with `/C:/Users/...`.
        let normalize = |path: &str| path.trim_start_matches('/').replace('\\', "/").to_ascii_lowercase();
        assert_eq!(normalize(&home_directory.to_string()), normalize(&home));
        checked.push("home-directory");
    }
    sftp.remove(&a).await.expect("remove a");
    sftp.remove(&b).await.expect("remove b");
    sftp.rmdir(&dir).await.expect("rmdir");
    assert!(!checked.is_empty(), "the server announces none of the extensions");
}

/// Host key rotation against the real server: OpenSSH lists all its host keys after the login, the client
/// has it prove the ones the key exchange did not use, and every key verifies. Each key is a different
/// type, the key exchange's among them.
#[tokio::test]
async fn host_key_rotation() {
    let Some((server, mut config)) = setup() else {
        return;
    };
    config.update_host_keys = true;
    let client = connect(&server, config).await.expect("connect");
    let keys = tokio::time::timeout(std::time::Duration::from_secs(20), client.wait_host_keys())
        .await
        .expect("the server lists its keys")
        .expect("host keys");
    let parsed: Vec<_> = keys
        .iter()
        .map(|blob| ironssh_tokio::HostKey::parse(blob).expect("host key"))
        .collect();
    assert!(
        parsed.len() >= 2,
        "{:?}",
        parsed.iter().map(|k| k.key_type()).collect::<Vec<_>>()
    );
    assert_eq!(
        parsed[0].fingerprint_sha256(),
        client.info().host_key_fingerprint_sha256
    );
    client.disconnect().await.expect("disconnect");
}

/// Every key exchange method the client implements, each offered alone: the ones the server also offers
/// must work (`mlkem768x25519-sha256` from OpenSSH 9.9, the classic ones from much earlier); `curve25519-sha256`
/// must be among them. `IRONSSH_TEST_EXPECT_KEX` (comma-separated) names methods that must not be skipped.
#[tokio::test]
async fn every_key_exchange_the_server_offers() {
    let Some((server, config)) = setup() else {
        return;
    };
    let mut negotiated: Vec<String> = Vec::new();
    for kex in config.algorithms.kex.clone() {
        let kex = kex.as_str();
        let mut config = config.clone();
        config.algorithms.kex = vec![kex.to_owned()];
        match connect(&server, config).await {
            Ok(client) => {
                assert_eq!(client.info().negotiated.kex_name, kex);
                assert_eq!(
                    client.exec("echo kex").await.expect("exec").exit_status,
                    Some(0),
                    "{kex}"
                );
                negotiated.push(kex.to_owned());
            }
            // Not offered by the server: refused cleanly, or (OpenSSH for Windows) by resetting the
            // connection, which on Windows also drops the server's KEXINIT still unread.
            Err(TokioError::Connector(ironssh_tokio::ConnectorError::NoCommonAlgorithm { .. })) => {}
            Err(TokioError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("{kex}: {e}"),
        }
    }
    assert!(
        negotiated.iter().any(|kex| kex == "curve25519-sha256"),
        "{negotiated:?}"
    );
    let expected = std::env::var("IRONSSH_TEST_EXPECT_KEX").unwrap_or_default();
    for kex in expected.split(',').filter(|kex| !kex.is_empty()) {
        assert!(
            negotiated.iter().any(|done| done == kex),
            "{kex} not negotiated; the server took {negotiated:?}"
        );
    }
}

/// `zlib@openssh.com` against the server (OpenSSH's `Compression delayed`, its default): a command whose
/// output spans many packets of one zlib stream. Skipped when the server does not offer it.
#[tokio::test]
async fn delayed_compression() {
    let Some((server, mut config)) = setup() else {
        return;
    };
    config.algorithms.compression = vec!["zlib@openssh.com".to_owned()];
    let client = match connect(&server, config).await {
        Ok(client) => client,
        // The server does not offer it (`Compression no` in sshd_config).
        Err(TokioError::Connector(ironssh_tokio::ConnectorError::NoCommonAlgorithm { .. })) => return,
        Err(e) => panic!("{e}"),
    };
    let negotiated = &client.info().negotiated;
    assert_eq!(
        (
            negotiated.compression_client_to_server.name(),
            negotiated.compression_server_to_client.name()
        ),
        ("zlib@openssh.com", "zlib@openssh.com")
    );
    // About 400 KB of repetitive text, a few KB on the wire.
    let output = client
        .exec("powershell -NoProfile -Command \"1..20000 | % { 'line of output' }\"")
        .await
        .expect("exec");
    assert_eq!(output.exit_status, Some(0));
    let lines = String::from_utf8_lossy(&output.stdout).lines().count();
    assert_eq!(lines, 20000);
}
