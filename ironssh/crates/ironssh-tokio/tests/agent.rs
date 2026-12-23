//! The SSH agent client, against an in-memory agent; and, with `IRONSSH_TEST_SERVER`, `RDP_USERNAME` and
//! `IRONSSH_TEST_KEYS` set (see `live.rs`), `publickey` through that agent against a real server.

mod common;

use ironssh_pdu::{ReadCursor, WriteBuf};
use ironssh_tokio::{Agent, AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, TokioError, UserKey};
use picky::ssh::SshPrivateKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

/// How the mock agent answers sign requests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Sign,
    /// Answers `SSH_AGENT_FAILURE`, as for a key whose use the user did not confirm.
    Refuse,
    /// Signs RSA keys with SHA-1 `ssh-rsa` whatever the flags, as old agents do.
    IgnoreRsaFlags,
    /// Announces a 16 MiB answer.
    Oversized,
}

/// An agent holding `keys`, serving one client over an in-memory stream.
fn mock_agent(keys: Vec<(UserKey, Behaviour)>) -> Agent {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(serve(server, keys));
    Agent::new(client)
}

async fn serve(mut stream: DuplexStream, keys: Vec<(UserKey, Behaviour)>) {
    loop {
        let mut len = [0u8; 4];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut message = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut message).await.expect("mock agent");
        let mut src = ReadCursor::new(&message);
        let mut reply = WriteBuf::new();
        match src.read_u8().expect("mock agent") {
            11 => {
                reply.write_u8(12);
                reply.write_u32(u32::try_from(keys.len()).expect("mock agent"));
                for (key, _) in &keys {
                    reply.write_string(key.public_key_blob()).expect("mock agent");
                    reply
                        .write_utf8(&format!("mock {}", key.key_type()))
                        .expect("mock agent");
                }
            }
            13 => {
                let blob = src.read_string().expect("mock agent");
                let data = src.read_string().expect("mock agent");
                let flags = src.read_u32().expect("mock agent");
                let (key, behaviour) = keys
                    .iter()
                    .find(|(key, _)| key.public_key_blob() == blob)
                    .expect("mock agent");
                let algorithm = match (key.key_type(), flags) {
                    ("ssh-rsa", _) if *behaviour == Behaviour::IgnoreRsaFlags => "ssh-rsa",
                    ("ssh-rsa", 4) => "rsa-sha2-512",
                    ("ssh-rsa", 2) => "rsa-sha2-256",
                    ("ssh-rsa", _) => "ssh-rsa",
                    (other, _) => other,
                };
                match behaviour {
                    Behaviour::Refuse => reply.write_u8(5),
                    Behaviour::Oversized => {
                        stream
                            .write_all(&(16u32 << 20).to_be_bytes())
                            .await
                            .expect("mock agent");
                        continue;
                    }
                    Behaviour::Sign => {
                        reply.write_u8(14);
                        reply
                            .write_string(&key.sign(algorithm, data).expect("mock agent"))
                            .expect("mock agent");
                    }
                    Behaviour::IgnoreRsaFlags => {
                        // UserKey makes no SHA-1 signatures: rename a SHA-256 one, which is all the client sees.
                        let signature = key.sign("rsa-sha2-256", data).expect("mock agent");
                        let mut src = ReadCursor::new(&signature);
                        src.read_utf8().expect("mock agent");
                        let mut renamed = WriteBuf::new();
                        renamed.write_utf8(algorithm).expect("mock agent");
                        renamed
                            .write_string(src.read_string().expect("mock agent"))
                            .expect("mock agent");
                        reply.write_u8(14);
                        reply.write_string(renamed.as_slice()).expect("mock agent");
                    }
                }
            }
            _ => reply.write_u8(5),
        }
        let reply = reply.into_inner();
        stream
            .write_all(&u32::try_from(reply.len()).expect("mock agent").to_be_bytes())
            .await
            .expect("mock agent");
        stream.write_all(&reply).await.expect("mock agent");
    }
}

fn ed25519() -> UserKey {
    UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).expect("mock agent")).expect("mock agent")
}

fn rsa() -> UserKey {
    UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).expect("mock agent")).expect("mock agent")
}

#[tokio::test]
async fn lists_keys_and_signs() {
    let ed = ed25519();
    let rsa = rsa();
    let mut agent = mock_agent(vec![(ed.clone(), Behaviour::Sign), (rsa.clone(), Behaviour::Sign)]);
    let identities = agent.identities().await.unwrap();
    assert_eq!(identities.len(), 2);
    assert_eq!(identities[0].public_key, ed.public_key_blob());
    assert_eq!(identities[0].comment, "mock ssh-ed25519");
    assert_eq!(identities[1].public_key, rsa.public_key_blob());

    // Ed25519 signatures are deterministic: the agent's equals the one made here.
    let signature = agent.sign(ed.public_key_blob(), b"data", "ssh-ed25519").await.unwrap();
    assert_eq!(signature, ed.sign("ssh-ed25519", b"data").unwrap());
    // The RSA flags select the hash.
    for algorithm in ["rsa-sha2-256", "rsa-sha2-512"] {
        let signature = agent.sign(rsa.public_key_blob(), b"data", algorithm).await.unwrap();
        assert_eq!(ReadCursor::new(&signature).read_utf8().unwrap(), algorithm);
    }
}

#[tokio::test]
async fn refusals_and_bad_answers_are_errors() {
    let refused = ed25519();
    let old = rsa();
    let huge = ed25519();
    let mut agent = mock_agent(vec![
        (refused.clone(), Behaviour::Refuse),
        (old.clone(), Behaviour::IgnoreRsaFlags),
        (huge.clone(), Behaviour::Oversized),
    ]);
    let error = agent
        .sign(refused.public_key_blob(), b"d", "ssh-ed25519")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
    let error = agent
        .sign(old.public_key_blob(), b"d", "rsa-sha2-256")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("`ssh-rsa`"), "{error}");
    let error = agent
        .sign(huge.public_key_blob(), b"d", "ssh-ed25519")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("bytes"), "{error}");
}

/// `publickey` through the agent: a key it refuses first, then a key it holds for each file of
/// `IRONSSH_TEST_KEYS` (authorized on the server). No password, no private key in the configuration.
#[tokio::test]
async fn publickey_through_an_agent() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(server), Some(username), Some(paths)) = (
        var("IRONSSH_TEST_SERVER"),
        var("RDP_USERNAME"),
        std::env::var_os("IRONSSH_TEST_KEYS"),
    ) else {
        return;
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let mut keys = vec![(ed25519(), Behaviour::Refuse)];
    for path in std::env::split_paths(&paths) {
        let pem = std::fs::read_to_string(&path).expect("key file");
        keys.push((UserKey::from_openssh(&pem, None).expect("key"), Behaviour::Sign));
    }
    let mut config = Config::new(
        Credentials {
            username,
            password: None,
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::PublicKey];
    let client = Client::connect_with_agent(&server, config, mock_agent(keys))
        .await
        .expect("publickey through the agent");
    let output = client.exec("echo agent-ok").await.expect("exec");
    assert!(String::from_utf8_lossy(&output.stdout).contains("agent-ok"));
}

/// Agent forwarding: `ssh-add -l` on the server, in a session with agent forwarding, lists the key of the
/// in-memory agent here. Needs `IRONSSH_TEST_SERVER`, `RDP_USERNAME` and `RDP_PASSWORD`.
///
/// Windows OpenSSH's sshd (9.5) refuses `auth-agent-req@openssh.com` even with `AllowAgentForwarding yes`:
/// against it the test only checks that the refusal is reported, so the relay itself is covered by the
/// connector's mock tests there.
#[tokio::test]
async fn agent_forwarding() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(server), Some(username), Some(password)) =
        (var("IRONSSH_TEST_SERVER"), var("RDP_USERNAME"), var("RDP_PASSWORD"))
    else {
        return;
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let client = Client::connect(
        &server,
        Config::new(Credentials::password(username, password), HostKeyPolicy::AcceptAny),
    )
    .await
    .expect("connect");
    let keys = vec![(ed25519(), Behaviour::Sign)];
    let forwarding = client.forward_agent(move || {
        let keys = keys.clone();
        async move { Ok(mock_agent(keys)) }
    });
    let mut session = client.open_session().await.expect("session");
    match session.request_agent_forwarding().await {
        Ok(()) => {}
        Err(TokioError::RequestRefused) if client.info().server_identification.contains("Windows") => return,
        Err(e) => panic!("agent forwarding: {e}"),
    }
    session.exec("ssh-add -l").await.expect("exec");
    let output = session.collect().await.expect("output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // `256 SHA256:... mock ssh-ed25519 (ED25519)`: the comment comes from the agent here.
    assert!(
        stdout.contains("mock ssh-ed25519"),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.exit_status, Some(0));
    forwarding.abort();
}

/// `publickey` through the agent against the in-process test server: a key the agent refuses, an RSA key
/// the server does not know, then the authorized key.
#[tokio::test]
async fn agent_login_against_the_test_server() {
    let authorized = ed25519();
    let agent = mock_agent(vec![
        (ed25519(), Behaviour::Refuse),
        (rsa(), Behaviour::Sign),
        (authorized.clone(), Behaviour::Sign),
    ]);
    let mut config = Config::new(
        Credentials {
            username: "user".to_owned(),
            password: None,
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::PublicKey];
    let stream = common::spawn_server(common::server_config(&[&authorized]));
    let client = Client::connect_stream_with_agent(stream, config, agent)
        .await
        .expect("publickey through the agent");
    assert_eq!(client.exec("echo agent").await.expect("exec").stdout, b"agent\n");
}

/// Agent forwarding end to end against the in-process test server (Windows OpenSSH, in the lab, refuses
/// it): the server opens an agent channel back, and the forwarded mock agent lists its keys.
#[tokio::test]
async fn agent_forwarding_against_the_test_server() {
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let stream = common::spawn_server(common::server_config(&[]));
    let client = Client::connect_stream(stream, config).await.expect("connect");

    // Without forward_agent, the agent channel goes nowhere.
    let mut session = client.open_session().await.expect("session");
    session.request_agent_forwarding().await.expect("auth-agent-req");
    session.exec("ssh-add -l").await.expect("exec");
    let output = session.collect().await.expect("output");
    assert_eq!(
        (output.stdout, output.exit_status),
        (b"agent unavailable\n".to_vec(), Some(2))
    );

    let keys = vec![(ed25519(), Behaviour::Sign), (rsa(), Behaviour::Sign)];
    let forwarding = client.forward_agent(move || {
        let keys = keys.clone();
        async move { Ok(mock_agent(keys)) }
    });
    let mut session = client.open_session().await.expect("session");
    session.request_agent_forwarding().await.expect("auth-agent-req");
    session.exec("ssh-add -l").await.expect("exec");
    let output = session.collect().await.expect("output");
    assert_eq!(output.stdout, b"mock ssh-ed25519\nmock ssh-rsa\n");
    assert_eq!(output.exit_status, Some(0));

    // A session that did not ask gets no agent.
    let output = client.exec("ssh-add -l").await.expect("exec");
    assert_eq!(output.exit_status, Some(2));
    forwarding.abort();
}

/// Agent forwarding through the proxy (`proxy::relay`): the upstream server's agent channel comes back
/// through the proxy to the client's mock agent.
#[tokio::test]
async fn agent_forwarding_through_the_proxy() {
    let mut config = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy(config, None, None).await;
    let client = client.expect("login through the proxy");
    let keys = vec![(ed25519(), Behaviour::Sign)];
    let forwarding = client.forward_agent(move || {
        let keys = keys.clone();
        async move { Ok(mock_agent(keys)) }
    });
    let mut session = client.open_session().await.expect("session");
    session.request_agent_forwarding().await.expect("auth-agent-req");
    session.exec("ssh-add -l").await.expect("exec");
    let output = session.collect().await.expect("output");
    assert_eq!(output.stdout, b"mock ssh-ed25519\n");
    assert_eq!(output.exit_status, Some(0));
    forwarding.abort();
    let log = log.lock().expect("log");
    assert!(
        log.requests.iter().any(|r| r.contains("auth-agent-req")),
        "{:?}",
        log.requests
    );
    assert!(
        log.opened.iter().any(|o| o.contains("auth-agent@openssh.com")),
        "{:?}",
        log.opened
    );
}

/// The proxy logs in upstream with a key held by an SSH agent (credential injection from an agent: the
/// proxy never sees the private key), while the client logs in to the proxy with a password.
#[tokio::test]
async fn the_proxy_logs_in_upstream_with_an_agent_key() {
    let key = ed25519();
    let authorized = key.clone();
    let upstream = move || {
        let mut config = Config::new(
            Credentials {
                username: "user".to_owned(),
                password: None,
                private_keys: Vec::new(),
                external_keys: Vec::new(),
            },
            HostKeyPolicy::AcceptAny,
        );
        config.auth_methods = vec![AuthMethodKind::PublicKey];
        let stream = common::spawn_server(common::server_config(&[&authorized]));
        let mut upstream = ironssh_tokio::proxy::Upstream::new(Box::new(stream), config);
        upstream.agent = Some(mock_agent(vec![(authorized.clone(), Behaviour::Sign)]));
        Some(upstream)
    };
    let mut config = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let (client, _) = common::connect_through_proxy_to(config, Box::new(upstream), None).await;
    let client = client.expect("login through the proxy with an agent key upstream");
    assert_eq!(client.exec("echo agent-up").await.expect("exec").stdout, b"agent-up\n");
    drop(key);
}

/// A signature that was given up came as the answer to the next request.
#[tokio::test(start_paused = true)]
async fn an_agent_whose_answer_was_given_up() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (near, mut far) = tokio::io::duplex(4096);
    let mut agent = Agent::new(near);
    let given_up = tokio::time::timeout(core::time::Duration::from_secs(1), agent.identities()).await;
    assert!(given_up.is_err());
    let mut request = [0; 5];
    far.read_exact(&mut request).await.expect("the request");
    far.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0])
        .await
        .expect("the late answer");
    assert!(agent.identities().await.is_err());
}
