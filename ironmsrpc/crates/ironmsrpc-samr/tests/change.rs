//! `change_password` against a server in memory, which has the call with AES or only the older one, and rules for
//! passwords.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, RpcUnicodeString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status as fault};
use ironmsrpc_samr::*;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use tokio::io::DuplexStream;

const OLD: &str = "Old Passw0rd!";
const NEW: &str = "N\u{e9}w Passw0rd!";

struct State {
    /// Of the user `alice`.
    password: String,
    min_length: u16,
    is_old: bool,
    /// Answered in place of a change.
    refusal: Option<u32>,
    calls: Vec<u16>,
}

struct Sam(Mutex<State>);

impl Service for Sam {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut state = self.0.lock().unwrap();
        state.calls.push(opnum);
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let _server: Option<RpcUnicodeString> = d.read_value().unwrap();
        let new = match opnum {
            OPNUM_GET_DOMAIN_PASSWORD_INFORMATION => {
                let rules = PasswordRules {
                    min_length: state.min_length,
                    properties: 1,
                };
                e.write_value(&rules).unwrap();
                e.write_value(&status::SUCCESS).unwrap();
                return Ok(e.into_inner());
            }
            OPNUM_UNICODE_CHANGE_PASSWORD_USER4 if !state.is_old => {
                let user: RpcUnicodeString = d.read_value().unwrap();
                let password: EncryptedPassword = d.read_value().unwrap();
                password
                    .decrypt_with_old_password(&state.password)
                    .filter(|_| user.0.as_deref() == Some("alice"))
            }
            OPNUM_UNICODE_CHANGE_PASSWORD_USER2 => {
                let user: RpcUnicodeString = d.read_value().unwrap();
                let password = LegacyEncryptedPassword {
                    new_password: d.read_value().unwrap(),
                    old_hash: d.read_value().unwrap(),
                };
                assert_eq!(d.read_value::<u8>().unwrap(), 0);
                for _ in 0..2 {
                    assert_eq!(d.read_value::<Option<[u8; 16]>>().unwrap(), None);
                }
                password
                    .decrypt(&state.password)
                    .filter(|_| user.0.as_deref() == Some("alice"))
            }
            _ => return Err(fault::NCA_S_OP_RNG_ERROR),
        };
        let status = match (new, state.refusal) {
            (_, Some(refusal)) => refusal,
            (None, _) => status::WRONG_PASSWORD,
            (Some(new), _) if new == state.password || new.chars().count() < usize::from(state.min_length) => {
                status::PASSWORD_RESTRICTION
            }
            (Some(new), _) => {
                state.password = new;
                status::SUCCESS
            }
        };
        e.write_value(&status).unwrap();
        Ok(e.into_inner())
    }
}

type Client = SamClient<StreamTransport<DuplexStream>>;

async fn connect(is_old: bool, is_encrypted: bool, ndr64: bool) -> (Client, Arc<Sam>) {
    let sam = Arc::new(Sam(Mutex::new(State {
        password: OLD.to_owned(),
        min_length: 7,
        is_old,
        refusal: None,
        calls: Vec::new(),
    })));
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("helper", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = Server::new(Services::new(vec![Arc::clone(&sam) as Arc<dyn Service>]), config);
    let config = BindConfig::new(vec![SAMR]).with_ndr64(ndr64);
    let binder = if is_encrypted {
        let mut credentials = Credentials::new("EXAMPLE\\helper", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = config.with_auth_level(AuthLevel::PKT_PRIVACY);
        sspi_binder(config, &credentials, "host/testserver").unwrap()
    } else {
        Binder::new(config).unwrap()
    };
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (SamClient::new(rpc), sam)
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_the_password() {
    use OlderServers::{Allow, Refuse};
    for ndr64 in [false, true] {
        // Without a login, as for a password that has expired.
        let (client, sam) = connect(false, false, ndr64).await;
        let change = client.change_password("alice", OLD, NEW, Refuse).await.unwrap();
        assert_eq!(change, PasswordChange::Aes);
        assert_eq!(sam.0.lock().unwrap().password, NEW);
        // The old one is over, and another user has another one.
        for (user, old) in [("alice", OLD), ("bob", NEW)] {
            let error = client.change_password(user, old, "Another one", Allow).await;
            assert!(matches!(error, Err(PasswordChangeError::WrongPassword)), "{error:?}");
        }
        assert_eq!(sam.0.lock().unwrap().password, NEW);

        let (client, sam) = connect(true, true, ndr64).await;
        let error = client.change_password("alice", OLD, NEW, Refuse).await;
        assert!(matches!(error, Err(PasswordChangeError::OlderServer)), "{error:?}");
        assert_eq!(sam.0.lock().unwrap().password, OLD);
        let change = client.change_password("alice", OLD, NEW, Allow).await.unwrap();
        assert_eq!(change, PasswordChange::Rc4);
        assert_eq!(sam.0.lock().unwrap().password, NEW);
        let error = client.change_password("alice", OLD, "Another one", Allow).await;
        assert!(matches!(error, Err(PasswordChangeError::WrongPassword)), "{error:?}");
    }

    // The older call never goes over a connection that is not encrypted.
    let (client, sam) = connect(true, false, false).await;
    let error = client.change_password("alice", OLD, NEW, Allow).await;
    assert!(matches!(error, Err(PasswordChangeError::NotEncrypted)), "{error:?}");
    assert_eq!(sam.0.lock().unwrap().calls, [OPNUM_UNICODE_CHANGE_PASSWORD_USER4]);
}

#[tokio::test]
async fn tells_what_is_refused() {
    use PasswordChangeError as E;
    let (client, sam) = connect(false, false, false).await;
    let change = async |new| {
        client
            .change_password("alice", OLD, new, OlderServers::Refuse)
            .await
            .unwrap_err()
    };
    let error = change("short").await;
    assert!(matches!(error, E::TooShort { minimum: Some(7) }), "{error:?}");
    assert_eq!(error.to_string(), "the new password has less than 7 characters");
    // Long enough: the server does not tell more.
    assert!(matches!(change(OLD).await, E::Restricted));

    let long = "x".repeat(257);
    let calls = sam.0.lock().unwrap().calls.len();
    assert!(matches!(change(&long).await, E::Call(Error::Encode(_))));
    assert_eq!(sam.0.lock().unwrap().calls.len(), calls);

    let mut seen = Vec::new();
    for refusal in [
        status::PWD_TOO_SHORT,
        status::PWD_HISTORY_CONFLICT,
        status::PWD_TOO_RECENT,
        status::ILL_FORMED_PASSWORD,
        status::ACCOUNT_LOCKED_OUT,
        status::ACCOUNT_DISABLED,
        status::ACCOUNT_RESTRICTION,
        status::ACCESS_DENIED,
    ] {
        sam.0.lock().unwrap().refusal = Some(refusal);
        let error = change(NEW).await;
        let shown = format!("{error:?} {error}");
        assert!(!shown.contains(NEW) && !shown.contains(OLD), "{shown}");
        seen.push(match error {
            E::TooShort { minimum: None } => "short",
            E::InHistory => "history",
            E::TooRecent => "recent",
            E::IllFormed => "characters",
            E::LockedOut => "locked",
            E::Disabled => "disabled",
            E::NotAllowed => "not allowed",
            E::Call(Error::Status {
                status: status::ACCESS_DENIED,
                ..
            }) => "denied",
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(
        seen,
        [
            "short",
            "history",
            "recent",
            "characters",
            "locked",
            "disabled",
            "not allowed",
            "denied"
        ]
    );
    assert_eq!(sam.0.lock().unwrap().password, OLD);
}
