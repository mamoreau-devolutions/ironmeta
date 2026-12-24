//! Just enough of a KDC ([RFC 4120]) in this process, for one user and one service of a realm, with their passwords. It
//! checks what the password protects, and nothing else.
//!
//! [RFC 4120]: https://www.rfc-editor.org/rfc/rfc4120

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ironldap_server::KerberosService;
use picky_krb::crypto::CipherSuite;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

pub(crate) const USER: &str = "alice";
pub(crate) const PASSWORD: &str = "Correct horse 9 battery é";
pub(crate) const SERVICE: &str = "ldap/server.example.com";

const SERVICE_PASSWORD: &str = "Another 7 staple ü";
const PREAUTHENTICATION_FAILED: u32 = 24;
const PREAUTHENTICATION_REQUIRED: u32 = 25;
const AES256: u32 = 18;
/// The keys of the ticket-granting ticket and of its session, and the session key of the service's tickets.
const TICKET_GRANTING_KEY: [u8; 32] = [1; 32];
const SESSION_KEY: [u8; 32] = [2; 32];
const SERVICE_SESSION_KEY: [u8; 32] = [3; 32];

/// The name of the client in the tickets: its type (RFC 4120 section 6.2) and its components.
#[derive(Clone, Copy)]
pub(crate) struct ClientName(pub u32, pub &'static [&'static str]);

pub(crate) struct TestKdc {
    realm: String,
    client: ClientName,
    /// The user's password, which may change while this serves.
    pub(crate) password: Arc<Mutex<String>>,
}

impl TestKdc {
    pub(crate) fn new(realm: &str, client: ClientName) -> Self {
        Self {
            realm: realm.to_owned(),
            client,
            password: Arc::new(Mutex::new(PASSWORD.to_owned())),
        }
    }

    /// What the service's tickets are encrypted with.
    pub(crate) fn service_key(&self) -> Vec<u8> {
        KerberosService::aes256_key(SERVICE_PASSWORD, &format!("{}svc", self.realm)).expect("key")
    }

    /// Serves until the runtime of the test ends; its URL.
    pub(crate) async fn start(self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                self.serve(stream).await.expect("the KDC's client");
            }
        });
        format!("tcp://127.0.0.1:{port}")
    }

    async fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let mut request = vec![0; usize::try_from(stream.read_u32().await?).expect("length")];
        stream.read_exact(&mut request).await?;
        let reply = self.answer(&request);
        stream.write_u32(u32::try_from(reply.len()).expect("length")).await?;
        stream.write_all(&reply).await
    }

    fn answer(&self, request: &[u8]) -> Vec<u8> {
        let (tag, message, _) = read(request);
        let message = read(message).1;
        let preauthentication = find(message, 0xa3).map(|list| read(list).1);
        let body = read(find(message, 0xa4).expect("body")).1;
        let service = find(body, 0xa3).expect("service");
        let nonce = find(body, 0xa7).expect("nonce");
        match tag {
            0x6a => self.grant_ticket_granting(preauthentication, service, nonce),
            0x6c => self.grant_service(preauthentication.expect("ticket"), service, nonce),
            _ => panic!("not a request of a client: {tag:#x}"),
        }
    }

    fn grant_ticket_granting(&self, preauthentication: Option<&[u8]>, service: &[u8], nonce: &[u8]) -> Vec<u8> {
        let salt = format!("{}{USER}", self.realm);
        let key = KerberosService::aes256_key(&self.password.lock().expect("lock"), &salt).expect("key");
        let Some(timestamp) = preauthentication.and_then(|list| preauthentication_data(list, 2)) else {
            // An encrypted timestamp, with the salt of the user's key.
            let types = sequence(&[sequence(&[field(0, &integer(AES256)), field(1, &string(&salt))])]);
            let method = |number, value: &[u8]| sequence(&[field(1, &integer(number)), field(2, &tlv(0x04, value))]);
            let methods = sequence(&[method(19, &types), method(2, &[])]);
            return self.refuse(PREAUTHENTICATION_REQUIRED, service, &methods);
        };
        if decrypt(&key, 1, timestamp).is_none() {
            return self.refuse(PREAUTHENTICATION_FAILED, service, &sequence(&[]));
        }
        let ticket = self.ticket(service, &TICKET_GRANTING_KEY, &SESSION_KEY);
        self.reply(11, 25, service, nonce, &ticket, &SESSION_KEY, &key, 3)
    }

    fn refuse(&self, code: u32, service: &[u8], methods: &[u8]) -> Vec<u8> {
        application(
            30,
            &[
                field(0, &integer(5)),
                field(1, &integer(30)),
                field(4, &now(0)),
                field(5, &integer(0)),
                field(6, &integer(code)),
                field(9, &string(&self.realm)),
                field(10, service),
                field(12, &tlv(0x04, methods)),
            ],
        )
    }

    fn grant_service(&self, preauthentication: &[u8], service: &[u8], nonce: &[u8]) -> Vec<u8> {
        let request = preauthentication_data(preauthentication, 1).expect("ticket");
        let authenticator = find(read(read(request).1).1, 0xa4).expect("authenticator");
        let clear = decrypt(&SESSION_KEY, 7, authenticator).expect("the session key");
        let subkey = find(read(read(&clear).1).1, 0xa6).map(|key| read(find(read(key).1, 0xa1).expect("subkey")).1);
        let ticket = self.ticket(service, &self.service_key(), &SERVICE_SESSION_KEY);
        let (key, usage) = subkey.map_or((&SESSION_KEY[..], 8), |key| (key, 9));
        self.reply(13, 26, service, nonce, &ticket, &SERVICE_SESSION_KEY, key, usage)
    }

    fn ticket(&self, service: &[u8], key: &[u8], session_key: &[u8]) -> Vec<u8> {
        let clear = application(
            3,
            &[
                field(0, &flags()),
                field(1, &encryption_key(session_key)),
                field(2, &string(&self.realm)),
                field(3, &user(self.client)),
                field(4, &sequence(&[field(0, &integer(1)), field(1, &tlv(0x04, &[]))])),
                field(5, &now(0)),
                field(6, &now(0)),
                field(7, &now(3600)),
            ],
        );
        application(
            1,
            &[
                field(0, &integer(5)),
                field(1, &string(&self.realm)),
                field(2, service),
                field(3, &encrypt(key, 2, &clear)),
            ],
        )
    }

    #[expect(clippy::too_many_arguments, reason = "the fields of the message")]
    fn reply(
        &self,
        kind: u8,
        part_kind: u8,
        service: &[u8],
        nonce: &[u8],
        ticket: &[u8],
        session_key: &[u8],
        key: &[u8],
        usage: i32,
    ) -> Vec<u8> {
        let part = application(
            part_kind,
            &[
                field(0, &encryption_key(session_key)),
                field(1, &sequence(&[sequence(&[field(0, &integer(0)), field(1, &now(0))])])),
                field(2, nonce),
                field(4, &flags()),
                field(5, &now(0)),
                field(6, &now(0)),
                field(7, &now(3600)),
                field(9, &string(&self.realm)),
                field(10, service),
            ],
        );
        application(
            kind,
            &[
                field(0, &integer(5)),
                field(1, &integer(u32::from(kind))),
                field(3, &string(&self.realm)),
                field(4, &user(self.client)),
                field(5, ticket),
                field(6, &encrypt(key, usage, &part)),
            ],
        )
    }
}

fn encrypt(key: &[u8], usage: i32, clear: &[u8]) -> Vec<u8> {
    let cipher = CipherSuite::Aes256CtsHmacSha196.cipher();
    let data = cipher.encrypt(key, usage, clear).expect("encrypt");
    sequence(&[field(0, &integer(AES256)), field(2, &tlv(0x04, &data))])
}

/// Decrypts an `EncryptedData`.
fn decrypt(key: &[u8], usage: i32, data: &[u8]) -> Option<Vec<u8>> {
    let data = read(find(read(data).1, 0xa2)?).1;
    CipherSuite::Aes256CtsHmacSha196.cipher().decrypt(key, usage, data).ok()
}

/// The value of the pre-authentication data of a type.
fn preauthentication_data(mut list: &[u8], number: u8) -> Option<&[u8]> {
    while !list.is_empty() {
        let (_, item, rest) = read(list);
        if read(find(item, 0xa1)?).1 == [number] {
            return Some(read(find(item, 0xa2)?).1);
        }
        list = rest;
    }
    None
}

/// The first DER value: its tag, its contents and what follows.
fn read(data: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, start) = match data[1] {
        short @ 0..0x80 => (usize::from(short), 2),
        long => {
            let start = 2 + usize::from(long & 0x7f);
            (
                data[2..start]
                    .iter()
                    .fold(0, |length, byte| length << 8 | usize::from(*byte)),
                start,
            )
        }
    };
    (data[0], &data[start..start + length], &data[start + length..])
}

/// The contents of the field with this tag.
fn find(mut fields: &[u8], tag: u8) -> Option<&[u8]> {
    while !fields.is_empty() {
        let (found, contents, rest) = read(fields);
        if found == tag {
            return Some(contents);
        }
        fields = rest;
    }
    None
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut value = vec![tag];
    match u8::try_from(contents.len()) {
        Ok(length @ 0..0x80) => value.push(length),
        _ => {
            value.push(0x82);
            value.extend(u16::try_from(contents.len()).expect("length").to_be_bytes());
        }
    }
    value.extend_from_slice(contents);
    // The shortest form of a length between 128 and 255.
    if value[1] == 0x82 && value[2] == 0 {
        value[1] = 0x81;
        value.remove(2);
    }
    value
}

fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

fn application(tag: u8, items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x60 | tag, &sequence(items))
}

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(0xa0 | tag, value)
}

/// A small one.
fn integer(value: u32) -> Vec<u8> {
    tlv(0x02, &[u8::try_from(value).expect("small number")])
}

fn string(value: &str) -> Vec<u8> {
    tlv(0x1b, value.as_bytes())
}

fn user(ClientName(kind, components): ClientName) -> Vec<u8> {
    let components: Vec<_> = components.iter().map(|component| string(component)).collect();
    sequence(&[field(0, &integer(kind)), field(1, &sequence(&components))])
}

fn encryption_key(key: &[u8]) -> Vec<u8> {
    sequence(&[field(0, &integer(AES256)), field(1, &tlv(0x04, key))])
}

/// Those of a pre-authenticated ticket.
fn flags() -> Vec<u8> {
    tlv(0x03, &[0, 0, 0x20, 0, 0])
}

/// The time in some seconds, as a `GeneralizedTime`.
fn now(later: u64) -> Vec<u8> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_secs() + later;
    let (mut days, time) = (seconds / 86400, seconds % 86400);
    let is_leap = |year: u64| year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let mut year = 1970;
    while days >= 365 + u64::from(is_leap(year)) {
        days -= 365 + u64::from(is_leap(year));
        year += 1;
    }
    let mut month = 1;
    for length in [
        31,
        28 + u64::from(is_leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ] {
        if days < length {
            break;
        }
        days -= length;
        month += 1;
    }
    let (hour, minute, second) = (time / 3600, time / 60 % 60, time % 60);
    tlv(
        0x18,
        format!("{year:04}{month:02}{:02}{hour:02}{minute:02}{second:02}Z", days + 1).as_bytes(),
    )
}
