//! A client of Active Directory Web Services: the directory over SOAP, on port 9389 of a domain controller.

use std::sync::Arc;

use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
use futures_util::lock::Mutex;
use gloo_net::websocket::futures::WebSocket;
use ironldap_adws::AdwsError;
use ironldap_adws::framing::Record;
use ironldap_adws::operations::{Service, enumerate, get, pull, read_context, read_object, read_page, release};
use ironldap_adws::session::{Channel, ClientSession, Incoming, Progress, SessionLimits};
use ironldap_adws::soap::Message;
use ironldap_connector::{Negotiation, SaslOptions};
use ironldap_pdu::EncodeError;
use js_sys::Array;
use wasm_bindgen::prelude::*;

use crate::network::{FetchNetworkClient, NoBlockingNetwork};
use crate::session::{LdapOptions, close, entry_object, js_error, search_request};
use crate::transport::Transport;

const PORT: u16 = 9389;
/// The port of the directory that the web services read.
const DIRECTORY_PORT: u16 = 389;
/// A domain controller gives at most 256 objects at once.
const PAGE_SIZE: u32 = 256;

/// Two sessions with Active Directory Web Services, one that reads objects and one that searches, each over a WebSocket of
/// its own (`wss://gateway/jet/fwd/tcp/{id}?token=...` to port 9389). Every message is signed and sealed.
#[wasm_bindgen]
#[derive(Debug)]
pub struct AdwsSession {
    resource: Mutex<Slot>,
    enumeration: Mutex<Slot>,
}

#[wasm_bindgen]
impl AdwsSession {
    /// Opens a WebSocket at each URL, and logs on over both. `options` need credentials and `serverName`; the package may be
    /// chosen, and Kerberos needs the KDC proxy. TLS, StartTLS and the other mechanisms are for LDAP only.
    pub async fn connect(object_url: String, search_url: String, options: LdapOptions) -> Result<AdwsSession, JsValue> {
        let resource = Session::open(&object_url, Service::Resource, &options).await?;
        let enumeration = match Session::open(&search_url, Service::Enumeration, &options).await {
            Ok(session) => session,
            Err(error) => {
                resource.close().await;
                return Err(error);
            }
        };
        Ok(Self {
            resource: Mutex::new(Slot::Open(Box::new(resource))),
            enumeration: Mutex::new(Slot::Open(Box::new(enumeration))),
        })
    }

    /// Reads one object, by its DN or GUID, or the root DSE with an empty name: `{ dn, attributes }`, as
    /// `LdapSession.search` gives it. Without `attributes`, those that LDAP gives by default.
    pub async fn get(&self, object: String, attributes: Vec<String>) -> Result<JsValue, JsValue> {
        let mut slot = self.resource.lock().await;
        let answer = slot
            .exchange(|to, id| get(to, id, DIRECTORY_PORT, &object, &attributes, &[]))
            .await?;
        let object = read_object(&answer).map_err(js_error)?;
        Ok(entry_object(&object.entry))
    }

    /// Searches as `LdapSession.search` does, and gives every object, read in pages of at most `pageSize`.
    pub async fn search(
        &self,
        base: String,
        scope: String,
        filter: String,
        attributes: Vec<String>,
        page_size: Option<u32>,
    ) -> Result<Array, JsValue> {
        let request = search_request(base, &scope, &filter, attributes)?;
        let count = page_size.unwrap_or(PAGE_SIZE);
        if count == 0 {
            return Err(js_error("a page has at least one object"));
        }
        let mut slot = self.enumeration.lock().await;
        let answer = slot
            .exchange(|to, id| enumerate(to, id, DIRECTORY_PORT, &request, None))
            .await?;
        let mut context = read_context(&answer).map_err(js_error)?;
        let entries = Array::new();
        loop {
            let page = slot
                .exchange(|to, id| pull(to, id, DIRECTORY_PORT, &context, count, &[]))
                .await
                .and_then(|answer| read_page(&answer).map_err(js_error));
            let page = match page {
                Ok(page) => page,
                Err(error) => {
                    // The server keeps only a few searches. The first error is what matters to the caller.
                    let _result = slot
                        .exchange(|to, id| Ok(release(to, id, DIRECTORY_PORT, &context)))
                        .await;
                    return Err(error);
                }
            };
            for object in &page.objects {
                entries.push(&entry_object(&object.entry));
            }
            if page.is_last {
                return Ok(entries);
            }
            if let Some(next) = page.context {
                context = next;
            }
        }
    }

    /// Ends both sessions, after the calls in flight.
    pub async fn close(&self) {
        for slot in [&self.resource, &self.enumeration] {
            let slot = core::mem::replace(&mut *slot.lock().await, Slot::Closed);
            if let Slot::Open(session) = slot {
                session.close().await;
            }
        }
    }
}

#[derive(Debug)]
enum Slot {
    Open(Box<Session>),
    Closed,
}

impl Slot {
    /// Sends the request that `make` gives for an address and an identifier. A session that fails is closed.
    async fn exchange(
        &mut self,
        make: impl FnOnce(&str, &str) -> Result<Message, EncodeError>,
    ) -> Result<Message, JsValue> {
        let Self::Open(session) = self else {
            return Err(js_error("the session is closed"));
        };
        session.count += 1;
        let id = format!("urn:uuid:00000000-0000-4000-8000-{:012x}", session.count);
        let request = make(&session.address, &id).map_err(js_error)?;
        let answer = session.exchange(&request).await;
        if answer.is_err()
            && let Self::Open(session) = core::mem::replace(self, Self::Closed)
        {
            close(session.transport).await;
        }
        answer
    }
}

/// An open session with one service.
struct Session {
    transport: Transport,
    channel: Channel<Negotiation>,
    address: String,
    /// The requests sent: their identifiers only have to differ in the session.
    count: u64,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Session {
    async fn open(url: &str, service: Service, options: &LdapOptions) -> Result<Self, JsValue> {
        let (credentials, server_name) = options.for_adws()?;
        let address = service.address(&server_name, PORT);
        let negotiation = Negotiation::new(
            &credentials,
            &format!("host/{server_name}"),
            &SaslOptions::default().client_name,
            Arc::new(NoBlockingNetwork),
        )
        .map_err(js_error)?;
        let (session, first) = ClientSession::new(&address, negotiation, SessionLimits::default()).map_err(js_error)?;
        // Not the browser's text: it quotes the URL, and that of a gateway has a token.
        let socket = WebSocket::open(url)
            .map_err(|error| js_error(format!("the browser refused the WebSocket's URL: {}", error.name)))?;
        let mut transport = Transport::Plain(socket);
        match handshake(&mut transport, session, &first).await {
            Ok(channel) => Ok(Self {
                transport,
                channel,
                address,
                count: 0,
            }),
            Err(error) => {
                close(transport).await;
                Err(error)
            }
        }
    }

    async fn exchange(&mut self, request: &Message) -> Result<Message, JsValue> {
        let bytes = self.channel.message(&request.to_element()).map_err(js_error)?;
        send(&mut self.transport, &bytes).await?;
        loop {
            match self.channel.read().map_err(js_error)? {
                None => {
                    let bytes = receive(&mut self.transport).await?;
                    self.channel.receive(&bytes);
                }
                Some(Incoming::Message(answer)) => {
                    let answer = Message::from_element(&answer).map_err(js_error)?;
                    if answer.relates_to != request.message_id {
                        return Err(js_error("an answer is not for the request"));
                    }
                    return Ok(answer);
                }
                Some(Incoming::Fault(uri)) => return Err(js_error(AdwsError::Framing(uri))),
                Some(Incoming::End) => return Err(js_error("the server ended the session")),
                Some(_) => return Err(js_error("unexpected record in a session")),
            }
        }
    }

    async fn close(mut self) {
        // The server may be gone already.
        if let Ok(end) = self.channel.record(&Record::End) {
            let _result = send(&mut self.transport, &end).await;
        }
        close(self.transport).await;
    }
}

async fn handshake(
    transport: &mut Transport,
    mut session: ClientSession,
    first: &[u8],
) -> Result<Channel<Negotiation>, JsValue> {
    send(transport, first).await?;
    loop {
        match session.advance_async(&FetchNetworkClient).await.map_err(js_error)? {
            Progress::Send(bytes) => send(transport, &bytes).await?,
            Progress::Receive => match receive(transport).await {
                Ok(bytes) => session.receive(&bytes),
                Err(_) if session.is_authenticating() => return Err(js_error(AdwsError::Refused(0))),
                Err(error) => return Err(error),
            },
            Progress::Open => return session.into_channel().map_err(js_error),
        }
    }
}

async fn send(transport: &mut Transport, bytes: &[u8]) -> Result<(), JsValue> {
    transport.write_all(bytes).await.map_err(js_error)?;
    transport.flush().await.map_err(js_error)
}

async fn receive(transport: &mut Transport) -> Result<Vec<u8>, JsValue> {
    let mut bytes = vec![0; 0x4000];
    let count = transport.read(&mut bytes).await.map_err(js_error)?;
    if count == 0 {
        return Err(js_error("the server closed the connection"));
    }
    bytes.truncate(count);
    Ok(bytes)
}
