//! A client of Active Directory Web Services: the directory over SOAP, on port 9389, for a network that lets only that
//! port through.
//!
//! It takes the same searches and changes as the LDAP client, and gives the same entries.

use core::fmt;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::sync::Arc;
use std::time::Duration;

pub use ironldap_adws::operations::{Object, Page, Service};
use ironldap_adws::operations::{
    create, delete, enumerate, get, modify, pull, read_context, read_created, read_object, read_page, release, rename,
};
pub use ironldap_adws::session::SessionLimits;
use ironldap_adws::session::{Channel, ClientSession, Incoming, Progress};
use ironldap_adws::soap::Message;
pub use ironldap_adws::soap::{DirectoryError, Fault};
pub use ironldap_adws::{self as protocol, AdwsError};
use ironldap_connector::{Credentials, CurrentLogon, LimitExceeded, Negotiation, ResultLimits, SaslOptions};
use ironldap_pdu::{AddRequest, Control, ModifyDnRequest, ModifyRequest, SearchRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::config::KdcProxyOptions;
use crate::connection::on_blocking_pool;
use crate::kdc_proxy::KdcNetworkClient;
use crate::transport::{BoxedStream, Connector, open_to};
use crate::{Error, Result};

/// The port of Active Directory Web Services.
pub const DEFAULT_PORT: u16 = 9389;

/// The objects that a search asks for at once, unless told otherwise. A domain controller gives at most 256.
const PAGE_SIZE: u32 = 256;

/// Settings of an [`AdwsClient`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AdwsConfig {
    /// The name of the domain controller. Kerberos needs the full one.
    pub host: String,
    pub port: u16,
    /// Which directory of the server to use, by its LDAP port: 389 for the domain, 3268 for the global catalog, or the
    /// port of an AD LDS instance. Nothing connects to it.
    pub directory_port: u16,
    /// Who connects. The service principal name is `host/` and the name of the server, unless they have one.
    pub credentials: Credentials,
    /// Time allowed to open a session, authentication included.
    pub connect_timeout: Duration,
    /// Time allowed for each response; `None` waits forever.
    pub operation_timeout: Option<Duration>,
    /// What the server may send in one message.
    pub message_limits: SessionLimits,
    /// Limits on [`AdwsSearch::collect`].
    pub result_limits: ResultLimits,
    /// Opens the connections to the server; `None` (the default) for TCP.
    pub connector: Option<Connector>,
    /// Settings of the KDC proxy, when the KDC URL of the credentials is `https://` or `http://`.
    pub kdc_proxy: KdcProxyOptions,
}

impl AdwsConfig {
    pub fn new(host: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PORT,
            directory_port: 389,
            credentials,
            connect_timeout: Duration::from_secs(30),
            operation_timeout: Some(Duration::from_secs(120)),
            message_limits: SessionLimits::default(),
            result_limits: ResultLimits::default(),
            connector: None,
            kdc_proxy: KdcProxyOptions::default(),
        }
    }
}

/// A client of Active Directory Web Services. Each service has its own session, opened when it is first used, and again
/// after one was lost. A request is never sent twice: when a change ends with an error that is not one of the server, such
/// as a timeout, it may have been made.
#[derive(Debug)]
pub struct AdwsClient {
    config: Arc<AdwsConfig>,
    resource: Option<Session>,
    factory: Option<Session>,
    enumeration: Option<Session>,
    message_ids: MessageIds,
}

impl AdwsClient {
    /// This connects to nothing yet. Credentials of the current Windows user are those of the thread that calls it.
    pub fn new(mut config: AdwsConfig) -> Result<Self> {
        if config.credentials.is_current_user() && config.credentials.logon.is_none() {
            config.credentials.logon = CurrentLogon::current()?;
        }
        Ok(Self {
            config: Arc::new(config),
            resource: None,
            factory: None,
            enumeration: None,
            message_ids: MessageIds::default(),
        })
    }

    /// Reads one object: a DN, a GUID, or the empty name for the root DSE.
    ///
    /// Without `attributes`, or with `*`, the server gives those that LDAP gives by default. A name may have a range of
    /// values, as [`ValueRange::describe`](ironldap_pdu::ValueRange::describe) writes it. An attribute that the object does
    /// not have is absent from the result.
    pub async fn get(&mut self, object: &str, attributes: &[String], controls: &[Control]) -> Result<Object> {
        let to = Service::Resource.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = get(&to, &id, self.config.directory_port, object, attributes, controls)?;
        let (response, _) = exchange(&self.config, Service::Resource, &mut self.resource, &request).await?;
        Ok(read_object(&response)?)
    }

    /// Changes the attributes of an object, which may be a GUID too: all the changes, or none.
    ///
    /// The web services want values as text or as bytes, as the attribute has them. An attribute is sent as bytes when one
    /// of its values cannot be text; add `;binary` to the name of another one whose values are bytes.
    pub async fn modify(&mut self, request: &ModifyRequest, controls: &[Control]) -> Result<()> {
        let to = Service::Resource.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = modify(&to, &id, self.config.directory_port, request, controls)?;
        self.change(&request).await
    }

    /// Gives an object another relative DN, or another parent, which may be a GUID. The value of the old name is always
    /// removed: `delete_old_rdn` has to be set.
    pub async fn rename(&mut self, request: &ModifyDnRequest, controls: &[Control]) -> Result<()> {
        let to = Service::Resource.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = rename(&to, &id, self.config.directory_port, request, controls)?;
        self.change(&request).await
    }

    /// Deletes an object, which may be a GUID too.
    pub async fn delete(&mut self, object: &str, controls: &[Control]) -> Result<()> {
        let to = Service::Resource.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = delete(&to, &id, self.config.directory_port, object, controls);
        self.change(&request).await
    }

    async fn change(&mut self, request: &Message) -> Result<()> {
        let (response, _) = exchange(&self.config, Service::Resource, &mut self.resource, request).await?;
        Ok(response.check()?)
    }

    /// Creates an object, with values as [`AdwsClient::modify`] takes them, and gives its GUID.
    pub async fn add(&mut self, request: &AddRequest, controls: &[Control]) -> Result<String> {
        let to = Service::ResourceFactory.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = create(&to, &id, self.config.directory_port, request, controls)?;
        let (response, _) = exchange(&self.config, Service::ResourceFactory, &mut self.factory, &request).await?;
        Ok(read_created(&response)?)
    }

    /// Starts a search. The base, the scope, the filter and the attributes of `search` are used; the base may be a GUID
    /// too.
    ///
    /// `controls` are those of the search, such as the one that shows deleted objects. `sort` is an attribute, and `true`
    /// for ascending order.
    pub async fn search(
        &mut self,
        search: &SearchRequest,
        sort: Option<(&str, bool)>,
        controls: Vec<Control>,
    ) -> Result<AdwsSearch<'_>> {
        let to = Service::Enumeration.address(&self.config.host, self.config.port);
        let id = self.message_ids.next();
        let request = enumerate(&to, &id, self.config.directory_port, search, sort)?;
        let (response, _) = exchange(&self.config, Service::Enumeration, &mut self.enumeration, &request).await?;
        Ok(AdwsSearch {
            context: Some(read_context(&response)?),
            client: self,
            controls,
            page_size: PAGE_SIZE,
            to,
        })
    }
}

/// A search in progress. Read it to the end, or [`AdwsSearch::close`] it: the server keeps only a few of them, for half an
/// hour, and a client that is dropped ends them too.
#[derive(Debug)]
pub struct AdwsSearch<'a> {
    client: &'a mut AdwsClient,
    /// `None` after the last page.
    context: Option<String>,
    controls: Vec<Control>,
    page_size: u32,
    to: String,
}

impl AdwsSearch<'_> {
    /// Asks for at most `count` objects at once. The server may have a lower limit.
    #[must_use]
    pub fn with_page_size(mut self, count: u32) -> Self {
        self.page_size = count;
        self
    }

    /// The next objects; `None` after the last ones. A page may be empty before the end.
    pub async fn next_page(&mut self) -> Result<Option<Page>> {
        Ok(self.next_sized().await?.map(|(page, _)| page))
    }

    async fn next_sized(&mut self) -> Result<Option<(Page, usize)>> {
        let Some(context) = &self.context else {
            return Ok(None);
        };
        let client = &mut *self.client;
        let id = client.message_ids.next();
        let port = client.config.directory_port;
        let request = pull(&self.to, &id, port, context, self.page_size, &self.controls)?;
        let (response, size) = exchange_open(&client.config, &mut client.enumeration, &request).await?;
        let page = read_page(&response)?;
        if page.is_last {
            self.context = None;
        } else if let Some(context) = &page.context {
            self.context = Some(context.clone());
        }
        Ok(Some((page, size)))
    }

    /// Every object, within [`AdwsConfig::result_limits`].
    pub async fn collect(mut self) -> Result<Vec<Object>> {
        let limits = self.client.config.result_limits;
        let mut objects = Vec::new();
        let mut bytes = 0_usize;
        while let Some((page, size)) = self.next_sized().await? {
            objects.extend(page.objects);
            bytes = bytes.saturating_add(size);
            let exceeded = match (limits.max_results, limits.max_bytes) {
                (Some(max), _) if objects.len() > max => LimitExceeded::Results(max),
                (_, Some(max)) if bytes > max => LimitExceeded::Bytes(max),
                _ => continue,
            };
            // The error is what matters to the caller, not whether the server could be told.
            let _result = self.close().await;
            return Err(exceeded.into());
        }
        Ok(objects)
    }

    /// Ends the search before its last object.
    pub async fn close(mut self) -> Result<()> {
        let Some(context) = self.context.take() else {
            return Ok(());
        };
        let client = &mut *self.client;
        let id = client.message_ids.next();
        let request = release(&self.to, &id, client.config.directory_port, &context);
        let (response, _) = exchange_open(&client.config, &mut client.enumeration, &request).await?;
        response.check()?;
        Ok(())
    }
}

/// An open session with one service.
struct Session {
    stream: BoxedStream,
    channel: Channel<Negotiation>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// Sends a request on the session in `slot`, opened when there is none, and gives the answer with its size.
async fn exchange(
    config: &Arc<AdwsConfig>,
    service: Service,
    slot: &mut Option<Session>,
    request: &Message,
) -> Result<(Message, usize)> {
    if slot.is_none() {
        let opening = Session::open(config, service);
        let session = tokio::time::timeout(config.connect_timeout, opening).await;
        *slot = Some(session.map_err(|_| Error::Timeout)??);
    }
    exchange_open(config, slot, request).await
}

/// [`exchange`], for a request that means something only in the session that is there.
async fn exchange_open(config: &AdwsConfig, slot: &mut Option<Session>, request: &Message) -> Result<(Message, usize)> {
    // It goes back in its place once the answer is there: a request that was given up must not leave its answer to the
    // next one.
    let mut session = slot
        .take()
        .ok_or_else(|| Error::Closed("the session of the search is lost".to_owned()))?;
    let answer = within(config.operation_timeout, session.exchange(request)).await?;
    *slot = Some(session);
    Ok(answer)
}

async fn within<T>(limit: Option<Duration>, work: impl Future<Output = Result<T>>) -> Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, work).await.map_err(|_| Error::Timeout)?,
        None => work.await,
    }
}

impl Session {
    async fn open(config: &Arc<AdwsConfig>, service: Service) -> Result<Self> {
        let mut stream = open_to(config.connector.as_ref(), &config.host, config.port).await?;
        let network = Arc::new(KdcNetworkClient::new(config.kdc_proxy.clone()));
        let settings = Arc::clone(config);
        // The system library may block here.
        let negotiation = on_blocking_pool(config.credentials.uses_system_library(), move || {
            let target = format!("host/{}", settings.host);
            let client_name = SaslOptions::default().client_name;
            Negotiation::new(&settings.credentials, &target, &client_name, network)
        })
        .await??;
        let via = service.address(&config.host, config.port);
        let (mut session, first) = ClientSession::new(&via, negotiation, config.message_limits)?;
        stream.write_all(&first).await?;
        loop {
            let progress;
            (session, progress) = on_blocking_pool(session.may_block(), move || {
                let progress = session.advance();
                (session, progress)
            })
            .await?;
            match progress? {
                Progress::Send(bytes) => stream.write_all(&bytes).await?,
                Progress::Receive => match receive(&mut stream).await {
                    Ok(bytes) => session.receive(&bytes),
                    Err(error) if session.is_authenticating() => {
                        tracing::debug!(%error, "ADWS session closed during the authentication");
                        return Err(AdwsError::Refused(0).into());
                    }
                    Err(error) => return Err(error),
                },
                Progress::Open => break,
            }
        }
        tracing::debug!(?service, "ADWS session open");
        Ok(Self {
            stream,
            channel: session.into_channel()?,
        })
    }

    async fn exchange(&mut self, request: &Message) -> Result<(Message, usize)> {
        tracing::debug!(action = %request.action, "ADWS request");
        let bytes = self.channel.message(&request.to_element())?;
        self.stream.write_all(&bytes).await?;
        let mut size = 0;
        loop {
            match self.channel.read()? {
                None => {
                    let bytes = receive(&mut self.stream).await?;
                    size += bytes.len();
                    self.channel.receive(&bytes);
                }
                Some(Incoming::Message(message)) => {
                    let message = Message::from_element(&message).map_err(AdwsError::from)?;
                    if message.relates_to != request.message_id {
                        return Err(Error::Protocol("an answer is not for the request".to_owned()));
                    }
                    return Ok((message, size));
                }
                Some(Incoming::Fault(uri)) => return Err(AdwsError::Framing(uri).into()),
                Some(Incoming::End) => return Err(Error::Closed("the server ended the session".to_owned())),
                Some(other) => return Err(Error::Protocol(format!("unexpected in a session: {other:?}"))),
            }
        }
    }
}

async fn receive(stream: &mut BoxedStream) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(0x10000);
    if stream.read_buf(&mut bytes).await? == 0 {
        return Err(Error::Closed("the server closed the connection".to_owned()));
    }
    Ok(bytes)
}

/// Makes the identifiers of the requests, which only have to differ.
#[derive(Debug, Default)]
struct MessageIds {
    state: RandomState,
    count: u64,
}

impl MessageIds {
    fn next(&mut self) -> String {
        self.count += 1;
        let (a, b) = (
            self.state.hash_one((self.count, 0)),
            self.state.hash_one((self.count, 1)),
        );
        format!(
            "urn:uuid:{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
            a >> 32,
            (a >> 16) & 0xFFFF,
            a & 0xFFF,
            b >> 52,
            b & 0xFFFF_FFFF_FFFF
        )
    }
}

impl From<AdwsError> for Error {
    fn from(error: AdwsError) -> Self {
        Self::Adws(error)
    }
}
