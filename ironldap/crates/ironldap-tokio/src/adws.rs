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

use ironldap_adws::actions::{
    Action, AuthorizationGroups, ChangeOptionalFeature, ChangePassword, DirectGroups, GetAuthorizationGroups,
    GetDirectGroups, GetDomain, GetDomainControllers, GetForest, GetGroupMembers, GroupMembers,
    MoveOperationMasterRole, SetPassword, TranslateNames,
};
pub use ironldap_adws::actions::{
    ActionError, DomainControllerInfo, DomainInfo, ForestInfo, GroupInfo, GroupKind, GroupScope, NameFormat,
    OperationMasterRole, PrincipalInfo, TranslatedName,
};
use ironldap_adws::framing::Record;
pub use ironldap_adws::operations::{Object, Page, Service};
use ironldap_adws::operations::{
    create, delete, enumerate, get, modify, pull, read_context, read_created, read_object, read_page, release, rename,
};
pub use ironldap_adws::session::SessionLimits;
use ironldap_adws::session::{Channel, ClientSession, Incoming, Progress};
use ironldap_adws::soap::Message;
pub use ironldap_adws::soap::{DirectoryError, Fault};
use ironldap_adws::xml::Element;
pub use ironldap_adws::{self as protocol, AdwsError};
use ironldap_connector::{Credentials, CurrentLogon, LimitExceeded, Negotiation, ResultLimits, SaslOptions};
use ironldap_pdu::ad::OptionalFeature;
use ironldap_pdu::{AddRequest, Control, Filter, ModifyDnRequest, ModifyRequest, SearchRequest, SearchScope};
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
    accounts: Option<Session>,
    topology: Option<Session>,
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
            accounts: None,
            topology: None,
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

    /// Runs a custom action ([`protocol::actions`]) and gives its answer.
    pub async fn run<A: Action>(&mut self, action: &A) -> Result<A::Response> {
        let to = A::SERVICE.address(&self.config.host, self.config.port);
        let request = action.to_message(&to, &self.message_ids.next(), self.config.directory_port);
        let slot = match A::SERVICE {
            Service::TopologyManagement => &mut self.topology,
            _ => &mut self.accounts,
        };
        let (response, _) = exchange(&self.config, A::SERVICE, slot, &request).await?;
        Ok(A::read_response(&response)?)
    }

    /// The members of a group: users, computers and groups, also those that have it as primary group. With `recursive`,
    /// the members of the groups in it too, instead of these groups. `partition` is the DN of its naming context.
    ///
    /// A domain controller gives no more than 5000 members.
    pub async fn group_members(&mut self, partition: &str, group: &str, recursive: bool) -> Result<Vec<PrincipalInfo>> {
        let action = GetGroupMembers {
            group: group.to_owned(),
            partition: partition.to_owned(),
            recursive,
        };
        let GroupMembers { members } = self.run(&action).await?;
        Ok(members)
    }

    /// The groups that an account is a direct member of, with its primary group. `partition` is the DN of its naming
    /// context.
    pub async fn direct_groups(&mut self, partition: &str, principal: &str) -> Result<Vec<GroupInfo>> {
        let action = GetDirectGroups {
            partition: partition.to_owned(),
            principal: principal.to_owned(),
            ..GetDirectGroups::default()
        };
        let DirectGroups { groups } = self.run(&action).await?;
        Ok(groups)
    }

    /// The security groups that an account is a member of, directly or through others. `partition` is the DN of its naming
    /// context.
    pub async fn authorization_groups(&mut self, partition: &str, principal: &str) -> Result<Vec<GroupInfo>> {
        let action = GetAuthorizationGroups {
            partition: partition.to_owned(),
            principal: principal.to_owned(),
        };
        let AuthorizationGroups { groups } = self.run(&action).await?;
        Ok(groups)
    }

    /// Gives names in another form, one result for each, in the same order.
    pub async fn translate_names(
        &mut self,
        names: Vec<String>,
        offered: NameFormat,
        desired: NameFormat,
    ) -> Result<Vec<TranslatedName>> {
        let count = names.len();
        let action = TranslateNames {
            desired,
            offered,
            names,
        };
        let results = self.run(&action).await?.results;
        if results.len() != count {
            return Err(Error::Protocol("a name has no translation".to_owned()));
        }
        Ok(results)
    }

    /// The domain of the server.
    pub async fn domain(&mut self) -> Result<DomainInfo> {
        Ok(self.run(&GetDomain {}).await?.domain)
    }

    /// The forest of the server.
    pub async fn forest(&mut self) -> Result<ForestInfo> {
        Ok(self.run(&GetForest {}).await?.forest)
    }

    /// The domain controllers of the domain of the server.
    pub async fn domain_controllers(&mut self) -> Result<Vec<DomainControllerInfo>> {
        let names = ["defaultNamingContext", "configurationNamingContext"].map(str::to_owned);
        let root = self.get("", &names, &[]).await?;
        let [domain, configuration] = names.map(|name| {
            let value = root.entry.attribute(&name)?.values.first()?;
            String::from_utf8(value.clone()).ok()
        });
        let (Some(domain), Some(configuration)) = (domain, configuration) else {
            return Err(Error::Protocol("the server has no domain".to_owned()));
        };
        let of_domain = Filter::and([
            Filter::eq("objectClass", "nTDSDSA"),
            Filter::eq("msDS-HasDomainNCs", domain),
        ]);
        let search = SearchRequest::new(
            format!("CN=Sites,{configuration}"),
            SearchScope::WholeSubtree,
            of_domain,
        )
        .with_attributes(["cn"]);
        let found = self.search(&search, None, Vec::new()).await?.collect().await?;
        let settings = found.into_iter().map(|object| object.entry.object_name).collect();
        Ok(self.run(&GetDomainControllers { settings }).await?.controllers)
    }

    /// Gives an account another password, without the old one. `partition` is the DN of its naming context. The session is
    /// always encrypted.
    pub async fn set_password(&mut self, partition: &str, account: &str, new_password: &str) -> Result<()> {
        let action = SetPassword {
            account: account.to_owned(),
            new_password: new_password.to_owned(),
            partition: partition.to_owned(),
        };
        self.run(&action).await.map(|_| ())
    }

    /// Changes the password of an account, with the old one. `partition` is the DN of its naming context.
    pub async fn change_password(
        &mut self,
        partition: &str,
        account: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<()> {
        let action = ChangePassword {
            account: account.to_owned(),
            new_password: new_password.to_owned(),
            old_password: old_password.to_owned(),
            partition: partition.to_owned(),
        };
        self.run(&action).await.map(|_| ())
    }

    /// Moves a role to the domain controller that this client is connected to. Its holder gives it, or the call fails.
    ///
    /// The whole domain, or forest, then depends on this domain controller for it. Nothing moves the role back but another
    /// transfer.
    pub async fn transfer_operation_master_role_for_good(&mut self, role: OperationMasterRole) -> Result<()> {
        let action = MoveOperationMasterRole { role, seize: false };
        self.run(&action).await.map(|_| ())
    }

    /// Moves a role to the domain controller that this client is connected to, also when its holder does not answer: gives
    /// whether it was taken without the holder.
    ///
    /// This cannot be undone. A holder whose role was taken must never come back on the network.
    pub async fn seize_operation_master_role_for_good(&mut self, role: OperationMasterRole) -> Result<bool> {
        let action = MoveOperationMasterRole { role, seize: true };
        Ok(self.run(&action).await?.was_seized)
    }

    /// Enables an optional feature. Most, such as the recycle bin, can never be disabled again
    /// ([`OptionalFeatureFlags::DISABLABLE`](ironldap_pdu::ad::OptionalFeatureFlags::DISABLABLE)).
    ///
    /// `scope` is the DN of what it is for (`CN=Partitions` of the configuration for a forest), `feature` its GUID.
    pub async fn enable_optional_feature_for_good(&mut self, scope: &str, feature: &str) -> Result<()> {
        self.change_optional_feature(scope, feature, true).await
    }

    /// Disables an optional feature, when it is one that can be.
    pub async fn disable_optional_feature(&mut self, scope: &str, feature: &str) -> Result<()> {
        self.change_optional_feature(scope, feature, false).await
    }

    async fn change_optional_feature(&mut self, scope: &str, feature: &str, enable: bool) -> Result<()> {
        let action = ChangeOptionalFeature {
            scope: scope.to_owned(),
            enable,
            feature: feature.to_owned(),
        };
        self.run(&action).await.map(|_| ())
    }

    /// The optional features of the forest, and where they are enabled.
    pub async fn optional_features(&mut self) -> Result<Vec<OptionalFeature>> {
        let name = "configurationNamingContext".to_owned();
        let root = self.get("", core::slice::from_ref(&name), &[]).await?;
        let configuration = root.entry.attribute(&name).and_then(|a| a.values.first());
        let configuration = configuration
            .and_then(|value| core::str::from_utf8(value).ok())
            .ok_or_else(|| Error::Protocol("the server has no configuration of a forest".to_owned()))?;
        let search = self
            .search(&OptionalFeature::request(configuration), None, Vec::new())
            .await?;
        let found = search.collect().await?;
        Ok(found
            .iter()
            .filter_map(|object| OptionalFeature::from_entry(&object.entry))
            .collect())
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
pub(crate) struct Session {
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
    pub(crate) async fn open(config: &Arc<AdwsConfig>, service: Service) -> Result<Self> {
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
        let (answer, size) = self.exchange_envelopes(&request.to_element()).await?;
        let answer = Message::from_element(&answer).map_err(AdwsError::from)?;
        if answer.relates_to != request.message_id {
            return Err(Error::Protocol("an answer is not for the request".to_owned()));
        }
        Ok((answer, size))
    }

    /// Sends the request of a client of the proxy, and gives the answer as it is.
    pub(crate) async fn relay(&mut self, request: &Element) -> Result<Element> {
        Ok(self.exchange_envelopes(request).await?.0)
    }

    /// Tells the server that nothing more comes. It may be gone already.
    pub(crate) async fn end(&mut self) {
        if let Ok(end) = self.channel.record(&Record::End)
            && let Err(error) = self.stream.write_all(&end).await
        {
            tracing::debug!(%error, "ADWS session closed before its end");
        }
    }

    async fn exchange_envelopes(&mut self, request: &Element) -> Result<(Element, usize)> {
        let bytes = self.channel.message(request)?;
        self.stream.write_all(&bytes).await?;
        let mut size = 0;
        loop {
            match self.channel.read()? {
                None => {
                    let bytes = receive(&mut self.stream).await?;
                    size += bytes.len();
                    self.channel.receive(&bytes);
                }
                Some(Incoming::Message(message)) => return Ok((message, size)),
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
