//! A proxy for Active Directory Web Services, with credentials of its own for the server.
//!
//! A client logs on to the proxy with NTLM or Kerberos. The proxy opens a session of its own to the same service of the
//! server, and sends there what [`Rules`] lets through.

use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use ironldap_adws::framing::Record;
use ironldap_adws::negotiate::Handshake;
use ironldap_adws::operations::Service;
use ironldap_adws::proxy::{Decision, Rules};
use ironldap_adws::session::{Channel, Client, Incoming, Progress, ServerSession, SessionLimits};
use ironldap_connector::Policy;
use ironldap_connector::acceptor::{Acceptor, AuthPackage};
use ironldap_connector::{ConnectorError, Credentials, CurrentLogon};
use ironldap_pdu::LdapResult;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::adws::{AdwsConfig, AdwsError, Session};
use crate::proxy::{ClientAuthMethod, ClientIdentity, ClientSasl};
use crate::{Error, Result};

/// `SEC_E_LOGON_DENIED`.
const LOGON_DENIED: u32 = 0x8009_030C;
/// The service does not exist.
const NOT_FOUND: &str = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";

/// Settings of [`serve`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AdwsProxyConfig {
    /// The server, and the credentials for it.
    pub upstream: AdwsConfig,
    /// Who may log on to the proxy.
    pub clients: ClientSasl,
    /// What they may do: everything by default. Rules on names, attributes and controls are refused for now.
    pub policy: Policy,
    /// What a client may send in one message.
    pub message_limits: SessionLimits,
    /// How long a client has to log on, 120 s by default. The time that the server takes is not in it.
    pub init_recv_timeout: Option<Duration>,
    /// How long a client may be idle, or take nothing of an answer: 900 s by default.
    pub max_idle_time: Option<Duration>,
}

impl AdwsProxyConfig {
    /// Credentials of the current Windows user are those of the thread that calls it.
    pub fn new(mut upstream: AdwsConfig, clients: ClientSasl) -> Result<Self> {
        if upstream.credentials.is_current_user() && upstream.credentials.logon.is_none() {
            upstream.credentials.logon = CurrentLogon::current()?;
        }
        Ok(Self {
            upstream,
            clients,
            policy: Policy::default(),
            message_limits: SessionLimits::default(),
            init_recv_timeout: Some(Duration::from_secs(120)),
            max_idle_time: Some(Duration::from_secs(900)),
        })
    }
}

/// Serves one connection of a client, until it ends.
///
/// `authorize` has the last word on a client that logged on, and gives the credentials for the server: `None` for those of
/// [`AdwsProxyConfig::upstream`]. The client is let in only once the server has accepted these.
pub async fn serve<S, F>(mut client: S, config: &AdwsProxyConfig, authorize: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnOnce(&ClientIdentity) -> core::result::Result<Option<Credentials>, LdapResult> + Send,
{
    Rules::check(&config.policy)?;
    let mut opening = ServerSession::new(acceptor(config)?, config.message_limits);
    let (identity, last) = match within(config.init_recv_timeout, log_on(&mut client, &mut opening, config)).await {
        Ok(client) => client,
        Err(error) => {
            if let Error::Adws(error) = &error {
                refuse(&mut client, &ServerSession::refusal(error)?).await?;
            }
            return Err(error);
        }
    };
    let upstream = match Service::of_address(opening.via()) {
        None => None,
        Some(service) => match open(config, service, &identity, authorize).await {
            Ok(session) => Some((service, session)),
            Err(error) => {
                let mut bytes = Vec::new();
                Handshake::Error(LOGON_DENIED)
                    .write(&mut bytes)
                    .map_err(AdwsError::from)?;
                refuse(&mut client, &bytes).await?;
                return Err(error);
            }
        },
    };
    within(config.init_recv_timeout, finish(&mut client, &mut opening, &last)).await?;
    let mut channel = opening.into_channel()?;
    let Some((service, mut session)) = upstream else {
        return refuse(&mut client, &channel.record(&Record::Fault(NOT_FOUND))?).await;
    };
    let address = service.address(&config.upstream.host, config.upstream.port);
    let rules = Rules::new(config.policy.clone(), service, address)?;
    tracing::debug!(?service, ?identity, "ADWS session through the proxy");
    loop {
        match within(config.max_idle_time, next(&mut client, &mut channel)).await? {
            Incoming::Message(envelope) => {
                let answer = match rules.request(envelope)? {
                    Decision::Refuse(answer) => {
                        tracing::debug!("the proxy refused a request");
                        answer
                    }
                    Decision::Forward(envelope) => {
                        within(config.upstream.operation_timeout, session.relay(&envelope)).await?
                    }
                };
                let bytes = channel.message(&answer)?;
                within(config.max_idle_time, send(&mut client, &bytes)).await?;
            }
            Incoming::End => {
                session.end().await;
                return refuse(&mut client, &channel.record(&Record::End)?).await;
            }
            other => return Err(unexpected(&other)),
        }
    }
}

fn acceptor(config: &AdwsProxyConfig) -> Result<Acceptor> {
    let clients = &config.clients;
    let acceptor = Acceptor::new(
        &clients.computer_name,
        &clients.domain,
        &clients.users,
        clients.kerberos.as_ref(),
    );
    Ok(acceptor.map_err(ConnectorError::from)?)
}

/// Goes on until the client is known: who it is, and the last bytes of the logon, which it does not have yet.
async fn log_on<S>(
    client: &mut S,
    opening: &mut ServerSession,
    config: &AdwsProxyConfig,
) -> Result<(ClientIdentity, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match (opening.advance()?, opening.client()) {
            (Progress::Send(bytes), Some(known)) => return Ok((identity_of(known, &config.clients)?, bytes)),
            (Progress::Send(bytes), None) => send(client, &bytes).await?,
            (Progress::Receive, _) => opening.receive(&receive(client).await?),
            (Progress::Open, _) => return Err(Error::Protocol("a session without a logon".to_owned())),
        }
    }
}

fn identity_of(client: &Client, clients: &ClientSasl) -> Result<ClientIdentity> {
    let method = match client.package {
        AuthPackage::Ntlm => ClientAuthMethod::Ntlm,
        AuthPackage::Kerberos => {
            // A ticket proves who the client is, not that it may come in.
            let is_user = clients.kerberos.as_ref().is_some_and(|service| {
                let mut users = clients.kerberos_users.iter();
                users.any(|user| service.is_client(user, &client.account, &client.domain))
            });
            if !is_user {
                let error = ConnectorError::Protocol("the client is no user of the proxy".to_owned());
                return Err(AdwsError::from(error).into());
            }
            ClientAuthMethod::Kerberos
        }
    };
    Ok(ClientIdentity {
        method,
        name: client.account.clone(),
        domain: client.domain.clone(),
    })
}

async fn open<F>(config: &AdwsProxyConfig, service: Service, identity: &ClientIdentity, authorize: F) -> Result<Session>
where
    F: FnOnce(&ClientIdentity) -> core::result::Result<Option<Credentials>, LdapResult>,
{
    let mut upstream = config.upstream.clone();
    if let Some(credentials) = authorize(identity).map_err(|result| ConnectorError::Refused {
        operation: "logon",
        result,
    })? {
        upstream.credentials = credentials;
    }
    let limit = Some(upstream.connect_timeout);
    within(limit, Session::open(&Arc::new(upstream), service)).await
}

async fn finish<S>(client: &mut S, opening: &mut ServerSession, last: &[u8]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send(client, last).await?;
    loop {
        match opening.advance()? {
            Progress::Send(bytes) => send(client, &bytes).await?,
            Progress::Receive => opening.receive(&receive(client).await?),
            Progress::Open => return Ok(()),
        }
    }
}

async fn next<S: AsyncRead + Unpin>(client: &mut S, channel: &mut Channel<Acceptor>) -> Result<Incoming> {
    loop {
        match channel.read()? {
            Some(incoming) => return Ok(incoming),
            None => channel.receive(&receive(client).await?),
        }
    }
}

async fn receive<S: AsyncRead + Unpin>(client: &mut S) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(0x4000);
    if client.read_buf(&mut bytes).await? == 0 {
        return Err(Error::Closed("the client closed the connection".to_owned()));
    }
    Ok(bytes)
}

async fn send<S: AsyncWrite + Unpin>(client: &mut S, bytes: &[u8]) -> Result<()> {
    client.write_all(bytes).await?;
    Ok(client.flush().await?)
}

/// The last bytes for a client.
async fn refuse<S: AsyncWrite + Unpin>(client: &mut S, bytes: &[u8]) -> Result<()> {
    let last = async {
        send(client, bytes).await?;
        Ok(client.shutdown().await?)
    };
    within(Some(Duration::from_secs(5)), last).await
}

async fn within<T>(limit: Option<Duration>, work: impl Future<Output = Result<T>>) -> Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, work).await.map_err(|_| Error::Timeout)?,
        None => work.await,
    }
}

fn unexpected(incoming: &dyn fmt::Debug) -> Error {
    Error::Protocol(format!("unexpected in a session: {incoming:?}"))
}
