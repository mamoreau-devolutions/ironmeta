use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ironradius_core::{
    AccountingStatus, Attribute, AttributeKind, Code, Credential, MAX_PACKET_LEN, Request, Response, Retransmitter,
    Sealed, random, u32_value,
};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Duration, Instant, sleep, sleep_until, timeout, timeout_at};

use crate::config::{ClientConfig, Server, Transport};
use crate::stream::{Stream, read_packet};
use crate::{Error, Result, tls};

/// Connections kept for the next request, for each server.
const MAX_IDLE: usize = 8;
/// Servers close idle connections, after some minutes.
const MAX_IDLE_TIME: Duration = Duration::from_secs(60);

/// A RADIUS client, for any number of requests at the same time. Clones share the connections and what is known about the
/// servers.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    config: ClientConfig,
    servers: Vec<State>,
}

#[derive(Default)]
struct State {
    tls: Option<Arc<rustls::ClientConfig>>,
    /// Since when it does not answer.
    dead_since: Mutex<Option<Instant>>,
    idle: Mutex<Vec<Idle>>,
}

struct Idle {
    stream: Box<dyn Stream>,
    port: u16,
    since: Instant,
}

/// What a server said to a login.
#[derive(Debug)]
pub enum Outcome {
    Accepted(Response),
    Rejected(Response),
    /// It wants more, such as a one-time code: see [`Client::answer`].
    Challenged(Challenge),
}

/// The question of a server, in the middle of a login.
#[derive(Debug)]
pub struct Challenge {
    response: Response,
    user: String,
    attributes: Vec<Attribute>,
    /// Only the server that asked knows its `State`.
    server: usize,
}

impl Challenge {
    /// What the server said: its `Reply-Message` is for the user.
    pub fn response(&self) -> &Response {
        &self.response
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Client {
    pub fn new(config: ClientConfig) -> Result<Self> {
        if config.servers.is_empty() {
            return Err(Error::NoServer);
        }
        let mut servers = Vec::new();
        for server in &config.servers {
            if server.secret.is_empty() {
                return Err(ironradius_core::Error::EmptySecret.into());
            }
            let tls = match &server.transport {
                Transport::Tls(options) => Some(tls::client_config(options).map_err(Error::Tls)?),
                _ => None,
            };
            servers.push(State {
                tls,
                ..State::default()
            });
        }
        Ok(Self {
            inner: Arc::new(Inner { config, servers }),
        })
    }

    /// Asks whether the user may come in. `attributes` go with the request, such as `Calling-Station-Id` with the address of
    /// the user, or `Service-Type`.
    pub async fn authenticate(&self, user: &str, credential: &Credential, attributes: &[Attribute]) -> Result<Outcome> {
        self.log_in(user, credential, attributes.to_vec(), None, None).await
    }

    /// Goes on with a login: `credential` is what the user answered, as a rule a [`Credential::Password`] with a code. The
    /// server may ask again.
    pub async fn answer(&self, challenge: &Challenge, credential: &Credential) -> Result<Outcome> {
        self.log_in(
            &challenge.user,
            credential,
            challenge.attributes.clone(),
            challenge.response.state(),
            Some(challenge.server),
        )
        .await
    }

    async fn log_in(
        &self,
        user: &str,
        credential: &Credential,
        attributes: Vec<Attribute>,
        state: Option<&[u8]>,
        server: Option<usize>,
    ) -> Result<Outcome> {
        let prepared = credential.prepare(user)?;
        let mut request = Request::new(Code::ACCESS_REQUEST);
        request.password = prepared.password;
        request.attributes.push(Attribute::new(AttributeKind::USER_NAME, user)?);
        self.add_nas(&mut request, &attributes)?;
        request.attributes.extend(prepared.attributes);
        request.attributes.extend(attributes.iter().cloned());
        if let Some(state) = state {
            request.attributes.push(Attribute::new(AttributeKind::STATE, state)?);
        }
        let (server, response) = self.forward(&request, server).await?;
        Ok(match response.code {
            Code::ACCESS_ACCEPT => {
                prepared.check.check(&response)?;
                Outcome::Accepted(response)
            }
            Code::ACCESS_CHALLENGE => Outcome::Challenged(Challenge {
                response,
                user: user.to_owned(),
                attributes,
                server,
            }),
            _ => Outcome::Rejected(response),
        })
    }

    /// Tells the server about a session ([RFC 2866]); `session` is the same for its start and its end. `attributes` say more,
    /// such as `User-Name` and `Acct-Session-Time`.
    ///
    /// [RFC 2866]: https://www.rfc-editor.org/rfc/rfc2866
    pub async fn account(&self, status: AccountingStatus, session: &str, attributes: &[Attribute]) -> Result<()> {
        let mut request = Request::new(Code::ACCOUNTING_REQUEST);
        request.attributes = vec![
            Attribute::u32(AttributeKind::ACCT_STATUS_TYPE, status as u32),
            Attribute::new(AttributeKind::ACCT_SESSION_ID, session)?,
        ];
        self.add_nas(&mut request, attributes)?;
        request.attributes.extend(attributes.iter().cloned());
        self.forward(&request, None).await.map(drop)
    }

    /// Whether the server of this number is there and knows the secret, with `Status-Server` ([RFC 5997]). Not every server
    /// answers it.
    ///
    /// [RFC 5997]: https://www.rfc-editor.org/rfc/rfc5997
    pub async fn status(&self, server: usize) -> Result<Response> {
        let mut request = Request::new(Code::STATUS_SERVER);
        self.add_nas(&mut request, &[])?;
        self.forward(&request, Some(server)).await.map(|(_, response)| response)
    }

    /// One of the two has to be there, by RFC 2865.
    fn add_nas(&self, request: &mut Request, given: &[Attribute]) -> Result<()> {
        let config = &self.inner.config;
        let is_given = |kind| given.iter().any(|a: &Attribute| a.kind() == kind);
        if let (Some(name), false) = (&config.nas_identifier, is_given(AttributeKind::NAS_IDENTIFIER)) {
            request
                .attributes
                .push(Attribute::new(AttributeKind::NAS_IDENTIFIER, name.as_str())?);
        }
        if let Some(address) = config.nas_ip.map(Attribute::nas_ip).filter(|a| !is_given(a.kind())) {
            request.attributes.push(address);
        }
        Ok(())
    }

    /// Sends the request as it is, with the `server` of this number or else with the first that answers, and gives that
    /// server's number and its answer.
    pub async fn forward(&self, request: &Request, server: Option<usize>) -> Result<(usize, Response)> {
        let config = &self.inner.config;
        let order = match server {
            Some(server) if server < config.servers.len() => vec![server],
            Some(_) => return Err(Error::NoServer),
            None => self.order(),
        };
        let start = Instant::now();
        let mut attempts = Vec::new();
        for index in order {
            let server = &config.servers[index];
            let mut request = request.clone();
            if request.code == Code::ACCOUNTING_REQUEST && start.elapsed().as_secs() > 0 {
                add_delay(&mut request, start.elapsed());
            }
            match self.exchange(index, &request).await? {
                Ok(response) => {
                    *lock(&self.inner.servers[index].dead_since) = None;
                    return Ok((index, response));
                }
                Err(reason) => {
                    tracing::warn!(server = server.host, reason, "RADIUS server without an answer");
                    *lock(&self.inner.servers[index].dead_since) = Some(Instant::now());
                    attempts.push((server.host.clone(), reason));
                }
            }
        }
        Err(Error::NoAnswer { attempts })
    }

    /// Those that did not answer lately come last.
    fn order(&self) -> Vec<usize> {
        let is_dead = |index: &usize| {
            lock(&self.inner.servers[*index].dead_since)
                .is_some_and(|since| since.elapsed() < self.inner.config.dead_time)
        };
        let (dead, mut order): (Vec<_>, Vec<_>) = (0..self.inner.servers.len()).partition(is_dead);
        order.extend(dead);
        order
    }

    /// The inner error is why there is no answer.
    async fn exchange(&self, index: usize, request: &Request) -> Result<core::result::Result<Response, String>> {
        let server = &self.inner.config.servers[index];
        let port = if request.code == Code::ACCOUNTING_REQUEST {
            server.accounting_port
        } else {
            server.port
        };
        // What cannot be sent is an error of the caller's, not of the server.
        let [identifier] = random()?;
        let sealed = request.seal(identifier, &server.secret)?;
        let deadline = Instant::now() + self.inner.config.retry.max_duration;
        if !matches!(server.transport, Transport::Udp) {
            let answer = timeout_at(deadline, self.exchange_stream(index, port, &sealed)).await;
            return Ok(answer.unwrap_or_else(|_| Err("no answer in time".to_owned())));
        }
        let addresses = match timeout_at(deadline, resolve(&server.host, port)).await {
            Ok(Ok(addresses)) => addresses,
            Ok(Err(e)) => return Ok(Err(e.to_string())),
            Err(_) => return Ok(Err("its name was not resolved in time".to_owned())),
        };
        let mut reason = "its name has no address".to_owned();
        for address in addresses {
            match self.exchange_udp(server, address, &sealed).await {
                Ok(response) => return Ok(Ok(response)),
                Err(e) => reason = e,
            }
        }
        Ok(Err(reason))
    }

    /// With a socket of its own, whose port nobody can know beforehand, and that takes only what comes from the server's
    /// address.
    async fn exchange_udp(
        &self,
        server: &Server,
        address: SocketAddr,
        sealed: &Sealed,
    ) -> core::result::Result<Response, String> {
        let retry = self.inner.config.retry;
        let deadline = Instant::now() + retry.max_duration;
        let local: SocketAddr = if address.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
        socket.connect(address).await.map_err(|e| e.to_string())?;
        let mut retransmitter = Retransmitter::new(retry);
        let mut next = Some(Instant::now());
        let mut reason = None;
        let mut buffer = vec![0; MAX_PACKET_LEN];
        loop {
            if next.is_some_and(|next| next <= Instant::now()) {
                if let Err(e) = socket.send(sealed.bytes()).await {
                    reason = Some(e.to_string());
                }
                let [spread] = random().map_err(|e| e.to_string())?;
                next = retransmitter.next_wait(spread).map(|wait| Instant::now() + wait);
            }
            let until = next.map_or(deadline, |next| next.min(deadline));
            tokio::select! {
                received = socket.recv(&mut buffer) => match received {
                    Ok(len) => match sealed.open(&buffer[..len], &server.secret, server.message_authenticator) {
                        Ok(response) => return Ok(response),
                        // Not from the server, or not for this request: the real answer may still come.
                        Err(e) => {
                            tracing::debug!(server = server.host, error = %e, "RADIUS packet dropped");
                            reason = Some(format!("its answer was dropped: {e}"));
                        }
                    },
                    // The port is closed, or a packet was too long. Anybody can cause it, so it ends nothing.
                    Err(e) => {
                        reason.get_or_insert_with(|| e.to_string());
                        sleep(Duration::from_millis(10)).await;
                    }
                },
                () = sleep_until(until) => {
                    if until == deadline {
                        return Err(reason.unwrap_or_else(|| "no answer in time".to_owned()));
                    }
                }
            }
        }
    }

    async fn exchange_stream(
        &self,
        index: usize,
        port: u16,
        sealed: &Sealed,
    ) -> core::result::Result<Response, String> {
        // The server may have closed an idle connection: then a new one is worth a try.
        if let Some(stream) = self.take_idle(index, port) {
            match self.exchange_on(index, port, stream, sealed).await {
                Ok(response) => return Ok(response),
                Err(e) => tracing::debug!(error = e, "an idle RADIUS connection could not be used"),
            }
        }
        let connect = self.connect(index, port);
        let stream = match timeout(self.inner.config.connect_timeout, connect).await {
            Ok(stream) => stream.map_err(|e| e.to_string())?,
            Err(_) => return Err("no connection in time".to_owned()),
        };
        self.exchange_on(index, port, stream, sealed).await
    }

    /// The connection carries one request at a time, and is only used again after an answer.
    async fn exchange_on(
        &self,
        index: usize,
        port: u16,
        mut stream: Box<dyn Stream>,
        sealed: &Sealed,
    ) -> core::result::Result<Response, String> {
        let server = &self.inner.config.servers[index];
        stream.write_all(sealed.bytes()).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let packet = read_packet(&mut stream)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("it closed the connection")?;
        let response = sealed
            .open(&packet, &server.secret, server.message_authenticator)
            .map_err(|e| format!("its answer was dropped: {e}"))?;
        let mut idle = lock(&self.inner.servers[index].idle);
        if idle.len() < MAX_IDLE {
            idle.push(Idle {
                stream,
                port,
                since: Instant::now(),
            });
        }
        Ok(response)
    }

    fn take_idle(&self, index: usize, port: u16) -> Option<Box<dyn Stream>> {
        let mut idle = lock(&self.inner.servers[index].idle);
        idle.retain(|idle| idle.since.elapsed() < MAX_IDLE_TIME);
        let position = idle.iter().rposition(|idle| idle.port == port)?;
        Some(idle.swap_remove(position).stream)
    }

    async fn connect(&self, index: usize, port: u16) -> io::Result<Box<dyn Stream>> {
        let server = &self.inner.config.servers[index];
        let tcp = TcpStream::connect((bare(&server.host), port)).await?;
        tcp.set_nodelay(true)?;
        let (Transport::Tls(options), Some(config)) = (&server.transport, &self.inner.servers[index].tls) else {
            return Ok(Box::new(tcp));
        };
        let name = options
            .server_name
            .as_deref()
            .unwrap_or_else(|| bare(&server.host))
            .to_owned();
        let name = ServerName::try_from(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
        Ok(Box::new(connector.connect(name, tcp).await?))
    }
}

/// An IPv6 address without its brackets.
fn bare(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok(tokio::net::lookup_host((bare(host), port)).await?.collect())
}

/// `Acct-Delay-Time`: how long the event is over.
fn add_delay(request: &mut Request, elapsed: Duration) {
    let kind = AttributeKind::ACCT_DELAY_TIME;
    let before = u32_value(&request.attributes, kind).unwrap_or_default();
    let elapsed = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
    request.attributes.retain(|a| a.kind() != kind);
    request
        .attributes
        .push(Attribute::u32(kind, before.saturating_add(elapsed)));
}
