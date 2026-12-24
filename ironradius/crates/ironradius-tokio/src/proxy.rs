//! A proxy that ends the protection of its clients and makes a new one to the server.
//!
//! Each side has a shared secret of its own, and neither learns the other's. The proxy reads the password of a request, checks
//! the request with a [`Filter`], and sends a new one with its own random numbers. `Proxy-State` stays here, so nothing that a
//! client chooses gets into the place that the attack of CVE-2024-3596 needs. The keys in an answer are hidden again with the
//! client's secret.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use ironradius_core::{Attribute, AttributeKind, Code, Method, Request, Response, method, text};
use tokio::time::{Duration, Instant};

use crate::listener::{Handler, Peer};
use crate::{Client, Error};

/// Logins that wait for the user's answer.
const MAX_LOGINS: usize = 10_000;
const LOGIN_TIME: Duration = Duration::from_secs(600);

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    /// Refuse the login, with this message for the user. Accounting has no refusal: it is dropped.
    Reject(Option<String>),
    /// No answer.
    Drop,
}

/// Sees everything that goes through a [`Proxy`], and may change it: also the password, which is readable here.
///
/// The name of the user counts in the hashes of MS-CHAPv2, and the password in those of CHAP and MS-CHAPv2: a request that
/// uses one of them cannot get another.
pub trait Filter: Send + Sync + 'static {
    fn request(&self, _peer: &Peer, _request: &mut Request) -> Verdict {
        Verdict::Forward
    }

    /// `request` is as it was sent on.
    fn response(&self, _peer: &Peer, _request: &Request, _response: &mut Response) {}
}

/// Forwards everything as it is.
impl Filter for () {}

/// A [`Filter`] with rules. The default forwards everything.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Only these users, in any case, written as they log in.
    pub users: Option<Vec<String>>,
    /// Only these ways to log in. [`Method::None`] and [`Method::Password`] are what answers a challenge.
    pub methods: Option<Vec<Method>>,
    /// Drop accounting.
    pub refuse_accounting: bool,
    /// What the server does not get to see.
    pub remove_from_requests: Vec<AttributeKind>,
    /// What the client does not get to see.
    pub remove_from_responses: Vec<AttributeKind>,
}

impl Filter for Policy {
    fn request(&self, _: &Peer, request: &mut Request) -> Verdict {
        if request.code == Code::ACCOUNTING_REQUEST && self.refuse_accounting {
            return Verdict::Drop;
        }
        if request.code == Code::ACCESS_REQUEST {
            let user = text(&request.attributes, AttributeKind::USER_NAME).unwrap_or_default();
            let is_user = |users: &Vec<String>| users.iter().any(|known| known.to_lowercase() == user.to_lowercase());
            let is_allowed = self.users.as_ref().is_none_or(is_user)
                && self
                    .methods
                    .as_ref()
                    .is_none_or(|methods| methods.contains(&method(request)));
            if !is_allowed {
                return Verdict::Reject(None);
            }
        }
        request
            .attributes
            .retain(|a| !self.remove_from_requests.contains(&a.kind()));
        Verdict::Forward
    }

    fn response(&self, _: &Peer, _: &Request, response: &mut Response) {
        response
            .attributes
            .retain(|a| !self.remove_from_responses.contains(&a.kind()));
    }
}

/// The [`Handler`] of a proxy, for a [`Listener`](crate::Listener).
pub struct Proxy<F = ()> {
    client: Client,
    filter: F,
    logins: Mutex<Logins>,
}

/// Which server asked: only that one knows the `State`.
#[derive(Default)]
struct Logins {
    servers: HashMap<Vec<u8>, usize>,
    order: VecDeque<(Instant, Vec<u8>)>,
}

impl<F: Filter> Proxy<F> {
    /// `client` is the way to the servers.
    pub fn new(client: Client, filter: F) -> Self {
        Self {
            client,
            filter,
            logins: Mutex::default(),
        }
    }

    fn server_of(&self, request: &Request) -> Option<usize> {
        let logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        logins.servers.get(request.get(AttributeKind::STATE)?).copied()
    }

    fn remember(&self, state: &[u8], server: usize) {
        let mut logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some((time, _)) = logins.order.front() {
            if time.elapsed() < LOGIN_TIME && logins.order.len() < MAX_LOGINS {
                break;
            }
            if let Some((_, state)) = logins.order.pop_front() {
                logins.servers.remove(&state);
            }
        }
        if logins.servers.insert(state.to_vec(), server).is_none() {
            logins.order.push_back((Instant::now(), state.to_vec()));
        }
    }
}

impl<F: Filter> Handler for Proxy<F> {
    async fn handle(&self, peer: &Peer, mut request: Request) -> Option<Response> {
        let user = text(&request.attributes, AttributeKind::USER_NAME).unwrap_or_default();
        match self.filter.request(peer, &mut request) {
            Verdict::Forward => {}
            Verdict::Reject(message) if request.code == Code::ACCESS_REQUEST => {
                tracing::info!(peer = peer.name, user, "RADIUS login refused by the proxy");
                let mut response = Response::new(Code::ACCESS_REJECT);
                for part in message.unwrap_or_default().as_bytes().chunks(253) {
                    response
                        .attributes
                        .extend(Attribute::new(AttributeKind::REPLY_MESSAGE, part).ok());
                }
                return Some(response);
            }
            _ => {
                tracing::info!(peer = peer.name, user, code = %request.code, "RADIUS request dropped by the proxy");
                return None;
            }
        }
        let (server, mut response) = match self.client.forward(&request, self.server_of(&request)).await {
            Ok(answer) => answer,
            Err(error) => {
                if !matches!(error, Error::NoAnswer { .. }) {
                    tracing::warn!(peer = peer.name, %error, "RADIUS request that cannot be sent on");
                }
                return None;
            }
        };
        tracing::info!(peer = peer.name, user, answer = %response.code, "RADIUS request forwarded");
        self.filter.response(peer, &request, &mut response);
        if let (Code::ACCESS_CHALLENGE, Some(state)) = (response.code, response.state()) {
            self.remember(state, server);
        }
        Some(response)
    }
}
