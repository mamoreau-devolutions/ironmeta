//! The bind exchange: bind and bind_ack, the legs of the authentication (alter_context and
//! alter_context_resp, or auth3), then one alter_context per additional interface (\[C706\] 12.4,
//! [MS-RPCE] 3.3.1.5.2, 3.3.1.5.3 and 3.3.1.5.6).
//!
//! The context elements of a bind or alter_context are the transfer syntaxes proposed for one interface: Windows
//! accepts at most one of them ([MS-RPCE] 3.3.1.5.6) and rejects the contexts of a second interface. So the bind
//! offers the first interface (in NDR20 and NDR64, with bind time feature negotiation), and each other interface
//! gets an alter_context of its own.

use std::collections::VecDeque;

use ironmsrpc_core::{Decode as _, ReadCursor, encode_vec};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{
    AuthLevel, AuthType, AuthVerifier, Bind, BindAck, ContextElement, ContextResult, NDR20, NDR64, Pdu, PduBody,
    PfcFlags, SyntaxId,
};

use crate::association::{Association, PresentationContext, Security};
use crate::config::BindConfig;
use crate::security::{AsyncNetworkClient, SecurityProvider, SecurityToken};
use crate::{ConnectorError, ConnectorResult};

/// Call ID of the bind exchange; calls start after it.
const BIND_CALL_ID: u32 = 1;

/// What the driver does next.
#[derive(Debug)]
pub enum BindStep {
    /// Send these PDUs in order, then pass the server's answer to [`Binder::step`]. Only the last one is
    /// answered (an auth3 may precede it).
    Send(Vec<Vec<u8>>),
    /// The association is ready. Send `auth3` first when there is one: the server does not answer it.
    Done {
        auth3: Option<Vec<u8>>,
        association: Box<Association>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    AwaitingBindAck,
    /// A leg of the authentication was sent in an alter_context.
    AwaitingAuthentication,
    /// An alter_context that adds an interface was sent.
    AwaitingInterface,
    Done,
}

/// A presentation context offered in the bind.
#[derive(Debug, Clone, Copy)]
struct Offer {
    context_id: u16,
    interface: SyntaxId,
    /// `None` for the bind time feature negotiation context.
    syntax: Option<NdrSyntax>,
}

/// The client side of the bind exchange.
#[derive(Debug)]
pub struct Binder {
    config: BindConfig,
    security: Option<Box<dyn SecurityProvider>>,
    level: AuthLevel,
    state: State,
    offers: Vec<Offer>,
    ack: Option<BindAck>,
    /// The security provider's side is complete.
    authenticated: bool,
    sign_header: bool,
    /// The contexts accepted so far.
    contexts: Vec<PresentationContext>,
    /// Interfaces still to add with alter_context.
    remaining: VecDeque<SyntaxId>,
    /// The contexts of the alter_context in flight.
    altering: Vec<ContextElement>,
    next_context_id: u16,
}

impl Binder {
    /// A bind without authentication.
    pub fn new(config: BindConfig) -> ConnectorResult<Self> {
        Self::build(config, None)
    }

    /// An authenticated bind.
    pub fn with_security(config: BindConfig, security: Box<dyn SecurityProvider>) -> ConnectorResult<Self> {
        Self::build(config, Some(security))
    }

    fn build(config: BindConfig, security: Option<Box<dyn SecurityProvider>>) -> ConnectorResult<Self> {
        let Some((&first, others)) = config.interfaces.split_first() else {
            return Err(ConnectorError::config("no interface to bind"));
        };
        let level = if security.is_some() {
            config.effective_auth_level()
        } else {
            AuthLevel::NONE
        };
        if security.is_some() && level < AuthLevel::CONNECT {
            return Err(ConnectorError::config(
                "an authenticated bind needs a level of CONNECT or more",
            ));
        }
        let offers = offers(&config, first);
        let remaining = others.iter().copied().collect();
        Ok(Self {
            next_context_id: u16::try_from(offers.len()).unwrap_or(u16::MAX),
            config,
            security,
            level,
            state: State::Initial,
            offers,
            ack: None,
            authenticated: false,
            sign_header: false,
            contexts: Vec::new(),
            remaining,
            altering: Vec::new(),
        })
    }

    /// `true` when the steps may block (Kerberos talking to the KDC).
    pub fn is_authenticated(&self) -> bool {
        self.security.is_some()
    }

    /// The bind PDU.
    ///
    /// Kerberos may talk to the KDC here, which blocks: [`Binder::start_async`] does not.
    pub fn start(&mut self) -> ConnectorResult<Vec<u8>> {
        crate::now(self.start_with(None)).unwrap_or_else(|| Err(not_ready()))
    }

    /// [`Binder::start`], with the security provider's network requests sent through `network`.
    pub async fn start_async(&mut self, network: &dyn AsyncNetworkClient) -> ConnectorResult<Vec<u8>> {
        self.start_with(Some(network)).await
    }

    async fn start_with(&mut self, network: Option<&dyn AsyncNetworkClient>) -> ConnectorResult<Vec<u8>> {
        if self.state != State::Initial {
            return Err(ConnectorError::InvalidState("the bind has already started"));
        }
        let contexts = self
            .offers
            .iter()
            .map(|offer| match offer.syntax {
                Some(syntax) => ContextElement::new(offer.context_id, offer.interface, vec![SyntaxId::from(syntax)]),
                None => ContextElement::bind_time_feature_negotiation(
                    offer.context_id,
                    offer.interface,
                    self.config.bind_time_features,
                ),
            })
            .collect();
        let bind = Bind {
            max_xmit_frag: self.config.max_xmit_frag,
            max_recv_frag: self.config.max_recv_frag,
            assoc_group_id: self.config.assoc_group_id,
            contexts,
        };
        // Several calls may be outstanding on the connection, as Windows clients announce: without the flag,
        // Windows answers a second outstanding request with nca_s_proto_error.
        let mut pdu =
            Pdu::new(BIND_CALL_ID, PduBody::Bind(bind)).with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::CONC_MPX);
        if let Some(security) = &mut self.security {
            let output = security_step(security.as_mut(), None, network).await?;
            pdu.auth = Some(verifier(security.as_ref(), self.level, output.token));
            if self.config.header_signing {
                pdu.flags |= PfcFlags::SUPPORT_HEADER_SIGN;
            }
        }
        self.state = State::AwaitingBindAck;
        Ok(encode_vec(&pdu)?)
    }

    /// Processes the server's answer to the last PDU sent.
    ///
    /// Kerberos may talk to the KDC here, which blocks: [`Binder::step_async`] does not.
    pub fn step(&mut self, input: &[u8]) -> ConnectorResult<BindStep> {
        crate::now(self.step_with(input, None)).unwrap_or_else(|| Err(not_ready()))
    }

    /// [`Binder::step`], with the security provider's network requests sent through `network`.
    pub async fn step_async(&mut self, input: &[u8], network: &dyn AsyncNetworkClient) -> ConnectorResult<BindStep> {
        self.step_with(input, Some(network)).await
    }

    async fn step_with(&mut self, input: &[u8], network: Option<&dyn AsyncNetworkClient>) -> ConnectorResult<BindStep> {
        let pdu = Pdu::decode(&mut ReadCursor::new(input))?;
        if pdu.call_id != BIND_CALL_ID {
            return Err(ConnectorError::protocol(format!(
                "unexpected call ID {} in the bind",
                pdu.call_id
            )));
        }
        match (self.state, pdu.body) {
            (State::AwaitingBindAck, PduBody::BindAck(ack)) => {
                if ack.results.len() != self.offers.len() {
                    return Err(ConnectorError::protocol(format!(
                        "{} results for {} presentation contexts",
                        ack.results.len(),
                        self.offers.len()
                    )));
                }
                self.contexts = select_contexts(&self.offers, &ack.results)?;
                self.sign_header = self.security.is_some()
                    && self.config.header_signing
                    && pdu.flags.contains(PfcFlags::SUPPORT_HEADER_SIGN);
                self.ack = Some(ack);
                self.continue_authentication(pdu.auth, network).await
            }
            (State::AwaitingBindAck, PduBody::BindNak(nak)) => {
                self.state = State::Done;
                Err(ConnectorError::BindNak(nak.reject_reason))
            }
            (State::AwaitingAuthentication, PduBody::AlterContextResponse(_)) => {
                self.continue_authentication(pdu.auth, network).await
            }
            (State::AwaitingInterface, PduBody::AlterContextResponse(ack)) => {
                let offered = core::mem::take(&mut self.altering);
                match select_altered(&offered, &ack.results) {
                    Ok(added) => self.contexts.extend(added),
                    Err(ConnectorError::NoContextAccepted) => {
                        tracing::debug!(interface = ?offered.first().map(|c| c.abstract_syntax), "interface rejected");
                    }
                    Err(error) => return Err(error),
                }
                self.next_interface(None)
            }
            (_, PduBody::Fault(fault)) => {
                self.state = State::Done;
                Err(ConnectorError::Fault {
                    call_id: pdu.call_id,
                    status: fault.status,
                })
            }
            (State::Initial | State::Done, _) => Err(ConnectorError::InvalidState("no bind PDU is awaiting an answer")),
            (_, body) => Err(ConnectorError::protocol(format!(
                "unexpected {:?} PDU in the bind",
                body.packet_type()
            ))),
        }
    }

    /// Runs the next leg of the authentication with the server's token, if the context is not established.
    async fn continue_authentication(
        &mut self,
        auth: Option<AuthVerifier>,
        network: Option<&dyn AsyncNetworkClient>,
    ) -> ConnectorResult<BindStep> {
        let Some(security) = &mut self.security else {
            return self.next_interface(None);
        };
        let server_token = match auth {
            Some(auth) if auth.auth_type != security.auth_type() => {
                return Err(ConnectorError::protocol(
                    "the server answered with another security provider",
                ));
            }
            Some(auth) => auth.token,
            None => Vec::new(),
        };
        if server_token.is_empty() {
            // The context is established when the server has nothing more to say, and the provider nothing to check:
            // SPNEGO waits for the server's `mechListMIC`, without which someone may have changed the mechanisms.
            return if self.state == State::AwaitingAuthentication && self.authenticated {
                self.next_interface(None)
            } else if self.state == State::AwaitingAuthentication {
                Err(ConnectorError::protocol(
                    "the server ended the authentication before its end",
                ))
            } else {
                Err(ConnectorError::protocol("the bind_ack has no authentication token"))
            };
        }
        if self.authenticated {
            return Err(ConnectorError::protocol(
                "the server goes on with the authentication after its end",
            ));
        }
        let output = security_step(security.as_mut(), Some(&server_token), network).await?;
        self.authenticated = output.complete;
        if output.token.is_empty() {
            return if output.complete {
                self.next_interface(None)
            } else {
                Err(ConnectorError::protocol(
                    "the security provider needs more data but has nothing to send",
                ))
            };
        }
        let auth = verifier(security.as_ref(), self.level, output.token);
        if output.complete && security.auth_type() == AuthType::WINNT {
            // Three-leg NTLM ends with auth3, which the server does not answer.
            let pdu = Pdu::new(BIND_CALL_ID, PduBody::Auth3)
                .with_flags(self.auth_flags())
                .with_auth(auth);
            return self.next_interface(Some(encode_vec(&pdu)?));
        }
        let contexts = self
            .contexts
            .iter()
            .map(|c| ContextElement::new(c.context_id, c.interface, vec![SyntaxId::from(c.syntax)]))
            .collect();
        let pdu = Pdu::new(BIND_CALL_ID, PduBody::AlterContext(self.alter_body(contexts)))
            .with_flags(self.auth_flags())
            .with_auth(auth);
        self.state = State::AwaitingAuthentication;
        Ok(BindStep::Send(vec![encode_vec(&pdu)?]))
    }

    fn auth_flags(&self) -> PfcFlags {
        let mut flags = PfcFlags::SINGLE_FRAG;
        if self.sign_header {
            flags |= PfcFlags::SUPPORT_HEADER_SIGN;
        }
        flags
    }

    fn alter_body(&self, contexts: Vec<ContextElement>) -> Bind {
        Bind {
            max_xmit_frag: self.config.max_xmit_frag,
            max_recv_frag: self.config.max_recv_frag,
            assoc_group_id: self.ack.as_ref().map_or(0, |ack| ack.assoc_group_id),
            contexts,
        }
    }

    /// Sends the alter_context of the next interface (after the auth3, if there is one), or finishes.
    fn next_interface(&mut self, auth3: Option<Vec<u8>>) -> ConnectorResult<BindStep> {
        let Some(interface) = self.remaining.pop_front() else {
            return self.finish(auth3);
        };
        let offered = alter_offers(interface, self.config.ndr64, self.next_context_id)?;
        self.next_context_id = next_id(self.next_context_id, offered.len())?;
        let pdu = Pdu::new(BIND_CALL_ID, PduBody::AlterContext(self.alter_body(offered.clone())));
        self.altering = offered;
        self.state = State::AwaitingInterface;
        let mut pdus: Vec<Vec<u8>> = auth3.into_iter().collect();
        pdus.push(encode_vec(&pdu)?);
        Ok(BindStep::Send(pdus))
    }

    fn finish(&mut self, auth3: Option<Vec<u8>>) -> ConnectorResult<BindStep> {
        let ack = self
            .ack
            .take()
            .ok_or(ConnectorError::InvalidState("the bind_ack has not been received"))?;
        let security = match self.security.take() {
            Some(mut provider) => {
                let token_size = if self.level >= AuthLevel::PKT_INTEGRITY {
                    provider.token_size(self.level)?
                } else {
                    0
                };
                Some(Security {
                    provider,
                    level: self.level,
                    sign_header: self.sign_header,
                    offered_header_sign: self.config.header_signing,
                    verification_trailer: self.config.verification_trailer,
                    token_size,
                })
            }
            None => None,
        };
        self.state = State::Done;
        let features = ack.bind_time_features().unwrap_or_default() & self.config.bind_time_features;
        let contexts = core::mem::take(&mut self.contexts);
        tracing::debug!(
            assoc_group_id = ack.assoc_group_id,
            ?contexts,
            ?features,
            sign_header = self.sign_header,
            "bound"
        );
        let association = Association::new(
            contexts,
            &ack,
            self.config.max_xmit_frag,
            self.config.max_recv_frag,
            features,
            security,
            self.next_context_id,
        );
        Ok(BindStep::Done {
            auth3,
            association: Box::new(association),
        })
    }
}

/// A step of the security provider: blocking without a network client, asynchronous with one.
async fn security_step(
    security: &mut dyn SecurityProvider,
    server_token: Option<&[u8]>,
    network: Option<&dyn AsyncNetworkClient>,
) -> ConnectorResult<SecurityToken> {
    match network {
        Some(network) => security.step_async(server_token, network).await,
        None => security.step(server_token),
    }
}

fn not_ready() -> ConnectorError {
    ConnectorError::protocol("the security provider waits for the network: use the asynchronous bind")
}

fn verifier(security: &dyn SecurityProvider, level: AuthLevel, token: Vec<u8>) -> AuthVerifier {
    AuthVerifier {
        auth_type: security.auth_type(),
        auth_level: level,
        pad_length: 0,
        context_id: 0,
        token,
    }
}

fn next_id(id: u16, count: usize) -> ConnectorResult<u16> {
    u16::try_from(count)
        .ok()
        .and_then(|count| id.checked_add(count))
        .ok_or_else(|| ConnectorError::config("too many presentation contexts"))
}

/// The contexts of the bind: the first interface in each transfer syntax, as Windows offers them, then the
/// feature negotiation context.
fn offers(config: &BindConfig, interface: SyntaxId) -> Vec<Offer> {
    let mut syntaxes = vec![Some(NdrSyntax::Ndr20)];
    if config.ndr64 {
        syntaxes.push(Some(NdrSyntax::Ndr64));
    }
    if !config.bind_time_features.is_empty() {
        syntaxes.push(None);
    }
    syntaxes
        .into_iter()
        .zip(0u16..)
        .map(|(syntax, context_id)| Offer {
            context_id,
            interface,
            syntax,
        })
        .collect()
}

/// The accepted context of each interface, NDR64 first.
fn select_contexts(offers: &[Offer], results: &[ContextResult]) -> ConnectorResult<Vec<PresentationContext>> {
    let mut contexts: Vec<PresentationContext> = Vec::new();
    for (offer, result) in offers.iter().zip(results) {
        let Some(syntax) = offer.syntax else { continue };
        if !result.is_accepted() {
            tracing::debug!(
                context_id = offer.context_id,
                ?syntax,
                result = result.result.0,
                reason = result.reason,
                "presentation context rejected"
            );
            continue;
        }
        if result.transfer_syntax != SyntaxId::from(syntax) {
            return Err(ConnectorError::protocol(
                "the server accepted a transfer syntax that was not offered",
            ));
        }
        let context = PresentationContext {
            context_id: offer.context_id,
            interface: offer.interface,
            syntax,
        };
        match contexts.iter_mut().find(|c| c.interface == offer.interface) {
            Some(existing) if existing.syntax == NdrSyntax::Ndr20 && syntax == NdrSyntax::Ndr64 => *existing = context,
            Some(_) => {}
            None => contexts.push(context),
        }
    }
    if contexts.is_empty() {
        return Err(ConnectorError::NoContextAccepted);
    }
    Ok(contexts)
}

/// The contexts of an alter_context that adds `interface`, from `first_id` on.
pub(crate) fn alter_offers(interface: SyntaxId, ndr64: bool, first_id: u16) -> ConnectorResult<Vec<ContextElement>> {
    let syntaxes: &[SyntaxId] = if ndr64 { &[NDR20, NDR64] } else { &[NDR20] };
    let mut contexts = Vec::with_capacity(syntaxes.len());
    let mut id = first_id;
    for syntax in syntaxes {
        contexts.push(ContextElement::new(id, interface, vec![*syntax]));
        id = next_id(id, 1)?;
    }
    Ok(contexts)
}

/// The accepted context of an alter_context_resp, NDR64 first.
pub(crate) fn select_altered(
    offered: &[ContextElement],
    results: &[ContextResult],
) -> ConnectorResult<Vec<PresentationContext>> {
    if offered.len() != results.len() {
        return Err(ConnectorError::protocol(format!(
            "{} results for {} presentation contexts",
            results.len(),
            offered.len()
        )));
    }
    let offers: Vec<Offer> = offered
        .iter()
        .map(|c| Offer {
            context_id: c.context_id,
            interface: c.abstract_syntax,
            syntax: c.transfer_syntaxes.first().and_then(SyntaxId::ndr_syntax),
        })
        .collect();
    select_contexts(&offers, results)
}
