//! The bind exchange: bind and bind_ack, then the legs of the authentication (alter_context and
//! alter_context_resp, or auth3) ([C706] 12.4, [MS-RPCE] 3.3.1.5.2 and 3.3.1.5.3).

use ironmsrpc_core::{Decode as _, ReadCursor, encode_vec};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{
    AuthLevel, AuthType, AuthVerifier, Bind, BindAck, ContextElement, ContextResult, NDR20, NDR64, Pdu, PduBody,
    PfcFlags, SyntaxId,
};

use crate::association::{Association, PresentationContext, Security};
use crate::config::BindConfig;
use crate::security::SecurityProvider;
use crate::{ConnectorError, ConnectorResult};

/// Call ID of the bind exchange; calls start after it.
const BIND_CALL_ID: u32 = 1;

/// What the driver does next.
#[derive(Debug)]
pub enum BindStep {
    /// Send this PDU and pass the server's answer to [`Binder::step`].
    Send(Vec<u8>),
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
    AwaitingAlterContextResponse,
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
    sign_header: bool,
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
        if config.interfaces.is_empty() {
            return Err(ConnectorError::config("no interface to bind"));
        }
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
        let offers = offers(&config)?;
        Ok(Self {
            config,
            security,
            level,
            state: State::Initial,
            offers,
            ack: None,
            sign_header: false,
        })
    }

    /// `true` when the next step may block (Kerberos talking to the KDC).
    pub fn is_authenticated(&self) -> bool {
        self.security.is_some()
    }

    /// The bind PDU.
    pub fn start(&mut self) -> ConnectorResult<Vec<u8>> {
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
        let mut pdu = Pdu::new(BIND_CALL_ID, PduBody::Bind(bind));
        if let Some(security) = &mut self.security {
            let output = security.step(None)?;
            pdu.auth = Some(verifier(security.as_ref(), self.level, output.token));
            if self.config.header_signing {
                pdu.flags |= PfcFlags::SUPPORT_HEADER_SIGN;
            }
        }
        self.state = State::AwaitingBindAck;
        Ok(encode_vec(&pdu)?)
    }

    /// Processes the server's answer to the last PDU sent.
    pub fn step(&mut self, input: &[u8]) -> ConnectorResult<BindStep> {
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
                self.sign_header = self.security.is_some()
                    && self.config.header_signing
                    && pdu.flags.contains(PfcFlags::SUPPORT_HEADER_SIGN);
                self.ack = Some(ack);
                self.continue_authentication(pdu.auth)
            }
            (State::AwaitingBindAck, PduBody::BindNak(nak)) => {
                self.state = State::Done;
                Err(ConnectorError::BindNak(nak.reject_reason))
            }
            (State::AwaitingAlterContextResponse, PduBody::AlterContextResponse(_)) => {
                self.continue_authentication(pdu.auth)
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
    fn continue_authentication(&mut self, auth: Option<AuthVerifier>) -> ConnectorResult<BindStep> {
        let Some(security) = &mut self.security else {
            return self.finish(None);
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
            // The context is established when the server has nothing more to say.
            return if self.state == State::AwaitingAlterContextResponse {
                self.finish(None)
            } else {
                Err(ConnectorError::protocol("the bind_ack has no authentication token"))
            };
        }
        let output = security.step(Some(&server_token))?;
        if output.token.is_empty() {
            return if output.complete {
                self.finish(None)
            } else {
                Err(ConnectorError::protocol(
                    "the security provider needs more data but has nothing to send",
                ))
            };
        }
        let auth = verifier(security.as_ref(), self.level, output.token);
        let mut flags = PfcFlags::SINGLE_FRAG;
        if self.sign_header {
            flags |= PfcFlags::SUPPORT_HEADER_SIGN;
        }
        if output.complete && security.auth_type() == AuthType::WINNT {
            // Three-leg NTLM ends with auth3, which the server does not answer.
            let pdu = Pdu::new(BIND_CALL_ID, PduBody::Auth3).with_flags(flags).with_auth(auth);
            return self.finish(Some(encode_vec(&pdu)?));
        }
        let contexts = self.accepted_contexts();
        let pdu = Pdu::new(
            BIND_CALL_ID,
            PduBody::AlterContext(Bind {
                max_xmit_frag: self.config.max_xmit_frag,
                max_recv_frag: self.config.max_recv_frag,
                assoc_group_id: self.ack.as_ref().map_or(0, |ack| ack.assoc_group_id),
                contexts,
            }),
        )
        .with_flags(flags)
        .with_auth(auth);
        self.state = State::AwaitingAlterContextResponse;
        Ok(BindStep::Send(encode_vec(&pdu)?))
    }

    /// The contexts the server accepted, for the alter_context legs of the authentication.
    fn accepted_contexts(&self) -> Vec<ContextElement> {
        let Some(ack) = &self.ack else { return Vec::new() };
        self.offers
            .iter()
            .zip(&ack.results)
            .filter(|(offer, result)| offer.syntax.is_some() && result.is_accepted())
            .map(|(offer, result)| ContextElement::new(offer.context_id, offer.interface, vec![result.transfer_syntax]))
            .collect()
    }

    fn finish(&mut self, auth3: Option<Vec<u8>>) -> ConnectorResult<BindStep> {
        let ack = self
            .ack
            .take()
            .ok_or(ConnectorError::InvalidState("the bind_ack has not been received"))?;
        let contexts = select_contexts(&self.offers, &ack.results)?;
        let security = match self.security.take() {
            Some(mut provider) => {
                let token_size = if self.level >= AuthLevel::PKT_INTEGRITY {
                    provider.token_size()?
                } else {
                    0
                };
                Some(Security {
                    provider,
                    level: self.level,
                    sign_header: self.sign_header,
                    token_size,
                })
            }
            None => None,
        };
        self.state = State::Done;
        let features = ack.bind_time_features().unwrap_or_default() & self.config.bind_time_features;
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
            u16::try_from(self.offers.len()).unwrap_or(u16::MAX),
        );
        Ok(BindStep::Done {
            auth3,
            association: Box::new(association),
        })
    }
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

/// One context per interface and transfer syntax, as Windows offers them, then the feature negotiation context.
fn offers(config: &BindConfig) -> ConnectorResult<Vec<Offer>> {
    let mut syntaxes = vec![NdrSyntax::Ndr20];
    if config.ndr64 {
        syntaxes.push(NdrSyntax::Ndr64);
    }
    let mut offers = Vec::new();
    for interface in &config.interfaces {
        for syntax in &syntaxes {
            offers.push((*interface, Some(*syntax)));
        }
    }
    if !config.bind_time_features.is_empty() {
        offers.push((config.interfaces[0], None));
    }
    offers
        .into_iter()
        .enumerate()
        .map(|(id, (interface, syntax))| {
            Ok(Offer {
                context_id: u16::try_from(id).map_err(|_| ConnectorError::config("too many presentation contexts"))?,
                interface,
                syntax,
            })
        })
        .collect()
}

/// The accepted context of each interface, NDR64 first.
fn select_contexts(offers: &[Offer], results: &[ContextResult]) -> ConnectorResult<Vec<PresentationContext>> {
    let mut contexts: Vec<PresentationContext> = Vec::new();
    for (offer, result) in offers.iter().zip(results) {
        let Some(syntax) = offer.syntax else { continue };
        if !result.is_accepted() {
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

/// Builds the contexts of an alter_context that adds `interfaces` to an association, from `first_id` on.
pub(crate) fn alter_offers(
    interfaces: &[SyntaxId],
    ndr64: bool,
    first_id: u16,
) -> ConnectorResult<Vec<ContextElement>> {
    let mut contexts = Vec::new();
    let mut id = first_id;
    for interface in interfaces {
        let syntaxes: &[SyntaxId] = if ndr64 { &[NDR20, NDR64] } else { &[NDR20] };
        for syntax in syntaxes {
            contexts.push(ContextElement::new(id, *interface, vec![*syntax]));
            id = id
                .checked_add(1)
                .ok_or_else(|| ConnectorError::config("too many presentation contexts"))?;
        }
    }
    Ok(contexts)
}

/// The accepted contexts of an alter_context_resp, NDR64 first.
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
