use core::fmt;

use subtle::ConstantTimeEq as _;

use crate::attribute::find;
use crate::response::Response;
use crate::{Attribute, AttributeKind, Code, Error, Packet, Result, Secret, authenticator, hidden, random};

/// What to do with a packet that has no `Message-Authenticator`. A wrong one is always refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MessageAuthenticator {
    /// Refuse it.
    #[default]
    Required,
    /// Accept it, for an old peer that never sends one. This gives up the protection against CVE-2024-3596 ("Blast-RADIUS"):
    /// without TLS, who can change the traffic on the way can turn a refused login into an accepted one, without knowing the
    /// shared secret. Packets with a `Proxy-State` that has no business there, which the known attack needs, are still refused.
    Optional,
}

/// What a client asks, readable: the shared secret hides nothing in it, and the attributes that belong to one packet only
/// (`Message-Authenticator`, `Proxy-State`, `User-Password`) are not in the list.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub code: Code,
    /// `User-Password`.
    pub password: Option<Secret>,
    pub attributes: Vec<Attribute>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("code", &self.code)
            .field("password", &self.password)
            .field("attributes", &self.attributes)
            .finish()
    }
}

impl Request {
    pub fn new(code: Code) -> Self {
        Self {
            code,
            password: None,
            attributes: Vec::new(),
        }
    }

    /// The value of the first attribute of this kind.
    pub fn get(&self, kind: AttributeKind) -> Option<&[u8]> {
        find(&self.attributes, kind)
    }

    /// The packet, with new random numbers. `Message-Authenticator` comes first, except in accounting, whose packets have
    /// none ([RFC 2869] section 5.19) and are protected by their authenticator.
    ///
    /// [RFC 2869]: https://www.rfc-editor.org/rfc/rfc2869
    pub fn seal(&self, identifier: u8, secret: &Secret) -> Result<Sealed> {
        if secret.is_empty() {
            return Err(Error::EmptySecret);
        }
        let mut packet = Packet {
            code: self.code,
            identifier,
            authenticator: [0; 16],
            attributes: self.attributes.clone(),
        };
        if self.code == Code::ACCOUNTING_REQUEST {
            packet.authenticator = authenticator::header(&packet, [0; 16], secret)?;
        } else {
            packet.authenticator = random()?;
            if let Some(password) = &self.password {
                let password = hidden::hide_password(password, secret, packet.authenticator)?;
                packet.attributes.push(password);
            }
            let own = packet.authenticator;
            authenticator::add_message_authenticator(&mut packet, own, secret)?;
        }
        Ok(Sealed {
            bytes: packet.encode()?,
            code: self.code,
            identifier,
            authenticator: packet.authenticator,
        })
    }
}

/// A request as it goes out, and what checks the answer.
#[derive(Debug, Clone)]
pub struct Sealed {
    bytes: Vec<u8>,
    code: Code,
    identifier: u8,
    authenticator: [u8; 16],
}

impl Sealed {
    /// The packet. A retransmission sends the same bytes again, so that the server knows it.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The answer in `bytes`. An error means that it is not the answer, whatever it says: keep waiting.
    pub fn open(&self, bytes: &[u8], secret: &Secret, policy: MessageAuthenticator) -> Result<Response> {
        let packet = Packet::decode(bytes)?;
        if packet.identifier != self.identifier {
            return Err(Error::WrongIdentifier {
                expected: self.identifier,
                found: packet.identifier,
            });
        }
        let belongs = match self.code {
            Code::ACCESS_REQUEST => packet.code.is_access_answer(),
            Code::ACCOUNTING_REQUEST => packet.code == Code::ACCOUNTING_RESPONSE,
            _ => matches!(packet.code, Code::ACCESS_ACCEPT | Code::ACCOUNTING_RESPONSE),
        };
        if !belongs {
            return Err(Error::UnexpectedCode { code: packet.code });
        }
        let expected = authenticator::header(&packet, self.authenticator, secret)?;
        if !bool::from(expected.ct_eq(&packet.authenticator)) {
            return Err(Error::WrongAuthenticator);
        }
        let is_accounting = packet.code == Code::ACCOUNTING_RESPONSE;
        // Accounting has none by the RFCs; servers that send one still disagree about the authenticator in it.
        let authenticators = [self.authenticator, [0; 16]];
        let authenticators = if is_accounting {
            &authenticators[..]
        } else {
            &authenticators[..1]
        };
        let is_there = authenticator::check_message_authenticator(&packet, authenticators, secret)?;
        if !is_there && !is_accounting && policy == MessageAuthenticator::Required {
            return Err(Error::MissingMessageAuthenticator);
        }
        // Our requests have none.
        if packet.attributes.iter().any(|a| a.kind() == AttributeKind::PROXY_STATE) {
            return Err(Error::UnexpectedProxyState);
        }
        let attributes = without(packet.attributes, &[AttributeKind::MESSAGE_AUTHENTICATOR]);
        let (attributes, protected) = hidden::show_all(attributes, secret, self.authenticator)?;
        Ok(Response {
            code: packet.code,
            attributes,
            protected,
        })
    }
}

/// A request that came in and was checked, and what the answer needs.
#[derive(Debug, Clone)]
pub struct Received {
    request: Request,
    identifier: u8,
    authenticator: [u8; 16],
    /// They go back with the answer, in order.
    proxy_states: Vec<Attribute>,
}

impl Received {
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// Checks a packet from a client. The request always has a `CHAP-Challenge` when it has a `CHAP-Password`.
    pub fn open(bytes: &[u8], secret: &Secret, policy: MessageAuthenticator) -> Result<Self> {
        if secret.is_empty() {
            return Err(Error::EmptySecret);
        }
        let mut packet = Packet::decode(bytes)?;
        let has = |kind| packet.attributes.iter().any(|a| a.kind() == kind);
        match packet.code {
            Code::ACCESS_REQUEST | Code::STATUS_SERVER => {
                let is_there = authenticator::check_message_authenticator(&packet, &[packet.authenticator], secret)?;
                let is_required = policy == MessageAuthenticator::Required
                    || packet.code == Code::STATUS_SERVER
                    || has(AttributeKind::EAP_MESSAGE)
                    || has(AttributeKind::PROXY_STATE);
                if !is_there && is_required {
                    return Err(Error::MissingMessageAuthenticator);
                }
            }
            Code::ACCOUNTING_REQUEST => {
                let expected = authenticator::header(&packet, [0; 16], secret)?;
                if !bool::from(expected.ct_eq(&packet.authenticator)) {
                    return Err(Error::WrongAuthenticator);
                }
                authenticator::check_message_authenticator(&packet, &[[0; 16], packet.authenticator], secret)?;
            }
            code => return Err(Error::UnexpectedCode { code }),
        }

        let mut passwords = packet
            .attributes
            .iter()
            .filter(|a| a.kind() == AttributeKind::USER_PASSWORD);
        let password = passwords
            .next()
            .map(|a| hidden::show_password(a.value(), secret, packet.authenticator))
            .transpose()?;
        if passwords.next().is_some() {
            return Err(Error::malformed("Access-Request", "two passwords"));
        }
        if has(AttributeKind::CHAP_PASSWORD) && !has(AttributeKind::CHAP_CHALLENGE) {
            let challenge = Attribute::new(AttributeKind::CHAP_CHALLENGE, packet.authenticator)?;
            packet.attributes.push(challenge);
        }
        let proxy_states = packet
            .attributes
            .iter()
            .filter(|a| a.kind() == AttributeKind::PROXY_STATE)
            .cloned()
            .collect();
        Ok(Self {
            request: Request {
                code: packet.code,
                password,
                attributes: without(
                    packet.attributes,
                    &[
                        AttributeKind::MESSAGE_AUTHENTICATOR,
                        AttributeKind::PROXY_STATE,
                        AttributeKind::USER_PASSWORD,
                    ],
                ),
            },
            identifier: packet.identifier,
            authenticator: packet.authenticator,
            proxy_states,
        })
    }

    /// The packet of the answer. It starts with `Message-Authenticator`, except in accounting.
    pub fn seal(&self, response: &Response, secret: &Secret) -> Result<Vec<u8>> {
        let mut packet = self.answer(response, secret)?;
        if response.code != Code::ACCOUNTING_RESPONSE || self.request.code == Code::STATUS_SERVER {
            authenticator::add_message_authenticator(&mut packet, self.authenticator, secret)?;
        }
        packet.authenticator = authenticator::header(&packet, self.authenticator, secret)?;
        packet.encode()
    }

    /// As an old server answers, without `Message-Authenticator`: for tests.
    pub fn seal_without_message_authenticator(&self, response: &Response, secret: &Secret) -> Result<Vec<u8>> {
        let mut packet = self.answer(response, secret)?;
        packet.authenticator = authenticator::header(&packet, self.authenticator, secret)?;
        packet.encode()
    }

    fn answer(&self, response: &Response, secret: &Secret) -> Result<Packet> {
        let mut attributes = response.attributes.clone();
        attributes.extend(hidden::hide_all(&response.protected, secret, self.authenticator)?);
        attributes.extend(self.proxy_states.iter().cloned());
        Ok(Packet {
            code: response.code,
            identifier: self.identifier,
            authenticator: self.authenticator,
            attributes,
        })
    }
}

fn without(attributes: Vec<Attribute>, kinds: &[AttributeKind]) -> Vec<Attribute> {
    attributes.into_iter().filter(|a| !kinds.contains(&a.kind())).collect()
}
