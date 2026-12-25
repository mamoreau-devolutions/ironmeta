//! Netlogon as the security provider of RPC ([MS-NRPC] 3.3), with AES and packet privacy only.

use core::fmt;

use ironmsrpc_connector::ProtectedPdu;
use ironmsrpc_core::EncodeResult;

use crate::secure_channel::{Cfb8, Key, hmac_sha256, random, same};

/// `NL_AUTH_SHA2_SIGNATURE`: its algorithms (HMAC-SHA256 and AES-128), padding and flags.
const ALGORITHMS: [u8; 8] = [0x13, 0, 0x1A, 0, 0xFF, 0xFF, 0, 0];
/// The flags of the names in `NL_AUTH_MESSAGE`.
const NETBIOS_DOMAIN: u32 = 1;
const NETBIOS_COMPUTER: u32 = 2;
const DNS_DOMAIN: u32 = 4;
const DNS_HOST: u32 = 8;
const UTF8_COMPUTER: u32 = 0x10;

/// The size of the signature, with the 24 reserved bytes that Windows sends.
pub(crate) const TOKEN_SIZE: usize = 56;

/// The signing and sealing of one connection. Its calls must run one at a time: each side has one sequence number, for what
/// it sends and what it receives, so that they only agree when requests and responses alternate.
pub struct NetlogonSecurity {
    key: Key,
    sealing_key: Key,
    is_client: bool,
    next: u64,
}

impl fmt::Debug for NetlogonSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetlogonSecurity")
            .field("is_client", &self.is_client)
            .finish_non_exhaustive()
    }
}

/// The parts of the token after its algorithms.
struct Parts<'a> {
    algorithms: &'a mut [u8; 8],
    sequence: &'a mut [u8; 8],
    checksum: &'a mut [u8; 8],
    confounder: &'a mut [u8; 8],
}

fn parts(token: &mut [u8]) -> Option<Parts<'_>> {
    let [algorithms, sequence, checksum, confounder, ..] = token.as_chunks_mut().0 else {
        return None;
    };
    Some(Parts {
        algorithms,
        sequence,
        checksum,
        confounder,
    })
}

impl NetlogonSecurity {
    /// `is_client`: whether this side opened the connection.
    pub fn new(session_key: Key, is_client: bool) -> Self {
        let sealing_key = Key::new(session_key.as_bytes().map(|byte| byte ^ 0xF0));
        Self {
            key: session_key,
            sealing_key,
            is_client,
            next: 0,
        }
    }

    /// Both halves in big-endian order, the low one first, and who sent it.
    fn sequence(number: u64, from_client: bool) -> [u8; 8] {
        let mut bytes = number.rotate_left(32).to_be_bytes();
        if from_client {
            bytes[4] |= 0x80;
        }
        bytes
    }

    fn checksum(&self, confounder: &[u8; 8], pdu: &ProtectedPdu<'_>) -> [u8; 8] {
        let (header, trailer): (&[u8], &[u8]) = if pdu.sign_header {
            (pdu.header, pdu.trailer)
        } else {
            (&[], &[])
        };
        let signature = hmac_sha256(
            self.key.as_bytes(),
            &[&ALGORITHMS, confounder, header, pdu.body, trailer],
        );
        signature.first_chunk().copied().unwrap_or_default()
    }

    /// Signs and seals in place.
    pub fn seal(&mut self, pdu: ProtectedPdu<'_>) -> EncodeResult<Result<(), &'static str>> {
        let confounder = random()?;
        Ok(self.seal_with(pdu, confounder))
    }

    pub(crate) fn seal_with(&mut self, pdu: ProtectedPdu<'_>, confounder: [u8; 8]) -> Result<(), &'static str> {
        if !pdu.seal {
            return Err("Netlogon without packet privacy");
        }
        let checksum = self.checksum(&confounder, &pdu);
        let sequence = Self::sequence(self.next, self.is_client);
        self.next = self.next.checked_add(1).ok_or("no sequence number is left")?;
        pdu.token.fill(0);
        let token = parts(pdu.token).ok_or("the token is too short")?;
        *token.algorithms = ALGORITHMS;
        *token.checksum = checksum;
        *token.sequence = sequence;
        Cfb8::twice(self.key.as_bytes(), checksum).encrypt(token.sequence);
        *token.confounder = confounder;
        let mut sealing = Cfb8::twice(self.sealing_key.as_bytes(), sequence);
        sealing.encrypt(token.confounder);
        sealing.encrypt(pdu.body);
        Ok(())
    }

    /// Unseals in place and verifies. After an error the connection is of no more use.
    pub fn unseal(&mut self, pdu: ProtectedPdu<'_>) -> Result<(), &'static str> {
        if !pdu.seal {
            return Err("Netlogon without packet privacy");
        }
        let token = parts(pdu.token).ok_or("the token is too short")?;
        // The flags are not looked at, and are part of the checksum as zeros.
        if token.algorithms.split_at(6).0 != ALGORITHMS.split_at(6).0 {
            return Err("another algorithm than HMAC-SHA256 and AES");
        }
        Cfb8::twice(self.key.as_bytes(), *token.checksum).decrypt(token.sequence);
        let sequence = Self::sequence(self.next, !self.is_client);
        if !same(token.sequence, &sequence) {
            return Err("a message out of sequence");
        }
        self.next = self.next.checked_add(1).ok_or("no sequence number is left")?;
        let mut sealing = Cfb8::twice(self.sealing_key.as_bytes(), sequence);
        sealing.decrypt(token.confounder);
        let (confounder, checksum) = (*token.confounder, *token.checksum);
        sealing.decrypt(pdu.body);
        if same(&self.checksum(&confounder, &pdu), &checksum) {
            Ok(())
        } else {
            Err("a message with another checksum")
        }
    }
}

/// The first token of the client (3.3.4.1.1). `None` for names that it cannot have.
#[cfg(feature = "tokio")]
pub(crate) fn negotiate_message(domain: &str, dns_domain: Option<&str>, computer: &str) -> Option<Vec<u8>> {
    let is_name = |name: &str| (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic());
    if !is_name(domain) || !is_name(computer) {
        return None;
    }
    let dns = if dns_domain.is_some() { DNS_DOMAIN } else { 0 };
    let mut token = vec![0; 4];
    token.extend((NETBIOS_DOMAIN | NETBIOS_COMPUTER | UTF8_COMPUTER | dns).to_le_bytes());
    for name in [domain, computer] {
        token.extend(name.as_bytes());
        token.push(0);
    }
    for name in dns_domain.into_iter().chain([computer]) {
        for label in name.split('.') {
            token.push(
                u8::try_from(label.len())
                    .ok()
                    .filter(|length| (1..64).contains(length))?,
            );
            token.extend(label.as_bytes());
        }
        token.push(0);
    }
    Some(token)
}

/// The computer that a first token names, in capitals. `None` for a token that must be refused (3.3.4.1.2).
#[cfg_attr(not(feature = "server"), expect(dead_code, reason = "only a server reads it"))]
pub(crate) fn read_negotiate_message(token: &[u8]) -> Option<String> {
    let (kind, rest) = token.split_first_chunk::<4>()?;
    let (flags, mut names) = rest.split_first_chunk::<4>()?;
    let flags = u32::from_le_bytes(*flags);
    if *kind != [0; 4] || flags & (NETBIOS_DOMAIN | DNS_DOMAIN) == 0 {
        return None;
    }
    let mut computer = None;
    for flag in [NETBIOS_DOMAIN, NETBIOS_COMPUTER, DNS_DOMAIN, DNS_HOST, UTF8_COMPUTER] {
        if flags & flag == 0 {
            continue;
        }
        let end = names.iter().position(|&byte| byte == 0)?;
        let (name, rest) = names.split_at(end);
        names = rest.split_first()?.1;
        match flag {
            NETBIOS_COMPUTER => computer = Some(name),
            // One label.
            UTF8_COMPUTER if computer.is_none() => computer = Some(name.split_first()?.1),
            _ => {}
        }
    }
    let computer = core::str::from_utf8(computer.filter(|name| !name.is_empty())?).ok()?;
    Some(computer.to_ascii_uppercase())
}

/// The answer of the server.
pub(crate) const ANSWER: [u8; 12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[cfg(feature = "tokio")]
mod client {
    use ironmsrpc_connector::{ConnectorError, ConnectorResult, ProtectedPdu, SecurityProvider, SecurityToken};
    use ironmsrpc_pdu::{AuthLevel, AuthType};

    use super::{ANSWER, NetlogonSecurity, TOKEN_SIZE};

    /// The client's side of a bind with Netlogon.
    #[derive(Debug)]
    pub(crate) struct Provider {
        pub(crate) security: NetlogonSecurity,
        pub(crate) message: Vec<u8>,
    }

    fn protocol(reason: &str) -> ConnectorError {
        ConnectorError::Protocol(reason.to_owned())
    }

    impl SecurityProvider for Provider {
        fn auth_type(&self) -> AuthType {
            AuthType::NETLOGON
        }

        fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken> {
            let Some(answer) = server_token else {
                return Ok(SecurityToken {
                    token: self.message.clone(),
                    complete: false,
                });
            };
            if answer.len() < ANSWER.len() || !answer.starts_with(&[1, 0, 0, 0]) {
                return Err(protocol("the server did not answer the Netlogon token"));
            }
            Ok(SecurityToken {
                token: Vec::new(),
                complete: true,
            })
        }

        fn token_size(&mut self, level: AuthLevel) -> ConnectorResult<usize> {
            if level == AuthLevel::PKT_PRIVACY {
                Ok(TOKEN_SIZE)
            } else {
                Err(protocol("Netlogon without packet privacy"))
            }
        }

        fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
            self.security.seal(pdu)?.map_err(protocol)
        }

        fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
            self.security.unseal(pdu).map_err(protocol)
        }
    }
}
#[cfg(feature = "tokio")]
pub(crate) use client::Provider;
