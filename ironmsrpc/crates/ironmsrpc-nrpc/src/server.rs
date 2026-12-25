//! A domain controller in memory, for tests: the secure channels of its computers, and the network logons over them.

use core::fmt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironmsrpc_connector::{ProtectedPdu, SecurityToken};
use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, WideString};
use ironmsrpc_pdu::{AuthLevel, AuthType, SyntaxId, status};
use ironmsrpc_server::{
    Authenticator as RpcAuthenticator, CallInfo, ServerError, ServerResult, ServerSecurityProvider, Service,
};

use crate::logon::{
    Authenticate3, Capabilities, LogonLevel, NetworkInfo, NetworkLogon, OPNUM_LOGON_GET_CAPABILITIES,
    OPNUM_LOGON_SAM_LOGON_EX, OPNUM_SERVER_AUTHENTICATE3, OPNUM_SERVER_REQ_CHALLENGE, ReqChallenge, SamInfo4,
    VALIDATION_LEVEL, Validation, nt_status,
};
use crate::secure_channel::{
    Authenticator, Chain, Credential, Key, challenge, credential, is_weak, negotiate, same, session_key,
};
use crate::security::{ANSWER, NetlogonSecurity, TOKEN_SIZE, read_negotiate_message};
use crate::stubs::NETLOGON;

/// Decides on a logon: who it is, or an `NTSTATUS`.
type CheckLogon = dyn Fn(&NetworkLogon) -> Result<SamInfo4, u32> + Send + Sync;

struct Account {
    hash: Key,
    rid: u32,
    channel_type: u16,
}

struct Session {
    key: Key,
    chain: Chain,
    negotiated: u32,
    requested: u32,
}

#[derive(Default)]
struct State {
    /// By the name of the account, in capitals; the others by the name of the computer.
    accounts: HashMap<String, Account>,
    challenges: HashMap<String, (Credential, Credential)>,
    sessions: HashMap<String, Session>,
}

/// The Netlogon service, and the security provider of its connections. Use it as both for the same server, which must have
/// no other authentication: a call counts as the one of the computer that the connection is authenticated as.
pub struct TestDomainController {
    state: Mutex<State>,
    flags: u32,
    check_logon: Box<CheckLogon>,
}

impl fmt::Debug for TestDomainController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestDomainController").finish_non_exhaustive()
    }
}

impl TestDomainController {
    pub fn new(check_logon: impl Fn(&NetworkLogon) -> Result<SamInfo4, u32> + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::default(),
            flags: negotiate::OFFERED,
            check_logon: Box::new(check_logon),
        }
    }

    /// What it can do: all that the client of this crate offers, by default.
    #[must_use]
    pub fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    /// Adds the account of a computer (`name$`), with the hash of its password (`password_hash` of `ironmsrpc-samr`).
    pub fn add_account(&self, name: &str, hash: [u8; 16], rid: u32, channel_type: u16) {
        let account = Account {
            hash: Key::new(hash),
            rid,
            channel_type,
        };
        self.state().accounts.insert(name.to_ascii_uppercase(), account);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn request_challenge(&self, request: &ReqChallenge) -> EncodeResult<Result<Credential, u32>> {
        let answer = challenge()?;
        if is_weak(&request.client_challenge) {
            return Ok(Err(nt_status::ACCESS_DENIED));
        }
        let computer = request.computer_name.0.to_ascii_uppercase();
        self.state()
            .challenges
            .insert(computer, (request.client_challenge, answer));
        Ok(Ok(answer))
    }

    /// The credential of the server, the flags and the relative identifier.
    fn authenticate(&self, request: &Authenticate3) -> Result<(Credential, u32, u32), u32> {
        let mut state = self.state();
        let computer = request.computer_name.0.to_ascii_uppercase();
        // A challenge is for one try, a wrong one included.
        let (client, server) = state.challenges.remove(&computer).ok_or(nt_status::ACCESS_DENIED)?;
        let negotiated = request.negotiate_flags & self.flags;
        if request.negotiate_flags & negotiate::REQUIRED != negotiate::REQUIRED {
            return Err(nt_status::DOWNGRADE_DETECTED);
        }
        let name = request.account_name.0.to_ascii_uppercase();
        let account = state
            .accounts
            .get(&name)
            .filter(|account| account.channel_type == request.channel_type.0 && name == format!("{computer}$"))
            .ok_or(nt_status::NO_TRUST_SAM_ACCOUNT)?;
        let rid = account.rid;
        let key = session_key(&account.hash, &client, &server);
        if is_weak(&request.client_credential) || !same(&request.client_credential, &credential(&key, &client)) {
            return Err(nt_status::ACCESS_DENIED);
        }
        let session = Session {
            chain: Chain::new(key.clone(), request.client_credential),
            negotiated,
            requested: request.negotiate_flags,
            key,
        };
        let answer = credential(&session.key, &server);
        state.sessions.insert(computer, session);
        Ok((answer, negotiated, rid))
    }

    fn capabilities(&self, computer: &str, authenticator: &Authenticator, level: u32) -> (Authenticator, u32, u32) {
        let mut state = self.state();
        let Some(session) = state.sessions.get_mut(computer) else {
            return (Authenticator::default(), 0, nt_status::ACCESS_DENIED);
        };
        let Some(answer) = session.chain.accept(authenticator) else {
            return (Authenticator::default(), 0, nt_status::ACCESS_DENIED);
        };
        let flags = if level == 1 {
            session.negotiated
        } else {
            session.requested
        };
        (answer, flags, nt_status::SUCCESS)
    }

    fn log_on(&self, info: &NetworkInfo) -> Result<SamInfo4, u32> {
        let string = |text: &ironmsrpc_ndr::RpcUnicodeString| text.0.clone().unwrap_or_default();
        let bytes = |response: Option<&[u8]>| response.map(<[u8]>::to_vec).ok_or(nt_status::LOGON_FAILURE);
        (self.check_logon)(&NetworkLogon {
            domain: string(&info.identity.domain),
            user: string(&info.identity.user),
            workstation: string(&info.identity.workstation),
            challenge: info.challenge,
            nt_response: bytes(info.nt_response.bytes())?,
            lm_response: bytes(info.lm_response.bytes())?,
            parameter_control: info.identity.parameter_control,
        })
    }

    /// The computer that calls, when the call is sealed with its key.
    fn caller(call: &CallInfo<'_>, name: Option<&WideString>) -> Result<String, u32> {
        let name = name.map(|name| name.0.to_ascii_uppercase()).unwrap_or_default();
        if call.auth_level == AuthLevel::PKT_PRIVACY && call.client == Some(name.as_str()) {
            Ok(name)
        } else {
            Err(status::ERROR_ACCESS_DENIED)
        }
    }

    fn dispatch(&self, call: &CallInfo<'_>, opnum: u16, d: &mut NdrDecoder<'_>) -> DecodeResult<Answer> {
        let mut e = NdrEncoder::new(call.syntax);
        let mut write = || -> DecodeResult<Result<EncodeResult<()>, u32>> {
            match opnum {
                OPNUM_SERVER_REQ_CHALLENGE => {
                    let request = ReqChallenge::decode(d)?;
                    Ok(Ok(self.request_challenge(&request).and_then(|answer| {
                        e.write_value(&answer.unwrap_or_default())?;
                        e.write_value(&answer.err().unwrap_or(nt_status::SUCCESS))
                    })))
                }
                OPNUM_SERVER_AUTHENTICATE3 => {
                    let request = Authenticate3::decode(d)?;
                    let answer = self.authenticate(&request);
                    let (credential, flags, rid) = answer.unwrap_or_default();
                    let written = e.write_value(&credential).and_then(|()| {
                        e.write_value(&flags)?;
                        e.write_value(&rid)?;
                        e.write_value(&answer.err().unwrap_or(nt_status::SUCCESS))
                    });
                    Ok(Ok(written))
                }
                OPNUM_LOGON_GET_CAPABILITIES => {
                    let _server: WideString = d.read_value()?;
                    let computer: Option<WideString> = d.read_value()?;
                    let authenticator: Authenticator = d.read_value()?;
                    let _return: Authenticator = d.read_value()?;
                    let level: u32 = d.read_value()?;
                    let computer = match Self::caller(call, computer.as_ref()) {
                        Ok(computer) => computer,
                        Err(fault) => return Ok(Err(fault)),
                    };
                    if !(1..=2).contains(&level) {
                        return Ok(Err(status::RPC_X_BAD_STUB_DATA));
                    }
                    let (answer, flags, status) = self.capabilities(&computer, &authenticator, level);
                    let capabilities = if level == 1 {
                        Capabilities::Negotiated(flags)
                    } else {
                        Capabilities::Requested(flags)
                    };
                    let written = e.write_value(&answer).and_then(|()| {
                        e.write_value(&capabilities)?;
                        e.write_value(&status)
                    });
                    Ok(Ok(written))
                }
                OPNUM_LOGON_SAM_LOGON_EX => {
                    let _server: Option<WideString> = d.read_value()?;
                    let computer: Option<WideString> = d.read_value()?;
                    let _class: NdrEnum = d.read_value()?;
                    let level: LogonLevel = d.read_value()?;
                    let validation: NdrEnum = d.read_value()?;
                    let extra_flags: u32 = d.read_value()?;
                    if let Err(fault) = Self::caller(call, computer.as_ref()) {
                        return Ok(Err(fault));
                    }
                    let (LogonLevel::Network(Some(info)) | LogonLevel::NetworkTransitive(Some(info))) = level else {
                        return Ok(Err(status::RPC_X_BAD_STUB_DATA));
                    };
                    if validation.0 != VALIDATION_LEVEL {
                        return Ok(Err(status::RPC_X_BAD_STUB_DATA));
                    }
                    let (user, status) = match self.log_on(&info) {
                        Ok(user) => (Some(user), nt_status::SUCCESS),
                        Err(status) => (None, status),
                    };
                    let written = e.write_value(&Validation::Sam4(user)).and_then(|()| {
                        e.write_value(&1_u8)?;
                        e.write_value(&extra_flags)?;
                        e.write_value(&status)
                    });
                    Ok(Ok(written))
                }
                _ => Ok(Err(status::NCA_S_OP_RNG_ERROR)),
            }
        };
        let written = write()?;
        Ok(match written {
            Ok(Ok(())) => Ok(e.into_inner()),
            Ok(Err(_)) => Err(status::NCA_S_FAULT_UNSPEC),
            Err(fault) => Err(fault),
        })
    }
}

/// A response, or a fault.
type Answer = Result<Vec<u8>, u32>;

impl Service for TestDomainController {
    fn interface(&self) -> SyntaxId {
        NETLOGON
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Answer {
        self.dispatch(call, opnum, &mut NdrDecoder::new(call.syntax, stub))
            .unwrap_or(Err(status::RPC_X_BAD_STUB_DATA))
    }
}

/// [`TestDomainController`] as the security provider of the connections.
#[derive(Debug, Clone)]
pub struct NetlogonAuthenticator(pub Arc<TestDomainController>);

impl RpcAuthenticator for NetlogonAuthenticator {
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        (auth_type == AuthType::NETLOGON).then(|| -> Box<dyn ServerSecurityProvider> {
            Box::new(Acceptor {
                controller: Arc::clone(&self.0),
                session: None,
            })
        })
    }
}

#[derive(Debug)]
struct Acceptor {
    controller: Arc<TestDomainController>,
    session: Option<(String, NetlogonSecurity)>,
}

fn protocol(reason: &str) -> ServerError {
    ServerError::Protocol(reason.to_owned())
}

impl Acceptor {
    fn security(&mut self) -> ServerResult<&mut NetlogonSecurity> {
        let session = self.session.as_mut().map(|(_, security)| security);
        session.ok_or_else(|| protocol("no Netlogon session"))
    }
}

impl ServerSecurityProvider for Acceptor {
    fn auth_type(&self) -> AuthType {
        AuthType::NETLOGON
    }

    fn accept(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken> {
        let computer = read_negotiate_message(client_token).ok_or_else(|| protocol("not a Netlogon token"))?;
        let key = self
            .controller
            .state()
            .sessions
            .get(&computer)
            .map(|session| session.key.clone());
        let key = key.ok_or_else(|| protocol("no session key was negotiated"))?;
        self.session = Some((computer, NetlogonSecurity::new(key, false)));
        Ok(SecurityToken {
            token: ANSWER.to_vec(),
            complete: true,
        })
    }

    fn client_name(&self) -> Option<String> {
        self.session.as_ref().map(|(computer, _)| computer.clone())
    }

    fn token_size(&mut self, level: AuthLevel) -> ServerResult<usize> {
        if level == AuthLevel::PKT_PRIVACY {
            Ok(TOKEN_SIZE)
        } else {
            Err(protocol("Netlogon without packet privacy"))
        }
    }

    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        self.security()?.seal(pdu)?.map_err(protocol)
    }

    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        self.security()?.unseal(pdu).map_err(protocol)
    }
}
