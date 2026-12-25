//! The client of the secure channel: a computer of a domain, and the logins that it has checked.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString, WideString};
use ironmsrpc_pdu::{AuthLevel, status};
use ironmsrpc_samr::{AccountGroups, password_hash};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::NetlogonClient;
use crate::logon::{
    Authenticate3, Capabilities, CountedBytes, GROUP_ENABLED, LOGON_GUEST, LogonIdentity, LogonLevel, NetworkInfo,
    NetworkLogon, OPNUM_LOGON_GET_CAPABILITIES, OPNUM_LOGON_SAM_LOGON_EX, OPNUM_SERVER_AUTHENTICATE3,
    OPNUM_SERVER_REQ_CHALLENGE, ReqChallenge, SamInfo4, VALIDATION_LEVEL, Validation, channel_type, nt_status,
};
use crate::secure_channel::{
    Authenticator, Chain, Credential, Key, challenge, credential, is_weak, negotiate, same, session_key,
};
use crate::security::{NetlogonSecurity, Provider, negotiate_message};
use crate::stubs::NETLOGON;

/// The size of the response of NTLMv1, which is made with DES. The one of NTLMv2 is longer.
const NTLM_V1_RESPONSE: usize = 24;

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == nt_status::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

fn protocol(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}

/// The account of a computer in its domain, and the secret that it shares with the domain controllers.
#[derive(Clone)]
pub struct ComputerAccount {
    /// The NetBIOS name of the domain.
    pub domain: String,
    pub dns_domain: Option<String>,
    /// The NetBIOS name of the computer.
    pub computer: String,
    /// The name of the computer and `$`.
    pub account: String,
    /// See [`channel_type`].
    pub channel_type: u16,
    /// The hash of the password.
    pub hash: Key,
}

impl fmt::Debug for ComputerAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComputerAccount")
            .field("domain", &self.domain)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl ComputerAccount {
    /// A member of the domain.
    pub fn new(domain: &str, computer: &str, password: &str) -> Self {
        Self::with_hash(domain, computer, password_hash(password))
    }

    /// With the [hash](password_hash) of the password.
    pub fn with_hash(domain: &str, computer: &str, hash: [u8; 16]) -> Self {
        Self {
            domain: domain.to_owned(),
            dns_domain: None,
            computer: computer.to_owned(),
            account: format!("{computer}$"),
            channel_type: channel_type::WORKSTATION,
            hash: Key::new(hash),
        }
    }
}

/// A session key that a domain controller and this computer have agreed on, for one connection.
#[derive(Debug)]
pub struct SecureChannel {
    server: String,
    account: ComputerAccount,
    account_rid: u32,
    flags: u32,
    key: Key,
    chain: Chain,
}

impl SecureChannel {
    /// The relative identifier of the account of the computer.
    pub fn account_rid(&self) -> u32 {
        self.account_rid
    }
}

impl<T: Transport> NetlogonClient<T> {
    /// Agrees on a session key with the domain controller `server` (its NetBIOS name), with `NetrServerReqChallenge` and
    /// `NetrServerAuthenticate3`, and AES only. This connection is without authentication; the calls of the channel are on
    /// [another one](SecureNetlogonClient::connect).
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] for a server that does not know the secret, that does not take AES, or that sends a
    /// [weak](is_weak) challenge or credential. [`Error::Status`] when it refuses the account.
    pub async fn secure_channel(&self, server: &str, account: &ComputerAccount) -> Result<SecureChannel> {
        let primary_name = Some(WideString::from(server));
        let computer_name = WideString::from(account.computer.as_str());
        let client_challenge = challenge()?;
        let request = ReqChallenge {
            primary_name: primary_name.clone(),
            computer_name: computer_name.clone(),
            client_challenge,
        };
        let (syntax, stub) = self
            .call(OPNUM_SERVER_REQ_CHALLENGE, |syntax| request.encode(syntax))
            .await?;
        let mut d = NdrDecoder::new(syntax, &stub);
        let server_challenge: Credential = d.read_value()?;
        check("NetrServerReqChallenge", d.read_value()?)?;
        if is_weak(&server_challenge) {
            return Err(protocol("the challenge of the domain controller is weak"));
        }

        let key = session_key(&account.hash, &client_challenge, &server_challenge);
        let client_credential = credential(&key, &client_challenge);
        let request = Authenticate3 {
            primary_name,
            account_name: WideString::from(account.account.as_str()),
            channel_type: NdrEnum(account.channel_type),
            computer_name,
            client_credential,
            negotiate_flags: negotiate::OFFERED,
        };
        let (syntax, stub) = self
            .call(OPNUM_SERVER_AUTHENTICATE3, |syntax| request.encode(syntax))
            .await?;
        let mut d = NdrDecoder::new(syntax, &stub);
        let server_credential: Credential = d.read_value()?;
        let flags: u32 = d.read_value()?;
        let account_rid: u32 = d.read_value()?;
        check("NetrServerAuthenticate3", d.read_value()?)?;
        if flags & negotiate::REQUIRED != negotiate::REQUIRED {
            return Err(protocol("the domain controller does not take AES and secure RPC"));
        }
        if is_weak(&server_credential) || !same(&server_credential, &credential(&key, &server_challenge)) {
            return Err(protocol(
                "the domain controller does not know the secret of the computer",
            ));
        }
        Ok(SecureChannel {
            server: server.to_owned(),
            account: account.clone(),
            account_rid,
            flags,
            chain: Chain::new(key.clone(), client_credential),
            key,
        })
    }
}

/// Who a [`NetworkLogon`] is.
#[derive(Clone, PartialEq, Eq)]
pub struct LoggedIn {
    /// The user, and the groups of the domain. Those of a computer that have the user or one of these groups as a member
    /// come from [`SamClient::local_groups`](ironmsrpc_samr::SamClient::local_groups).
    pub account: AccountGroups,
    /// Everyone may become the guest.
    pub is_guest: bool,
    /// `SessionBaseKey` ([MS-NLMP] 3.3.2), from which the keys that sign and seal come.
    pub session_key: [u8; 16],
}

impl fmt::Debug for LoggedIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoggedIn")
            .field("account", &self.account)
            .field("is_guest", &self.is_guest)
            .finish_non_exhaustive()
    }
}

impl TryFrom<SamInfo4> for LoggedIn {
    type Error = &'static str;

    fn try_from(info: SamInfo4) -> core::result::Result<Self, &'static str> {
        const OTHER_ORGANIZATION: u32 = 1000;
        let nt_authority = |rid| RpcSid::new(5, vec![rid]);
        let groups = info.groups.unwrap_or_default();
        let extra = info.extra_sids.unwrap_or_default();
        let is_count = |count: u32, length: usize| usize::try_from(count).is_ok_and(|count| count == length);
        if !is_count(info.group_count, groups.len()) || !is_count(info.sid_count, extra.len()) {
            return Err("another number of groups than it says");
        }
        let domain_sid = info.logon_domain_id.ok_or("a user without a domain")?;
        let mut extra = extra.into_iter();
        let sid = if info.user_id == 0 {
            extra.next().and_then(|user| user.sid).ok_or("no user")?
        } else {
            domain_sid.with_rid(info.user_id)
        };
        let of_domain = groups
            .iter()
            .filter(|group| group.attributes & GROUP_ENABLED != 0)
            .map(|group| domain_sid.with_rid(group.rid));
        let others = extra
            .filter(|group| group.attributes & GROUP_ENABLED != 0)
            .filter_map(|group| group.sid);
        let mut group_sids: Vec<RpcSid> = Vec::new();
        for sid in of_domain.chain(others).chain([RpcSid::new(1, vec![0])]) {
            if !group_sids.contains(&sid) {
                group_sids.push(sid);
            }
        }
        // What every login has, as in `SamClient::logon_identity`.
        let is_guest = info.user_flags & LOGON_GUEST != 0;
        if !is_guest {
            let organization = (!group_sids.contains(&nt_authority(OTHER_ORGANIZATION))).then(|| nt_authority(15));
            for sid in [Some(nt_authority(11)), organization].into_iter().flatten() {
                if !group_sids.contains(&sid) {
                    group_sids.push(sid);
                }
            }
        }
        Ok(Self {
            account: AccountGroups {
                sid,
                name: info.effective_name.0.ok_or("a user without a name")?,
                domain: info.logon_domain_name.0.ok_or("a user without a domain")?,
                group_sids,
            },
            is_guest,
            session_key: info.user_session_key,
        })
    }
}

/// A connection to a domain controller that a [`SecureChannel`] signs and seals.
#[derive(Debug)]
pub struct SecureNetlogonClient<T: Transport> {
    rpc: RpcClient<T>,
    server: String,
    computer: String,
    flags: u32,
}

impl<T: Transport> SecureNetlogonClient<T> {
    /// Binds with Netlogon and packet privacy on a new connection, then has the domain controller confirm what was
    /// negotiated: someone could have changed it, because the first connection is not protected.
    pub async fn connect(transport: T, channel: SecureChannel) -> Result<Self> {
        let SecureChannel {
            server,
            account,
            flags,
            key,
            mut chain,
            ..
        } = channel;
        let message = negotiate_message(&account.domain, account.dns_domain.as_deref(), &account.computer)
            .ok_or_else(|| protocol("the name of the domain or of the computer is not one"))?;
        let provider = Provider {
            security: NetlogonSecurity::new(key, true),
            message,
        };
        let config = BindConfig::new(vec![NETLOGON]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let rpc = RpcClient::bind(transport, Binder::with_security(config, Box::new(provider))?).await?;
        let mut client = Self {
            rpc,
            server,
            computer: account.computer,
            flags,
        };
        if client.capabilities(&mut chain, 1).await? != Capabilities::Negotiated(flags) {
            return Err(protocol("the domain controller negotiated something else"));
        }
        match client.capabilities(&mut chain, 2).await {
            Ok(Capabilities::Requested(negotiate::OFFERED)) => {}
            Ok(_) => return Err(protocol("the domain controller was asked for something else")),
            // One that does not have this level, which came later. The fault is that of Windows' RPC layer.
            Err(
                Error::Status {
                    status: nt_status::INVALID_LEVEL,
                    ..
                }
                | Error::Fault {
                    status: status::NCA_S_FAULT_INVALID_TAG,
                    ..
                },
            ) => {}
            Err(e) => return Err(e),
        }
        Ok(client)
    }

    /// Its calls must run one at a time, and to their end: see [`NetlogonSecurity`].
    pub fn rpc(&mut self) -> &mut RpcClient<T> {
        &mut self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// `NetrLogonGetCapabilities`.
    async fn capabilities(&mut self, chain: &mut Chain, level: u32) -> Result<Capabilities> {
        const OPERATION: &str = "NetrLogonGetCapabilities";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // The low half: it only has to be the same on both sides.
        let [a, b, c, d, ..] = now.to_le_bytes();
        let syntax = self.rpc.context(&NETLOGON)?.syntax;
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&WideString::from(self.server.as_str()))?;
        e.write_value(&Some(WideString::from(self.computer.as_str())))?;
        e.write_value(&chain.authenticator(u32::from_le_bytes([a, b, c, d])))?;
        e.write_value(&Authenticator::default())?;
        e.write_value(&level)?;
        let stub = self
            .rpc
            .call(&NETLOGON, OPNUM_LOGON_GET_CAPABILITIES, None, &e.into_inner())
            .await?;
        let mut d = NdrDecoder::new(syntax, &stub);
        let answer: Authenticator = d.read_value()?;
        let capabilities: Capabilities = d.read_value()?;
        let status: u32 = d.read_value()?;
        // Then there is no authenticator.
        if matches!(status, nt_status::ACCESS_DENIED | nt_status::INVALID_LEVEL) {
            check(OPERATION, status)?;
        }
        if !chain.check_answer(&answer) {
            return Err(protocol("the authenticator of the domain controller is wrong"));
        }
        check(OPERATION, status)?;
        Ok(capabilities)
    }

    /// Has the domain controller check an NTLM login (`NetrLogonSamLogonEx`), of its domain or of one that it trusts.
    ///
    /// # Errors
    ///
    /// [`Error::Status`] for a refused login, such as [`nt_status::WRONG_PASSWORD`]. [`Error::Protocol`] for a response of
    /// NTLMv1, which is not sent.
    ///
    /// After a call that was abandoned, the connection is of no more use.
    pub async fn network_logon(&mut self, logon: &NetworkLogon) -> Result<LoggedIn> {
        if logon.nt_response.len() <= NTLM_V1_RESPONSE {
            return Err(protocol("not a response of NTLMv2"));
        }
        let response = |bytes: &[u8]| CountedBytes::new(bytes.to_vec()).ok_or_else(|| protocol("a response too long"));
        let string = |text: &str| RpcUnicodeString::from(text);
        let info = Some(NetworkInfo {
            identity: LogonIdentity {
                domain: string(&logon.domain),
                parameter_control: logon.parameter_control,
                reserved: [0; 2],
                user: string(&logon.user),
                workstation: string(&logon.workstation),
            },
            challenge: logon.challenge,
            nt_response: response(&logon.nt_response)?,
            lm_response: response(&logon.lm_response)?,
        });
        let (class, level) = if self.flags & negotiate::TRANSITIVE_TRUSTS != 0 {
            (6, LogonLevel::NetworkTransitive(info))
        } else {
            (2, LogonLevel::Network(info))
        };
        let syntax = self.rpc.context(&NETLOGON)?.syntax;
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(WideString::from(self.server.as_str())))?;
        e.write_value(&Some(WideString::from(self.computer.as_str())))?;
        e.write_value(&NdrEnum(class))?;
        e.write_value(&level)?;
        e.write_value(&NdrEnum(VALIDATION_LEVEL))?;
        e.write_value(&0_u32)?;
        let stub = self
            .rpc
            .call(&NETLOGON, OPNUM_LOGON_SAM_LOGON_EX, None, &e.into_inner())
            .await?;
        let mut d = NdrDecoder::new(syntax, &stub);
        let Validation::Sam4(info) = d.read_value()?;
        let _is_authoritative: u8 = d.read_value()?;
        let _extra_flags: u32 = d.read_value()?;
        check("NetrLogonSamLogonEx", d.read_value()?)?;
        let info = info.ok_or_else(|| protocol("NetrLogonSamLogonEx returned nothing"))?;
        LoggedIn::try_from(info).map_err(protocol)
    }
}
