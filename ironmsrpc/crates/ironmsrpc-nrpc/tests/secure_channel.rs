//! The secure channel and network logons, with the domain controller in memory.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString, WideString};
use ironmsrpc_nrpc::secure_channel::{Authenticator, negotiate};
use ironmsrpc_nrpc::server::{NetlogonAuthenticator, TestDomainController};
use ironmsrpc_nrpc::{
    Authenticate3, ComputerAccount, GroupMembership, NETLOGON, NetlogonClient, NetworkLogon,
    OPNUM_LOGON_GET_CAPABILITIES, OPNUM_SERVER_AUTHENTICATE3, OPNUM_SERVER_REQ_CHALLENGE, ReqChallenge, SamInfo4,
    SecureNetlogonClient, SidAndAttributes, channel_type, nt_status,
};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_samr::password_hash;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

const PASSWORD: &str = "The secret of WEB1";
const RESPONSE: [u8; 60] = [0x5A; 60];

fn sid(text: &[u32]) -> RpcSid {
    RpcSid::new(5, text.to_vec())
}

fn check_logon(logon: &NetworkLogon) -> std::result::Result<SamInfo4, u32> {
    let is_guest = logon.user == "guest";
    if logon.domain != "CONTOSO" || !(is_guest || logon.user == "alice") {
        return Err(nt_status::NO_SUCH_USER);
    }
    if logon.nt_response != RESPONSE || logon.challenge != [1, 2, 3, 4, 5, 6, 7, 8] || logon.workstation != "PC" {
        return Err(nt_status::WRONG_PASSWORD);
    }
    let group = |rid, attributes| GroupMembership { rid, attributes };
    // The last one only denies.
    let groups = vec![group(513, 7), group(1200, 7), group(1201, 0x10)];
    let extra_sids = vec![SidAndAttributes {
        sid: Some(sid(&[21, 7, 8, 9, 512])),
        attributes: 7,
    }];
    Ok(SamInfo4 {
        effective_name: RpcUnicodeString::from(if is_guest { "Guest" } else { "alice" }),
        user_id: if is_guest { 501 } else { 1104 },
        user_flags: u32::from(is_guest),
        group_count: 3,
        groups: Some(groups),
        user_session_key: [9; 16],
        logon_domain_name: RpcUnicodeString::from("CONTOSO"),
        logon_domain_id: Some(sid(&[21, 1, 2, 3])),
        sid_count: 1,
        extra_sids: Some(extra_sids),
        ..SamInfo4::default()
    })
}

fn serve(controller: TestDomainController) -> Server {
    controller.add_account("WEB1$", password_hash(PASSWORD), 1500, channel_type::WORKSTATION);
    let controller = Arc::new(controller);
    let authenticator = NetlogonAuthenticator(Arc::clone(&controller));
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    Server::new(Services::new(vec![controller]), config)
}

async fn open(server: &Server) -> NetlogonClient<impl Transport + use<>> {
    let binder = Binder::new(BindConfig::new(vec![NETLOGON])).unwrap();
    NetlogonClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap())
}

fn logon(user: &str) -> NetworkLogon {
    NetworkLogon {
        domain: "CONTOSO".to_owned(),
        user: user.to_owned(),
        workstation: "PC".to_owned(),
        challenge: [1, 2, 3, 4, 5, 6, 7, 8],
        nt_response: RESPONSE.to_vec(),
        ..NetworkLogon::default()
    }
}

fn status_of<T>(result: Result<T>) -> u32 {
    match result {
        Err(Error::Status { status, .. } | Error::Fault { status, .. }) => status,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("no error"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_of_a_network_logon() {
    // With the transitive trusts, and without them, where another kind of logon is sent.
    for flags in [negotiate::OFFERED, negotiate::REQUIRED] {
        let server = serve(TestDomainController::new(check_logon).with_flags(flags));
        let mut account = ComputerAccount::new("CONTOSO", "web1", PASSWORD);
        account.dns_domain = Some("contoso.example".to_owned());
        let channel = open(&server).await.secure_channel("DC1", &account).await.unwrap();
        assert_eq!(channel.account_rid(), 1500);
        assert!(!format!("{channel:?}").contains(PASSWORD));
        let mut client = SecureNetlogonClient::connect(server.connect_in_memory(), channel)
            .await
            .unwrap();

        let alice = client.network_logon(&logon("alice")).await.unwrap();
        assert_eq!(
            (
                alice.account.domain.as_str(),
                alice.account.name.as_str(),
                alice.is_guest
            ),
            ("CONTOSO", "alice", false)
        );
        assert_eq!(alice.session_key, [9; 16]);
        assert_eq!(alice.account.sid.to_string(), "S-1-5-21-1-2-3-1104");
        let groups: Vec<String> = alice.account.group_sids.iter().map(RpcSid::to_string).collect();
        let domain = ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1200", "S-1-5-21-7-8-9-512"];
        assert_eq!(groups, [&domain[..], &["S-1-1-0", "S-1-5-11", "S-1-5-15"]].concat());

        let guest = client.network_logon(&logon("guest")).await.unwrap();
        assert!(guest.is_guest);
        assert!(!guest.account.group_sids.contains(&sid(&[11])));

        let nobody = client.network_logon(&logon("nobody")).await;
        assert_eq!(status_of(nobody), nt_status::NO_SUCH_USER);
        let mut wrong = logon("alice");
        wrong.challenge = [8; 8];
        assert_eq!(status_of(client.network_logon(&wrong).await), nt_status::WRONG_PASSWORD);
        wrong.nt_response.truncate(24);
        assert!(matches!(client.network_logon(&wrong).await, Err(Error::Protocol(_))));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn channels_that_are_refused() {
    let server = serve(TestDomainController::new(check_logon));
    let client = open(&server).await;
    let wrong = ComputerAccount::new("CONTOSO", "WEB1", "another");
    assert_eq!(
        status_of(client.secure_channel("DC1", &wrong).await),
        nt_status::ACCESS_DENIED
    );
    let unknown = ComputerAccount::new("CONTOSO", "WEB2", PASSWORD);
    let refused = client.secure_channel("DC1", &unknown).await;
    assert_eq!(status_of(refused), nt_status::NO_TRUST_SAM_ACCOUNT);

    // A connection that has another key than the server, which negotiated again meanwhile.
    let account = ComputerAccount::new("CONTOSO", "WEB1", PASSWORD);
    let old = client.secure_channel("DC1", &account).await.unwrap();
    client.secure_channel("DC1", &account).await.unwrap();
    assert!(
        SecureNetlogonClient::connect(server.connect_in_memory(), old)
            .await
            .is_err()
    );

    // A domain controller without AES.
    let old = serve(TestDomainController::new(check_logon).with_flags(negotiate::OFFERED & !negotiate::AES));
    let refused = open(&old).await.secure_channel("DC1", &account).await;
    assert!(matches!(refused, Err(Error::Protocol(_))));
}

/// What an attacker without the secret would send.
#[tokio::test(flavor = "multi_thread")]
async fn weak_requests_are_refused() {
    let server = serve(TestDomainController::new(check_logon));
    let client = open(&server).await;
    let rpc = client.rpc();
    let syntax = rpc.context(&NETLOGON).unwrap().syntax;
    let ask = async |opnum, stub: Vec<u8>| {
        let answer = rpc.call(&NETLOGON, opnum, None, &stub).await?;
        let (_, last) = answer.split_last_chunk().unwrap();
        Ok(u32::from_le_bytes(*last))
    };
    let challenge = async |client_challenge| {
        let request = ReqChallenge {
            primary_name: None,
            computer_name: WideString::from("WEB1"),
            client_challenge,
        };
        ask(OPNUM_SERVER_REQ_CHALLENGE, request.encode(syntax).unwrap())
            .await
            .unwrap()
    };
    let authenticate = async |negotiate_flags| {
        let request = Authenticate3 {
            primary_name: None,
            account_name: WideString::from("WEB1$"),
            channel_type: NdrEnum(channel_type::WORKSTATION),
            computer_name: WideString::from("WEB1"),
            client_credential: [0; 8],
            negotiate_flags,
        };
        ask(OPNUM_SERVER_AUTHENTICATE3, request.encode(syntax).unwrap())
            .await
            .unwrap()
    };
    assert_eq!(challenge([0; 8]).await, nt_status::ACCESS_DENIED);
    assert_eq!(authenticate(negotiate::OFFERED).await, nt_status::ACCESS_DENIED);
    assert_eq!(challenge([1, 2, 3, 4, 5, 6, 7, 8]).await, 0);
    let without_aes = negotiate::OFFERED & !negotiate::AES | 0x4004;
    assert_eq!(authenticate(without_aes).await, nt_status::DOWNGRADE_DETECTED);
    for _ in 0..300 {
        challenge([1, 2, 3, 4, 5, 6, 7, 8]).await;
        assert_eq!(authenticate(negotiate::OFFERED).await, nt_status::ACCESS_DENIED);
    }

    // A call of the channel without its protection.
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from("DC1")).unwrap();
    e.write_value(&Some(WideString::from("WEB1"))).unwrap();
    e.write_value(&[Authenticator::default(); 2]).unwrap();
    e.write_value(&1_u32).unwrap();
    let refused = ask(OPNUM_LOGON_GET_CAPABILITIES, e.into_inner()).await;
    assert_eq!(status_of::<u32>(refused), status::ERROR_ACCESS_DENIED);
}

/// A domain controller that only tells what was negotiated, not what the client had asked for.
struct Older(Arc<TestDomainController>);

impl Service for Older {
    fn interface(&self) -> SyntaxId {
        NETLOGON
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> std::result::Result<Vec<u8>, u32> {
        if opnum == OPNUM_LOGON_GET_CAPABILITIES && stub.ends_with(&[2, 0, 0, 0]) {
            // nca_s_fault_invalid_tag
            return Err(0x1C00_0006);
        }
        self.0.call(call, opnum, stub)
    }
}

/// Windows then sends a fault of its RPC layer ([MS-NRPC] 3.5.4.4.11, note 207).
#[tokio::test(flavor = "multi_thread")]
async fn a_domain_controller_without_the_second_level() {
    let controller = Arc::new(TestDomainController::new(check_logon));
    controller.add_account("WEB1$", password_hash(PASSWORD), 1500, channel_type::WORKSTATION);
    let authenticator = Arc::new(NetlogonAuthenticator(Arc::clone(&controller)));
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator);
    let server = Server::new(Services::new(vec![Arc::new(Older(controller))]), config);
    let account = ComputerAccount::new("CONTOSO", "WEB1", PASSWORD);
    let channel = open(&server).await.secure_channel("DC1", &account).await.unwrap();
    let mut client = SecureNetlogonClient::connect(server.connect_in_memory(), channel)
        .await
        .unwrap();
    client.network_logon(&logon("alice")).await.unwrap();
}

/// Someone who has the place of the domain controller, without the secret.
struct Impostor {
    challenge: [u8; 8],
}

impl Service for Impostor {
    fn interface(&self) -> SyntaxId {
        NETLOGON
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> std::result::Result<Vec<u8>, u32> {
        let mut e = NdrEncoder::new(call.syntax);
        if opnum == OPNUM_SERVER_REQ_CHALLENGE {
            e.write_value(&self.challenge).unwrap();
        } else {
            // Its own credential, sent back.
            let request = Authenticate3::decode(&mut NdrDecoder::new(call.syntax, stub)).unwrap();
            e.write_value(&request.client_credential).unwrap();
            e.write_value(&request.negotiate_flags).unwrap();
            e.write_value(&1500_u32).unwrap();
        }
        e.write_value(&0_u32).unwrap();
        Ok(e.into_inner())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn impostors_are_refused() {
    let account = ComputerAccount::new("CONTOSO", "WEB1", PASSWORD);
    for (challenge, expected) in [([0; 8], "weak"), ([1, 2, 3, 4, 5, 6, 7, 8], "does not know the secret")] {
        let services = Services::new(vec![Arc::new(Impostor { challenge })]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        match open(&server).await.secure_channel("DC1", &account).await {
            Err(Error::Protocol(message)) => assert!(message.contains(expected), "{message}"),
            other => panic!("{other:?}"),
        }
    }
}
