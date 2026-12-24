//! The DSSETUP client against `DsRolerGetPrimaryDomainInformation` implemented on the test server of
//! ironmsrpc-server, at its three levels and an invalid one: a domain controller over TCP with NTLM packet privacy in
//! NDR20 and NDR64, and a member server behind ironsmb-server's `\pipe\lsarpc`, as Windows clients reach it, with the
//! SMB session's authentication only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_dssp::{
    DSSETUP, DsRoleClient, MachineRole, OPNUM_GET_PRIMARY_DOMAIN_INFORMATION, OperationStateInfo, PIPE,
    PrimaryDomainInfoBasic, PrimaryDomainInformation, UpgradeStatusInfo, flags, info_level,
};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, PipeEndpoint, PipeServer, Server, Service, Services, SspiAuthenticator, User,
};
use ironmsrpc_tokio::{Error, RpcClient, smb, sspi_binder};
use ironsmb_server::{PipeFactory, PipeHandler};

const DOMAIN_GUID: Uuid = Uuid::new(
    0x0D0A_1111,
    0x2222,
    0x3333,
    [0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55],
);
/// `ERROR_INVALID_PARAMETER`.
const INVALID_PARAMETER: u32 = 87;

struct DsRole {
    basic: PrimaryDomainInfoBasic,
}

impl DsRole {
    fn new(role: u16, flags: u32) -> Self {
        let wide = |s: &str| Some(WideString::from(s));
        Self {
            basic: PrimaryDomainInfoBasic {
                machine_role: NdrEnum(role),
                flags,
                domain_name_flat: wide("CONTOSO"),
                domain_name_dns: wide("contoso.example"),
                domain_forest_name: wide("example"),
                domain_guid: DOMAIN_GUID,
            },
        }
    }
}

impl Service for DsRole {
    fn interface(&self) -> SyntaxId {
        DSSETUP
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if opnum != OPNUM_GET_PRIMARY_DOMAIN_INFORMATION {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let level: NdrEnum = NdrDecoder::new(call.syntax, stub)
            .read_value()
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let info = match level.0 {
            info_level::BASIC => Some(PrimaryDomainInformation::Basic(self.basic.clone())),
            info_level::UPGRADE_STATUS => Some(PrimaryDomainInformation::UpgradeStatus(UpgradeStatusInfo {
                operation_state: 0,
                previous_server_state: NdrEnum(0),
            })),
            info_level::OPERATION_STATE => Some(PrimaryDomainInformation::OperationState(OperationStateInfo {
                operation_state: NdrEnum(1),
            })),
            _ => None,
        };
        let mut e = NdrEncoder::new(call.syntax);
        e.write_value(&info).unwrap();
        e.write_value(&if info.is_some() { 0 } else { INVALID_PARAMETER })
            .unwrap();
        Ok(e.into_inner())
    }
}

/// ironmsrpc-server's pipe endpoint as ironsmb-server's pipe handler.
struct RpcPipe(PipeServer);

impl PipeHandler for RpcPipe {
    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.next_message()
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn check_levels<T: ironmsrpc_tokio::Transport>(client: &DsRoleClient<T>) {
    match client
        .primary_domain_information(info_level::UPGRADE_STATUS)
        .await
        .unwrap()
    {
        PrimaryDomainInformation::UpgradeStatus(info) => assert_eq!(info.operation_state, 0),
        other => panic!("upgrade status: {other:?}"),
    }
    match client
        .primary_domain_information(info_level::OPERATION_STATE)
        .await
        .unwrap()
    {
        PrimaryDomainInformation::OperationState(info) => assert_eq!(info.operation_state, NdrEnum(1)),
        other => panic!("operation state: {other:?}"),
    }
    let invalid = client.primary_domain_information(9).await.unwrap_err();
    assert_eq!(status_of(invalid), INVALID_PARAMETER);
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_controller_over_tcp() {
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let dc = DsRole::new(5, flags::DS_RUNNING | flags::PRIMARY_DOMAIN_GUID_PRESENT);
    let server = Server::new(Services::new(vec![Arc::new(dc)]), config);
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![DSSETUP])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        let client = DsRoleClient::new(rpc);
        let role = client.domain_role().await.unwrap();
        assert_eq!(role.machine_role, MachineRole::PrimaryDomainController);
        assert!(role.machine_role.is_domain_controller());
        assert_eq!(role.domain_name_flat.as_deref(), Some("CONTOSO"));
        assert_eq!(role.domain_name_dns.as_deref(), Some("contoso.example"));
        assert_eq!(role.domain_forest_name.as_deref(), Some("example"));
        assert_eq!(role.domain_guid, Some(DOMAIN_GUID));
        check_levels(&client).await;
        client.into_rpc().close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn member_server_over_a_named_pipe() {
    // No GUID flag: the client leaves the GUID out.
    let member = DsRole::new(3, 0);
    let endpoint = PipeEndpoint::new(Services::new(vec![Arc::new(member)]), ConnectionConfig::new(Vec::new()));
    let factory: PipeFactory = Arc::new(move || Box::new(RpcPipe(endpoint.open())));
    let config = ironsmb_server::ServerConfig::default()
        .with_user(ironsmb_server::User::new("alice", "Passw0rd!"))
        .with_pipe(PIPE, factory);
    let server = ironsmb_server::Server::bind("127.0.0.1:0", config)
        .await
        .unwrap()
        .spawn();

    // In memory: nobody connects to the listener of the server.
    for (encryption, encrypted) in [
        (smb::connector::EncryptionMode::Auto, false),
        (smb::connector::EncryptionMode::Required, true),
    ] {
        let (stream, served) = tokio::io::duplex(64 * 1024);
        server.serve_stream(served, None);
        let config = smb::ClientConfig {
            encryption,
            ..smb::ClientConfig::default()
        };
        let client = smb::Client::connect_stream(stream, "localhost", config).await.unwrap();
        let mut credentials =
            smb::Credentials::new("alice", "Passw0rd!").with_package(smb::connector::SspiPackage::Ntlm);
        credentials.backend = smb::connector::SspiBackend::Portable;
        let session = client.authenticate(&credentials).await.expect("SMB session");
        let ipc = session.tree_connect("IPC$").await.expect("IPC$");
        let binder = Binder::new(BindConfig::new(vec![DSSETUP]).with_ndr64(false)).unwrap();
        let rpc = RpcClient::connect_pipe(&ipc, PIPE, binder)
            .await
            .expect("DSSETUP over \\pipe\\lsarpc");
        // The connection knows whether SMB encrypts the calls.
        assert_eq!(rpc.is_transport_encrypted(), encrypted);
        let client = DsRoleClient::new(rpc);
        let role = client.domain_role().await.unwrap();
        assert_eq!(role.machine_role, MachineRole::MemberServer);
        assert!(!role.machine_role.is_domain_controller());
        assert_eq!(role.domain_guid, None);
        check_levels(&client).await;
        client.into_rpc().close().await.unwrap();
    }
    server.shutdown().await;
}
