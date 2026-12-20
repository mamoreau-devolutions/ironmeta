//! The wkssvc client against a wkssvc implemented on the test server of ironmsrpc-server: the request stubs as
//! the server decodes them, the responses as the client decodes them, paging, and NTLM with packet privacy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, sspi_binder};
use ironmsrpc_wkst::{
    OPNUM_GET_JOIN_INFORMATION, OPNUM_WKSTA_GET_INFO, OPNUM_WKSTA_USER_ENUM, WKSSVC, WkstClient, WkstaInfo100,
    WkstaInfoUnion, WkstaUserEnumStruct, WkstaUserEnumUnion, WkstaUserInfo1, WkstaUserInfo1Container, error,
    join_status,
};

const USERS: [&str; 5] = ["alice", "bob", "carol", "dave", "erin"];
/// Users per page of `NetrWkstaUserEnum`.
const PAGE: usize = 2;

#[derive(Default)]
struct Wkssvc {
    user_enum_calls: AtomicUsize,
}

fn wide(s: &str) -> Option<WideString> {
    Some(WideString(s.to_owned()))
}

impl Wkssvc {
    fn get_info(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, ironmsrpc_ndr::DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let level: u32 = d.read_value()?;
        let mut e = NdrEncoder::new(syntax);
        if level == 100 {
            let info = WkstaInfo100 {
                platform_id: 500,
                computer_name: wide("TESTSERVER"),
                lan_group: wide("EXAMPLE"),
                ver_major: 10,
                ver_minor: 0,
            };
            e.write_value(&WkstaInfoUnion::Level100(Some(info))).unwrap();
            e.write_value(&error::SUCCESS).unwrap();
        } else {
            e.write_value(&WkstaInfoUnion::Level100(None)).unwrap();
            e.write_value(&124u32).unwrap();
        }
        Ok(e.into_inner())
    }

    fn user_enum(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, ironmsrpc_ndr::DecodeError> {
        self.user_enum_calls.fetch_add(1, Ordering::SeqCst);
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let request: WkstaUserEnumStruct = d.read_value()?;
        assert_eq!(request.level, 1);
        let _max_length: u32 = d.read_value()?;
        let resume: Option<u32> = d.read_value()?;
        let start = usize::try_from(resume.unwrap_or(0)).unwrap();
        let end = (start + PAGE).min(USERS.len());
        let buffer: Vec<WkstaUserInfo1> = USERS[start..end]
            .iter()
            .map(|name| WkstaUserInfo1 {
                user_name: wide(name),
                logon_domain: wide("EXAMPLE"),
                other_domains: wide(""),
                logon_server: wide("DC"),
            })
            .collect();
        let response = WkstaUserEnumStruct {
            level: 1,
            user_info: WkstaUserEnumUnion::Level1(Some(WkstaUserInfo1Container {
                entries_read: u32::try_from(buffer.len()).unwrap(),
                buffer: Some(buffer),
            })),
        };
        let more = end < USERS.len();
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&response).unwrap();
        e.write_value(&u32::try_from(USERS.len()).unwrap()).unwrap();
        e.write_value(&Some(u32::try_from(end).unwrap())).unwrap();
        e.write_value(&if more { error::MORE_DATA } else { error::SUCCESS })
            .unwrap();
        Ok(e.into_inner())
    }

    fn join_information(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, ironmsrpc_ndr::DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let _name: Option<WideString> = d.read_value()?;
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&wide("EXAMPLE")).unwrap();
        e.write_value(&NdrEnum(join_status::DOMAIN_NAME)).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
        Ok(e.into_inner())
    }
}

impl Service for Wkssvc {
    fn interface(&self) -> SyntaxId {
        WKSSVC
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let result = match opnum {
            OPNUM_WKSTA_GET_INFO => Self::get_info(call.syntax, stub),
            OPNUM_WKSTA_USER_ENUM => self.user_enum(call.syntax, stub),
            OPNUM_GET_JOIN_INFORMATION => Self::join_information(call.syntax, stub),
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        result.map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wkssvc_against_the_test_server() {
    let wkssvc = Arc::new(Wkssvc::default());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&wkssvc) as Arc<dyn Service>]);
    let (address, _task) = Server::new(services, config).spawn_local().await.unwrap();

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![WKSSVC])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
            .await
            .unwrap();
        let expected = if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 };
        assert_eq!(rpc.context(&WKSSVC).unwrap().syntax, expected);
        let client = WkstClient::new(rpc);

        let info = client.info().await.unwrap();
        assert_eq!(info.computer_name, wide("TESTSERVER"));
        assert_eq!(info.lan_group, wide("EXAMPLE"));
        assert_eq!((info.platform_id, info.ver_major), (500, 10));

        let before = wkssvc.user_enum_calls.load(Ordering::SeqCst);
        let users = client.logged_on_users().await.unwrap();
        let names: Vec<&str> = users.iter().map(|u| u.user_name.as_str()).collect();
        assert_eq!(names, USERS);
        assert_eq!(
            wkssvc.user_enum_calls.load(Ordering::SeqCst) - before,
            USERS.len().div_ceil(PAGE)
        );

        let (name, status) = client.join_information().await.unwrap();
        assert_eq!((name.as_deref(), status), (Some("EXAMPLE"), join_status::DOMAIN_NAME));

        // An operation the test server does not implement.
        assert!(matches!(
            client.transports().await,
            Err(Error::Fault {
                status: status::NCA_S_OP_RNG_ERROR,
                ..
            })
        ));
        client.into_rpc().close().await.unwrap();
    }
}
