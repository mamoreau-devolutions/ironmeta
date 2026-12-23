//! `GetKey` against an in-memory server with one root key, with NTLM in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_gkdi::{GetKeyRequest, GetKeyResponse, ISDKEY, OPNUM_GET_KEY};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use tokio::io::DuplexStream;

/// `E_INVALIDARG`.
const INVALID_ARGUMENT: u32 = 0x8007_0057;
/// `NTE_NO_KEY`, for a root key that the server does not have.
const NO_KEY: u32 = 0x8009_000D;
const ROOT_KEY: Uuid = Uuid::new(
    0x7329_4420,
    0x917F,
    0x416A,
    [0x9E, 0xC3, 0x86, 8, 0x2A, 0xFA, 0xFB, 0x9E],
);
/// Version 1, KDSK and flags: what an envelope starts with, before the indices.
const ENVELOPE_START: [u8; 12] = [1, 0, 0, 0, 75, 68, 83, 75, 2, 0, 0, 0];
const NOW: (i32, i32, i32) = (361, 17, 8);
const LATEST: (i32, i32, i32) = (-1, -1, -1);

/// A server on which it is [`NOW`] ([MS-GKDI] 3.1.4.1).
struct KeyService;

fn get_key(request: &GetKeyRequest) -> Result<Vec<u8>, u32> {
    let asked = (request.l0, request.l1, request.l2);
    let key = if asked == LATEST {
        NOW
    } else if request.l0 < 0 || !(0..32).contains(&request.l1) || !(0..32).contains(&request.l2) || asked > NOW {
        return Err(INVALID_ARGUMENT);
    } else {
        asked
    };
    if request.root_key_id.is_some_and(|id| id != ROOT_KEY) {
        return Err(NO_KEY);
    }
    let indices = [key.0, key.1, key.2].into_iter().flat_map(i32::to_le_bytes);
    Ok(ENVELOPE_START.into_iter().chain(indices).collect())
}

impl Service for KeyService {
    fn interface(&self) -> SyntaxId {
        ISDKEY
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if opnum != OPNUM_GET_KEY {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let request = GetKeyRequest::decode(call.syntax, stub).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let response = match get_key(&request) {
            Ok(envelope) => GetKeyResponse {
                envelope: Some(envelope),
                status: 0,
            },
            Err(status) => GetKeyResponse { envelope: None, status },
        };
        Ok(response.encode(call.syntax).unwrap())
    }
}

async fn connect(level: AuthLevel, ndr64: bool) -> RpcClient<StreamTransport<DuplexStream>> {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    let config = ConnectionConfig::new(Vec::new())
        .with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", users)))
        .with_min_auth_level(AuthLevel::PKT_PRIVACY);
    let server = Server::new(Services::new(vec![Arc::new(KeyService)]), config);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(vec![ISDKEY]).with_ndr64(ndr64).with_auth_level(level);
    let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
    RpcClient::bind(server.connect_in_memory(), binder).await.unwrap()
}

async fn call(
    rpc: &RpcClient<StreamTransport<DuplexStream>>,
    root_key_id: Option<Uuid>,
    (l0, l1, l2): (i32, i32, i32),
) -> Result<GetKeyResponse, Error> {
    let syntax = rpc.context(&ISDKEY)?.syntax;
    let request = GetKeyRequest {
        target_security_descriptor: vec![1, 2, 3, 4],
        root_key_id,
        l0,
        l1,
        l2,
    };
    let stub = rpc.call(&ISDKEY, OPNUM_GET_KEY, None, &request.encode(syntax)?).await?;
    Ok(GetKeyResponse::decode(syntax, &stub)?)
}

#[tokio::test]
async fn asks_for_keys() {
    for (ndr64, syntax) in [(false, NdrSyntax::Ndr20), (true, NdrSyntax::Ndr64)] {
        let rpc = connect(AuthLevel::PKT_PRIVACY, ndr64).await;
        assert_eq!(rpc.context(&ISDKEY).unwrap().syntax, syntax);

        // The latest key, then that of a time.
        for (root_key, asked, expected) in [(None, LATEST, NOW), (Some(ROOT_KEY), (360, 31, 0), (360, 31, 0))] {
            let response = call(&rpc, root_key, asked).await.unwrap();
            assert_eq!(response.status, 0);
            let envelope = response.envelope.unwrap();
            let index = |at: usize| i32::from_le_bytes(envelope[at..at + 4].try_into().unwrap());
            assert_eq!(envelope[..12], ENVELOPE_START);
            assert_eq!((index(12), index(16), index(20)), expected);
        }

        // Another root key, indices that do not go together or are too large, and later than now.
        for (root_key, asked, status) in [
            (Some(Uuid::default()), LATEST, NO_KEY),
            (None, (360, -1, -1), INVALID_ARGUMENT),
            (None, (360, 32, 0), INVALID_ARGUMENT),
            (None, (361, 17, 9), INVALID_ARGUMENT),
        ] {
            let response = call(&rpc, root_key, asked).await.unwrap();
            assert_eq!(response, GetKeyResponse { envelope: None, status });
        }
    }
}

#[tokio::test]
async fn refuses_less_than_privacy() {
    let rpc = connect(AuthLevel::PKT_INTEGRITY, true).await;
    let error = call(&rpc, None, LATEST).await.unwrap_err();
    assert!(
        matches!(error, Error::Fault { status, .. } if status == status::ERROR_ACCESS_DENIED),
        "{error:?}"
    );
}
