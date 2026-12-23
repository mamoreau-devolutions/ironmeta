//! Clients that authenticate with tickets of a KDC in this process.

#![allow(clippy::unwrap_used, clippy::panic, unused_crate_dependencies)]

mod kdc;

use std::sync::Arc;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, KerberosService, Server, Service, Services, SspiAuthenticator, User,
};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_tokio::{RpcClient, sspi_binder_with};

const INTERFACE: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);

/// Answers with the name of the client.
struct WhoAmI;

impl Service for WhoAmI {
    fn interface(&self) -> SyntaxId {
        INTERFACE
    }

    fn call(&self, call: &CallInfo<'_>, _: u16, _: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(call.client.unwrap_or_default().as_bytes().to_vec())
    }
}

/// Who a server of `EXAMPLE.COM`, whose only user is `user` of `domain`, takes alice of `realm` for.
async fn whoami(realm: &str, package: AuthPackage, (domain, user): (&str, &str)) -> Option<String> {
    let kdc = kdc::TestKdc::new(realm);
    let service = KerberosService::with_key(&format!("host/{}", kdc::SERVICE_HOST), kdc.service_key())
        .with_realm("EXAMPLE.COM")
        .with_netbios_domain("CORP");
    let users = vec![User::new(user, domain, "not used")];
    let authenticator = SspiAuthenticator::new("SERVER", users).with_kerberos(service);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::new(WhoAmI)]);
    let server = Server::new(services, config);

    let credentials = Credentials::new(format!("{}@{realm}", kdc::USER), kdc::PASSWORD)
        .with_package(package)
        .with_kdc_url("tcp://kdc.example.com");
    let config = BindConfig::new(vec![INTERFACE]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder_with(
        config,
        &credentials,
        &format!("host/{}", kdc::SERVICE_HOST),
        Arc::new(kdc),
    )
    .unwrap();
    // SPNEGO may only learn of the refusal with its first call.
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.ok()?;
    let name = rpc.call(&INTERFACE, 0, None, b"").await.ok()?;
    Some(String::from_utf8(name).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_with_a_ticket() {
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        for user in [("", "alice"), ("CORP", "Alice"), ("example.com", "alice")] {
            assert_eq!(
                whoami("EXAMPLE.COM", package, user).await.as_deref(),
                Some("alice@EXAMPLE.COM"),
                "{package:?} {user:?}"
            );
        }
        assert_eq!(
            whoami("OTHER.COM", package, ("other.com", "alice")).await.as_deref(),
            Some("alice@OTHER.COM"),
            "{package:?}"
        );
    }
}

/// Any user of the realm can get a ticket, and so can those of the realms that it trusts.
#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_not_enough() {
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        for user in [("", "bob"), ("EXAMPLE", "alice"), ("OTHER.COM", "alice")] {
            assert_eq!(whoami("EXAMPLE.COM", package, user).await, None, "{package:?} {user:?}");
        }
        // The user of the same name in another realm is someone else.
        for user in [("", "alice"), ("CORP", "alice"), ("EXAMPLE.COM", "alice")] {
            assert_eq!(whoami("OTHER.COM", package, user).await, None, "{package:?} {user:?}");
        }
    }
}
