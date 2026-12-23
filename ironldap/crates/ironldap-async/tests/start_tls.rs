//! StartTLS inside the WebSocket: through the stand-in's `/jet/fwd/tcp`, the client runs StartTLS with the test
//! server and the TLS session is end to end, so the server sees the client's channel bindings.

#![cfg(feature = "rustls")]

mod common;

use std::sync::Arc;

use common::server::{ADMIN, BASE, PASSWORD, USERS, certificates, directory};
use common::{WsClient, start_gateway};
use ironldap_async::connector::{Bind, Credentials, KdcClient, SaslOptions, SspiPackage};
use ironldap_async::pdu::{Filter, SearchRequest, SearchScope};
use ironldap_async::tls::{TlsOptions, peer_certificate_hash};
use ironldap_async::{Client, Error, NoNetwork, ResultLimits};
use ironldap_server::{Server, ServerConfig};

#[tokio::test]
async fn start_tls_through_jet_fwd_tcp() {
    let (ca, chain, key) = certificates();
    let server = Server::new(directory(), ServerConfig::default())
        .with_tls(chain, key, None)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move { server.listen(listener).await });
    let (gateway, _) = start_gateway(target, 11).await;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let options = TlsOptions::new(provider).with_roots(&ca).unwrap();

    for simple in [false, true] {
        let socket = WsClient::connect(gateway, "/jet/fwd/tcp/0d5e4f0a?token=t")
            .await
            .unwrap();
        let mut client = Client::new(socket).start_tls("localhost", &options).await.unwrap();
        if simple {
            client.simple_bind(ADMIN, PASSWORD).await.unwrap();
        } else {
            // NTLM with the TLS channel bindings and no security layer, as AD requires over TLS.
            let hash = peer_certificate_hash(&client.get_ref()).unwrap();
            let credentials = Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm);
            let options = SaslOptions::tls(Some(&hash));
            let bind = Bind::sasl(&credentials, "localhost", &options, Arc::new(KdcClient)).unwrap();
            client.bind(bind, &NoNetwork).await.unwrap();
            assert!(!client.has_sasl_layer());
        }
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        let users = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
        assert_eq!(
            client.search_paged(users, Vec::new(), 3).await.unwrap().entries.len(),
            USERS
        );
        client.unbind().await.unwrap();
    }

    // The limits set before are those of the client over TLS too.
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/0d5e4f0a?token=t")
        .await
        .unwrap();
    let client = Client::new(socket);
    client.set_result_limits(ResultLimits {
        max_results: Some(USERS - 1),
        max_bytes: None,
    });
    let mut client = client.start_tls("localhost", &options).await.unwrap();
    client.simple_bind(ADMIN, PASSWORD).await.unwrap();
    let users = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
    let found = client.search_paged(users, Vec::new(), 3).await;
    assert!(matches!(found, Err(Error::LimitExceeded(_))), "{found:?}");

    // An unknown CA fails the handshake.
    let (other_ca, _, _) = certificates();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let untrusted = TlsOptions::new(provider).with_roots(&other_ca).unwrap();
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/0d5e4f0a?token=t")
        .await
        .unwrap();
    assert!(Client::new(socket).start_tls("localhost", &untrusted).await.is_err());
}
