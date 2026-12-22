//! Windows' WinRM client sends its first sealed message in the request that carries its last NTLM token. The
//! server answered that request with an empty success, which the client read as an empty result, and the next
//! message, sealed with the next sequence number, could not be unsealed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwmi_server::compat::TokioIo;
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_winrm::http::{base64_decode, base64_encode, exchange, request};
use ironwmi_winrm::wsman::{encryption, request as wsman_request};
use ironwmi_winrm::{AuthPackage, Credentials, HttpSecurity, NoKdc};
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread")]
async fn the_first_message_may_come_with_the_last_token() {
    let server = WinRmServer::start(ServerConfig::with_user("alice", "secret"), Repository::new())
        .await
        .unwrap();
    let host = server.address().to_string();
    let mut tcp = TokioIo(TcpStream::connect(server.address()).await.unwrap());
    let credentials = Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm);
    let mut security = HttpSecurity::new(&credentials, "HTTP/localhost".to_owned()).unwrap();
    let mut received = false;

    let negotiate = security.step_async(None, &mut NoKdc).await.unwrap();
    let header = format!("Negotiate {}", base64_encode(&negotiate));
    let reply = exchange(
        &mut tcp,
        &request(&host, &[("Authorization", &header)], &[]),
        &mut received,
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 401);
    let challenge = reply
        .header("www-authenticate")
        .and_then(|v| v.strip_prefix("Negotiate "))
        .and_then(base64_decode)
        .expect("challenge");
    let authenticate = security.step_async(Some(&challenge), &mut NoKdc).await.unwrap();

    // Each message: sealed and sent with the last token for the first, alone for the second.
    for first in [true, false] {
        let mut plain = wsman_request::identify_envelope().into_bytes();
        let length = plain.len();
        let signature = security.seal(&mut plain).unwrap();
        let protocol = security.protocol();
        let body = encryption::encode(protocol, length, &signature, &plain);
        let content_type = protocol.content_type();
        let token = format!("Negotiate {}", base64_encode(&authenticate));
        let mut headers = vec![("Content-Type", content_type.as_str())];
        if first {
            headers.push(("Authorization", token.as_str()));
        }
        let reply = exchange(&mut tcp, &request(&host, &headers, &body), &mut received)
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "first: {first}");
        let encrypted = encryption::decode(&reply.body).expect("an encrypted response");
        let mut trailer = encrypted.signature.to_vec();
        let mut sealed = encrypted.sealed.to_vec();
        security.unseal(&mut trailer, &mut sealed).unwrap();
        sealed.truncate(encrypted.plain_length);
        let response = String::from_utf8(sealed).unwrap();
        assert!(response.contains("IdentifyResponse"), "first: {first}: {response}");
    }

    // Authenticating again on the authenticated connection starts a new exchange: the finished context answered
    // it with an error, and the client got no challenge.
    let mut again = HttpSecurity::new(&credentials, "HTTP/localhost".to_owned()).unwrap();
    let negotiate = again.step_async(None, &mut NoKdc).await.unwrap();
    let header = format!("Negotiate {}", base64_encode(&negotiate));
    let reply = exchange(
        &mut tcp,
        &request(&host, &[("Authorization", &header)], &[]),
        &mut received,
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 401);
    assert!(
        reply
            .header("www-authenticate")
            .and_then(|v| v.strip_prefix("Negotiate "))
            .is_some_and(|token| !token.is_empty()),
        "no challenge"
    );
}
