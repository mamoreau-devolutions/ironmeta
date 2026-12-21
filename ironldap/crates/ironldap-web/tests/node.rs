//! The WebAssembly build in Node.js (its WebSocket and fetch are the browser's), through ironldap-async's stand-in
//! for Devolutions Gateway's `/jet/fwd/tcp`. Start it, put the variable it prints in the environment, then run:
//!
//! ```sh
//! cargo run -p ironldap-async --example ldap_gateway_standin   # prints IRONLDAP_WEB_TEST_URL and _TLS_URL
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironldap-web --target wasm32-unknown-unknown
//! ```
//!
//! Against a domain controller: start the stand-in with `-- dc.example.com:389` (it prints
//! `IRONLDAP_WEB_TEST_LIVE_URL`), and set `IRONLDAP_WEB_TEST_USER` (`user@REALM`), `IRONLDAP_WEB_TEST_PASSWORD`,
//! `IRONLDAP_WEB_TEST_SERVER` (the DC's DNS name) and `IRONLDAP_WEB_TEST_KDC_PROXY` (a KDC proxy URL; Node.js
//! trusts its CA through `NODE_EXTRA_CA_CERTS`). With `IRONLDAP_WEB_TEST_LIVE_CA` (base64 of the DER of the CA
//! that issued the domain controller's certificate), StartTLS to it too.
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironldap_web::{LdapOptions, LdapSession};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
    let global = js_sys::global();
    let process = Reflect::get(&global, &JsValue::from_str("process")).ok()?;
    let env = Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    Reflect::get(&env, &JsValue::from_str(name)).ok()?.as_string()
}

fn get(object: &JsValue, key: &str) -> JsValue {
    Reflect::get(object, &JsValue::from_str(key)).unwrap()
}

/// The first value of `attribute` of an entry, as a string.
fn first(entry: &JsValue, attribute: &str) -> Option<String> {
    let values = get(&get(entry, "attributes"), attribute);
    Array::from(&values).get(0).as_string()
}

/// Sealed NTLM sessions (`GSS-SPNEGO` and Sicily) against the test server: who am I, a paged search, a modify
/// read back, an add and a delete.
#[wasm_bindgen_test]
async fn test_server_through_jet_fwd_tcp() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    for mechanism in ["gss-spnego", "sicily"] {
        let options = LdapOptions::new()
            .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
            .mechanism(mechanism.to_owned())
            .package("ntlm".to_owned());
        let mut session = LdapSession::connect(url.clone(), options).await.expect("bind");
        assert!(session.has_security_layer());
        assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));

        let users = session
            .search(
                BASE.to_owned(),
                "sub".to_owned(),
                "(cn=User*)".to_owned(),
                vec!["cn".to_owned()],
                Some(2),
            )
            .await
            .unwrap();
        assert_eq!(users.length(), 9);

        let change = Object::new();
        Reflect::set(&change, &"operation".into(), &"replace".into()).unwrap();
        Reflect::set(&change, &"attribute".into(), &"description".into()).unwrap();
        Reflect::set(&change, &"values".into(), &Array::of1(&mechanism.into())).unwrap();
        session.modify(ADMIN.to_owned(), Array::of1(&change)).await.unwrap();
        let admin = session
            .search(
                ADMIN.to_owned(),
                "base".to_owned(),
                "(objectClass=*)".to_owned(),
                vec!["description".to_owned()],
                None,
            )
            .await
            .unwrap();
        assert_eq!(first(&admin.get(0), "description").as_deref(), Some(mechanism));

        let dn = format!("CN=Web{mechanism},CN=Users,{BASE}");
        let attributes = Object::new();
        Reflect::set(&attributes, &"objectClass".into(), &Array::of1(&"contact".into())).unwrap();
        session.add(dn.clone(), attributes).await.unwrap();
        let renamed = format!("CN=Renamed{mechanism},CN=Users,{BASE}");
        session
            .rename(dn.clone(), format!("CN=Renamed{mechanism}"), None)
            .await
            .unwrap();
        assert!(session.delete(dn).await.is_err());
        assert!(
            session
                .compare(ADMIN.to_owned(), "description".to_owned(), mechanism.into())
                .await
                .unwrap()
        );
        assert!(
            !session
                .compare(ADMIN.to_owned(), "description".to_owned(), "other".into())
                .await
                .unwrap()
        );
        session.delete(renamed).await.unwrap();

        let root = session.root_dse().await.unwrap();
        assert_eq!(first(&root, "defaultNamingContext").as_deref(), Some(BASE));
        session.close().await.unwrap();
    }
}

/// `/jet/fwd/tls`: the gateway runs TLS to the server, so the session negotiates no SASL security layer (`tls` is
/// taken from the URL) and a simple bind is allowed.
#[wasm_bindgen_test]
async fn test_server_through_jet_fwd_tls() {
    let Some(url) = env("IRONLDAP_WEB_TEST_TLS_URL") else {
        return;
    };
    let ntlm = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
        .package("ntlm".to_owned());
    let simple = LdapOptions::new()
        .credentials(ADMIN.to_owned(), "P@ssw0rd".to_owned())
        .mechanism("simple".to_owned());
    for options in [ntlm, simple] {
        let mut session = LdapSession::connect(url.clone(), options).await.expect("bind");
        assert!(!session.has_security_layer());
        assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        let users = session
            .search(
                BASE.to_owned(),
                "sub".to_owned(),
                "(cn=User*)".to_owned(),
                Vec::new(),
                Some(4),
            )
            .await
            .unwrap();
        assert_eq!(users.length(), 9);
        session.close().await.unwrap();
    }
}

/// A trusted root from base64 DER, as PEM text.
fn pem(base64: &str) -> JsValue {
    JsValue::from_str(&format!(
        "-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n"
    ))
}

/// StartTLS over `/jet/fwd/tcp`: TLS from the WebAssembly build (rustls on the pure-Rust provider) to the test
/// server, checked against the stand-in's test CA; then NTLM with channel bindings and no SASL layer, or a simple
/// bind. A CA that did not issue the certificate fails the handshake.
#[wasm_bindgen_test]
async fn start_tls_through_jet_fwd_tcp() {
    let (Some(url), Some(ca), Some(other)) = (
        env("IRONLDAP_WEB_TEST_URL"),
        env("IRONLDAP_WEB_TEST_CA"),
        env("IRONLDAP_WEB_TEST_OTHER_CA"),
    ) else {
        return;
    };
    let tls = |options: LdapOptions, ca: &str| {
        options
            .start_tls(true)
            .server_name("localhost".to_owned())
            .ca_certificate(pem(ca))
            .unwrap()
    };
    let ntlm = || {
        LdapOptions::new()
            .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
            .package("ntlm".to_owned())
    };
    let simple = || {
        LdapOptions::new()
            .credentials(ADMIN.to_owned(), "P@ssw0rd".to_owned())
            .mechanism("simple".to_owned())
    };
    for options in [tls(ntlm(), &ca), tls(simple(), &ca)] {
        let mut session = LdapSession::connect(url.clone(), options)
            .await
            .expect("StartTLS and bind");
        assert!(!session.has_security_layer());
        assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        let users = session
            .search(
                BASE.to_owned(),
                "sub".to_owned(),
                "(cn=User*)".to_owned(),
                Vec::new(),
                Some(4),
            )
            .await
            .unwrap();
        assert_eq!(users.length(), 9);
        session.close().await.unwrap();
    }
    assert!(LdapSession::connect(url, tls(simple(), &other)).await.is_err());
}

/// A wrong password is refused; a simple bind is refused over `/jet/fwd/tcp`, before anything is sent.
#[wasm_bindgen_test]
async fn refusals() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let wrong = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "wrong".to_owned())
        .package("ntlm".to_owned());
    assert!(LdapSession::connect(url.clone(), wrong).await.is_err());
    let simple = LdapOptions::new()
        .credentials(ADMIN.to_owned(), "P@ssw0rd".to_owned())
        .mechanism("simple".to_owned());
    assert!(LdapSession::connect(url, simple).await.is_err());
}

/// Against a domain controller: Kerberos (`GSS-SPNEGO` and `GSSAPI`) with the KDC reached only through the KDC
/// proxy, with `fetch`, and sealing; then a paged search of the users.
#[wasm_bindgen_test]
async fn domain_controller_with_kerberos_through_a_kdc_proxy() {
    let (Some(url), Some(user), Some(password), Some(server), Some(kdc_proxy)) = (
        env("IRONLDAP_WEB_TEST_LIVE_URL"),
        env("IRONLDAP_WEB_TEST_USER"),
        env("IRONLDAP_WEB_TEST_PASSWORD"),
        env("IRONLDAP_WEB_TEST_SERVER"),
        env("IRONLDAP_WEB_TEST_KDC_PROXY"),
    ) else {
        return;
    };
    for mechanism in ["gss-spnego", "gssapi"] {
        let options = LdapOptions::new()
            .credentials(user.clone(), password.clone())
            .mechanism(mechanism.to_owned())
            .package("kerberos".to_owned())
            .kdc_proxy_url(kdc_proxy.clone())
            .server_name(server.clone());
        let mut session = LdapSession::connect(url.clone(), options).await.expect("Kerberos bind");
        assert!(session.has_security_layer());
        let identity = session.who_am_i().await.unwrap();
        assert!(identity.starts_with("u:"), "{identity}");
        let root = session.root_dse().await.unwrap();
        let base = first(&root, "defaultNamingContext").unwrap();
        let users = session
            .search(
                base,
                "sub".to_owned(),
                "(objectCategory=person)".to_owned(),
                vec!["cn".to_owned()],
                Some(5),
            )
            .await
            .unwrap();
        assert!(users.length() > 5, "{}", users.length());
        session.close().await.unwrap();
    }

    // StartTLS from the page to the domain controller, with `IRONLDAP_WEB_TEST_LIVE_CA` (base64 of the DER of the
    // CA that issued its certificate): Kerberos with the TLS channel bindings, then a simple bind.
    let Some(ca) = env("IRONLDAP_WEB_TEST_LIVE_CA") else {
        return;
    };
    let kerberos = LdapOptions::new()
        .credentials(user.clone(), password.clone())
        .package("kerberos".to_owned())
        .kdc_proxy_url(kdc_proxy);
    let simple = LdapOptions::new()
        .credentials(user, password)
        .mechanism("simple".to_owned());
    for options in [kerberos, simple] {
        let options = options
            .server_name(server.clone())
            .start_tls(true)
            .ca_certificate(pem(&ca))
            .unwrap();
        let mut session = LdapSession::connect(url.clone(), options)
            .await
            .expect("StartTLS and bind");
        assert!(!session.has_security_layer());
        let identity = session.who_am_i().await.unwrap();
        assert!(identity.starts_with("u:"), "{identity}");
        session.close().await.unwrap();
    }
}
