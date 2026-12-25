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
//! that issued the domain controller's certificate), StartTLS to it too. For its web services, start another stand-in
//! with `-- dc.example.com:9389` (it prints `IRONLDAP_WEB_TEST_LIVE_ADWS_URL`); that test only reads.
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironldap_web::{AdwsSession, LdapOptions, LdapSession, SearchOptions};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::{JsCast as _, JsValue};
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

/// The browser quotes a URL that it refuses, or cannot reach, and the token of a gateway is in it.
#[wasm_bindgen_test]
async fn errors_hide_the_token_of_the_gateway() {
    let failure = |error: JsValue| get(&error, "message").as_string().unwrap();
    let message = failure(
        LdapSession::connect(
            "wss://gateway:port/jet/fwd/tcp/1?token=the-token".to_owned(),
            LdapOptions::new(),
        )
        .await
        .err()
        .expect("not a URL"),
    );
    assert!(
        message.contains("WebSocket") && !message.contains("the-token"),
        "{message}"
    );

    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    // Port 1 is one that fetch refuses.
    for proxy in [
        "http://127.0.0.1:1/KdcProxy/the-token",
        "http://user:the-token@127.0.0.1/KdcProxy",
    ] {
        let options = LdapOptions::new()
            .credentials("alice@EXAMPLE.COM".to_owned(), "password".to_owned())
            .package("kerberos".to_owned())
            .kdc_proxy_url(proxy.to_owned())
            .server_name("dc.example.com".to_owned());
        let message = failure(LdapSession::connect(url.clone(), options).await.err().expect("no KDC"));
        assert!(
            message.contains("KDC proxy 127.0.0.1") && !message.contains("the-token"),
            "{message}"
        );
    }
}

/// Without TLS nor a security layer, a password is not sent for the server to refuse.
#[wasm_bindgen_test]
async fn passwords_are_not_sent_in_clear() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let session = LdapSession::connect(url, LdapOptions::new()).await.expect("bind");
    assert!(!session.has_security_layer());
    let clear = |error: JsValue| {
        let message = get(&error, "message").as_string().unwrap();
        assert!(message.contains("in clear"), "{message}");
    };
    clear(
        session
            .reset_password(ADMIN.to_owned(), "New-p@ss1".to_owned(), false)
            .await
            .unwrap_err(),
    );
    let change = session.change_password(ADMIN.to_owned(), "Old-p@ss1".to_owned(), "New-p@ss1".to_owned());
    clear(change.await.unwrap_err());
    session.close().await.unwrap();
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
        let session = LdapSession::connect(url.clone(), options).await.expect("bind");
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

/// The web services want credentials and a name, and have none of the ways of LDAP to protect a connection.
#[wasm_bindgen_test]
async fn web_services_check_the_options() {
    let options = || {
        LdapOptions::new()
            .credentials("user".to_owned(), "password".to_owned())
            .server_name("dc.example.com".to_owned())
    };
    for (options, expected) in [
        (LdapOptions::new(), "need credentials"),
        (
            LdapOptions::new().credentials("user".to_owned(), "password".to_owned()),
            "serverName",
        ),
        (options().start_tls(true), "no TLS"),
        (options().tls(true), "no TLS"),
        (options().mechanism("simple".to_owned()), "no bind mechanism"),
        (options().package("kerberos".to_owned()), "KDC proxy"),
    ] {
        let url = "ws://127.0.0.1:1/".to_owned();
        let error = AdwsSession::connect(url.clone(), url, options).await.unwrap_err();
        let message = get(&error, "message").as_string().unwrap();
        assert!(message.contains(expected), "{message}");
    }
}

/// The web services of the test server, over two WebSockets.
#[wasm_bindgen_test]
async fn web_services_through_jet_fwd_tcp() {
    let Some(url) = env("IRONLDAP_WEB_TEST_ADWS_URL") else {
        return;
    };
    let options = |password: &str| {
        LdapOptions::new()
            .credentials("EXAMPLE\\admin".to_owned(), password.to_owned())
            .package("ntlm".to_owned())
            .server_name("localhost".to_owned())
    };
    assert!(
        AdwsSession::connect(url.clone(), url.clone(), options("wrong"))
            .await
            .is_err()
    );

    let session = AdwsSession::connect(url.clone(), url, options("P@ssw0rd"))
        .await
        .expect("log on");
    let root = session
        .get(String::new(), vec!["defaultNamingContext".to_owned()])
        .await;
    assert_eq!(first(&root.unwrap(), "defaultNamingContext").as_deref(), Some(BASE));

    // The session goes on after an object that is not there. Calls of the same kind wait for each other.
    assert!(session.get(format!("CN=Nobody,{BASE}"), Vec::new()).await.is_err());
    let search = |page_size| {
        session.search(
            BASE.to_owned(),
            "sub".to_owned(),
            "(cn=User*)".to_owned(),
            vec!["cn".to_owned()],
            page_size,
        )
    };
    let (admin, pages, whole) = futures_util::future::join3(
        session.get(ADMIN.to_owned(), vec!["cn".to_owned()]),
        search(Some(2)),
        search(None),
    )
    .await;
    let admin = admin.unwrap();
    assert_eq!(first(&admin, "cn").as_deref(), Some("Admin"));
    assert_eq!(get(&admin, "dn").as_string().as_deref(), Some(ADMIN));
    let names = |entries: &Array| entries.iter().map(|e| first(&e, "cn").unwrap()).collect::<Vec<_>>();
    let (pages, whole) = (names(&pages.unwrap()), names(&whole.unwrap()));
    assert_eq!(pages.len(), 9);
    assert_eq!(pages, whole);

    session.close().await;
    assert!(session.get(ADMIN.to_owned(), Vec::new()).await.is_err());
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
        let session = LdapSession::connect(url.clone(), options).await.expect("bind");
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
        let session = LdapSession::connect(url.clone(), options)
            .await
            .expect("StartTLS and bind");
        assert_eq!(session.key_exchange().as_deref(), Some("X25519MLKEM768"));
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

/// Search controls (sort, virtual list view, extended DNs, size limit), DirSync, ranged retrieval, password change
/// and reset, and a tree delete, against the test server over a sealed NTLM session.
#[wasm_bindgen_test]
async fn search_controls_and_directory_helpers() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let options = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
        .package("ntlm".to_owned());
    let session = LdapSession::connect(url, options).await.expect("bind");
    let search = |options: SearchOptions| {
        (
            BASE.to_owned(),
            "sub".to_owned(),
            "(cn=User*)".to_owned(),
            vec!["cn".to_owned()],
            options,
        )
    };
    let cn = |result: &Object, i: u32| first(&Array::from(&get(result, "entries")).get(i), "cn").unwrap();

    // Sorted in reverse, then a window of a virtual list view.
    let (base, scope, filter, attributes, options) = search(SearchOptions::new().sort("-cn".to_owned()));
    let sorted = session
        .search_with(base, scope, filter, attributes, options)
        .await
        .unwrap();
    assert_eq!(Array::from(&get(&sorted, "entries")).length(), 9);
    assert_eq!(cn(&sorted, 0), "User8");
    let (base, scope, filter, attributes, options) = search(SearchOptions::new().sort("cn".to_owned()).vlv(1, 1, 4, 0));
    let window = session
        .search_with(base, scope, filter, attributes, options)
        .await
        .unwrap();
    assert_eq!(Array::from(&get(&window, "entries")).length(), 3);
    assert_eq!(cn(&window, 1), "User3");
    let vlv = get(&window, "vlv");
    assert_eq!(get(&vlv, "targetPosition").as_f64(), Some(4.0));
    assert_eq!(get(&vlv, "contentCount").as_f64(), Some(9.0));
    let (base, scope, filter, attributes, options) = search(SearchOptions::new().size_limit(2));
    assert!(
        session
            .search_with(base, scope, filter, attributes, options)
            .await
            .is_err()
    );

    // DirSync: everything the first time, then only what changed.
    let first_sync = session
        .dirsync(
            BASE.to_owned(),
            "(cn=User*)".to_owned(),
            vec!["cn".to_owned(), "description".to_owned()],
            None,
            0,
        )
        .await
        .unwrap();
    let synced = Array::from(&get(&first_sync, "entries"));
    assert_eq!(synced.length(), 9);
    let cookie = js_sys::Uint8Array::from(get(&first_sync, "cookie"));
    let suffix = (js_sys::Math::random() * 1e9) as u64;
    let change = Object::new();
    Reflect::set(&change, &"operation".into(), &"replace".into()).unwrap();
    Reflect::set(&change, &"attribute".into(), &"description".into()).unwrap();
    Reflect::set(&change, &"values".into(), &format!("sync {suffix}").into()).unwrap();
    let user5 = format!("CN=User5,CN=Users,{BASE}");
    session.modify(user5.clone(), Array::of1(&change)).await.unwrap();
    let next = session
        .dirsync(
            BASE.to_owned(),
            "(cn=User*)".to_owned(),
            vec!["cn".to_owned(), "description".to_owned()],
            Some(cookie),
            0,
        )
        .await
        .unwrap();
    let changed = Array::from(&get(&next, "entries"));
    assert_eq!(changed.length(), 1);
    assert!(
        get(&changed.get(0), "dn")
            .as_string()
            .unwrap()
            .eq_ignore_ascii_case(&user5)
    );

    // A container with a group and an account: ranged retrieval of the members, passwords, a tree delete.
    let container = format!("OU=Web{suffix},{BASE}");
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"organizationalUnit".into()).unwrap();
    session.add(container.clone(), attributes).await.unwrap();
    let members: Array = (0..9)
        .map(|i| JsValue::from(format!("CN=User{i},CN=Users,{BASE}")))
        .collect();
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"group".into()).unwrap();
    Reflect::set(&attributes, &"member".into(), &members).unwrap();
    let guid: Vec<u8> = (1..=16).collect();
    Reflect::set(
        &attributes,
        &"objectGUID".into(),
        &js_sys::Uint8Array::from(guid.as_slice()),
    )
    .unwrap();
    let group = format!("CN=Group,{container}");
    session.add(group.clone(), attributes).await.unwrap();
    let options = SearchOptions::new().extended_dn(false);
    let found = session
        .search_with(
            group.clone(),
            "base".to_owned(),
            "(objectClass=*)".to_owned(),
            vec!["1.1".to_owned()],
            options,
        )
        .await
        .unwrap();
    let dn = get(&Array::from(&get(&found, "entries")).get(0), "dn")
        .as_string()
        .unwrap();
    assert_eq!(dn, format!("<GUID=04030201-0605-0807-090a-0b0c0d0e0f10>;{group}"));
    let values = session.read_all_values(group, "member".to_owned()).await.unwrap();
    assert_eq!(values.length(), 9);

    let account = format!("CN=Account,{container}");
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"user".into()).unwrap();
    Reflect::set(&attributes, &"userPassword".into(), &"Old-p@ss1".into()).unwrap();
    session.add(account.clone(), attributes).await.unwrap();
    assert!(
        session
            .change_password(account.clone(), "wrong".to_owned(), "New-p@ss1".to_owned())
            .await
            .is_err()
    );
    session
        .change_password(account.clone(), "Old-p@ss1".to_owned(), "New-p@ss1".to_owned())
        .await
        .unwrap();
    session
        .reset_password(account.clone(), "Reset-p@ss1".to_owned(), true)
        .await
        .unwrap();
    // The reset took: the reset password is the old one of the next change.
    session
        .change_password(account, "Reset-p@ss1".to_owned(), "Other-p@ss1".to_owned())
        .await
        .unwrap();

    assert!(session.delete(container.clone()).await.is_err());
    session.delete_tree(container.clone()).await.unwrap();
    let (_, scope, filter, attributes, options) = search(SearchOptions::new());
    assert!(
        session
            .search_with(container, scope, filter, attributes, options)
            .await
            .is_err()
    );
    session.close().await.unwrap();
}

/// Batches of changes against the test server: applied together, or not at all when one fails.
#[wasm_bindgen_test]
async fn batches() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let options = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
        .package("ntlm".to_owned());
    let session = LdapSession::connect(url, options).await.expect("bind");
    let suffix = (js_sys::Math::random() * 1e9) as u64;
    let container = format!("OU=Batch{suffix},{BASE}");
    let contact = format!("CN=Contact,{container}");
    let operation = |pairs: &[(&str, JsValue)]| {
        let object = Object::new();
        for (name, value) in pairs {
            Reflect::set(&object, &JsValue::from_str(name), value).unwrap();
        }
        JsValue::from(object)
    };
    let add = |dn: &str, class: &str| {
        let attributes = Object::new();
        Reflect::set(&attributes, &"objectClass".into(), &class.into()).unwrap();
        operation(&[
            ("operation", "add".into()),
            ("dn", dn.into()),
            ("attributes", attributes.into()),
        ])
    };
    let describe = |dn: &str, text: &str| {
        let change = operation(&[
            ("operation", "replace".into()),
            ("attribute", "description".into()),
            ("values", text.into()),
        ]);
        let changes: Array = [change].into_iter().collect();
        operation(&[
            ("operation", "modify".into()),
            ("dn", dn.into()),
            ("changes", changes.into()),
        ])
    };
    let batch: Array = [add(&container, "organizationalUnit"), add(&contact, "contact")]
        .into_iter()
        .collect();
    session.batch(batch).await.unwrap();

    // The second operation fails: the first is not applied either.
    let batch: Array = [describe(&contact, "changed"), add(&contact, "contact")]
        .into_iter()
        .collect();
    let error = session.batch(batch).await.unwrap_err();
    let message = error.dyn_into::<js_sys::Error>().unwrap().message();
    assert!(String::from(message).starts_with("operation 1 failed"));
    let found = session
        .search(
            contact.clone(),
            "base".to_owned(),
            "(objectClass=*)".to_owned(),
            vec!["description".to_owned()],
            None,
        )
        .await
        .unwrap();
    assert!(get(&get(&found.get(0), "attributes"), "description").is_undefined());

    let batch: Array = [
        describe(&contact, "changed"),
        operation(&[("operation", "delete".into()), ("dn", contact.as_str().into())]),
    ]
    .into_iter()
    .collect();
    session.batch(batch).await.unwrap();
    session.delete(container).await.unwrap();
    session.close().await.unwrap();
}

/// Calls on one session at once (as `Promise.all` would run them), and a close while one is in flight: it
/// completes, and the session takes no more.
#[wasm_bindgen_test]
async fn concurrent_calls() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let options = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
        .package("ntlm".to_owned());
    let session = LdapSession::connect(url, options).await.expect("bind");
    let users = || {
        session.search(
            BASE.to_owned(),
            "sub".to_owned(),
            "(cn=User*)".to_owned(),
            vec!["cn".to_owned()],
            None,
        )
    };
    let (who, first, second) = futures_util::future::join3(session.who_am_i(), users(), users()).await;
    assert_eq!(who.unwrap(), format!("dn:{ADMIN}"));
    assert_eq!(first.unwrap().length(), 9);
    assert_eq!(second.unwrap().length(), 9);

    let (found, closed) = futures_util::future::join(users(), session.close()).await;
    assert_eq!(found.unwrap().length(), 9);
    closed.unwrap();
    assert!(session.who_am_i().await.is_err());
}

/// Binding again on a sealed session: a refused rebind leaves it anonymous and without security layer, and a
/// rebind with another mechanism seals it again.
#[wasm_bindgen_test]
async fn rebind() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let ntlm = |password: &str, mechanism: &str| {
        LdapOptions::new()
            .credentials("EXAMPLE\\admin".to_owned(), password.to_owned())
            .mechanism(mechanism.to_owned())
            .package("ntlm".to_owned())
    };
    let session = LdapSession::connect(url, ntlm("P@ssw0rd", "gss-spnego"))
        .await
        .expect("bind");
    assert!(session.has_security_layer());

    assert!(session.rebind(ntlm("wrong", "gss-spnego")).await.is_err());
    assert!(!session.has_security_layer());
    assert_eq!(session.who_am_i().await.unwrap(), "");

    session.rebind(ntlm("P@ssw0rd", "sicily")).await.unwrap();
    assert!(session.has_security_layer());
    assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    // Over /jet/fwd/tcp, a simple rebind is refused before anything is sent: the session goes on.
    let simple = ntlm("P@ssw0rd", "simple");
    assert!(session.rebind(simple).await.is_err());
    assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    session.close().await.unwrap();
}

/// Waits `ms` milliseconds (`setTimeout`).
async fn sleep(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        let set_timeout: js_sys::Function = get(&js_sys::global(), "setTimeout").dyn_into().unwrap();
        set_timeout.call2(&JsValue::NULL, &resolve, &ms.into()).unwrap();
    });
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

/// A generic extended operation (who am I), one the server does not know, and change notification searches
/// beside the session's other operations, which see an entry added, changed and deleted under their base.
#[wasm_bindgen_test]
async fn extended_operations_and_change_notifications() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let options = || {
        LdapOptions::new()
            .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
            .package("ntlm".to_owned())
    };
    let session = LdapSession::connect(url.clone(), options()).await.expect("bind");
    let response = session
        .extended("1.3.6.1.4.1.4203.1.11.3".to_owned(), None)
        .await
        .unwrap();
    let value = js_sys::Uint8Array::new(&get(&response, "value")).to_vec();
    assert_eq!(String::from_utf8(value).unwrap(), format!("dn:{ADMIN}"));
    assert!(session.extended("1.2.3.4".to_owned(), None).await.is_err());

    let suffix = (js_sys::Math::random() * 1e9) as u64;
    let container = format!("OU=Watch{suffix},{BASE}");
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"organizationalUnit".into()).unwrap();
    session.add(container.clone(), attributes).await.unwrap();

    let watch = session
        .watch(
            container.clone(),
            "one".to_owned(),
            "(objectClass=*)".to_owned(),
            vec!["description".to_owned()],
        )
        .await
        .unwrap();
    // The session runs other operations meanwhile.
    assert_eq!(session.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    // The server registers the search once it reads it.
    sleep(300).await;

    let contact = format!("CN=Contact,{container}");
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"contact".into()).unwrap();
    session.add(contact.clone(), attributes).await.unwrap();
    let entry = watch.next().await.unwrap();
    assert_eq!(get(&entry, "dn").as_string().unwrap(), contact);

    let change = Object::new();
    Reflect::set(&change, &"operation".into(), &"replace".into()).unwrap();
    Reflect::set(&change, &"attribute".into(), &"description".into()).unwrap();
    Reflect::set(&change, &"values".into(), &"watched".into()).unwrap();
    let changes: Array = [JsValue::from(change)].into_iter().collect();
    session.modify(contact.clone(), changes).await.unwrap();
    let entry = watch.next().await.unwrap();
    assert_eq!(first(&entry, "description").as_deref(), Some("watched"));

    // Two watches on the connection, then the session closes before them: the last one closes the connection.
    let other = session
        .watch(
            container.clone(),
            "one".to_owned(),
            "(objectClass=*)".to_owned(),
            Vec::new(),
        )
        .await
        .unwrap();
    // Closed while `next()` waits, which then gives `null`.
    let (last, closed) = futures_util::future::join(watch.next(), async {
        sleep(100).await;
        watch.close().await
    })
    .await;
    closed.unwrap();
    assert!(last.unwrap().is_null());
    assert!(watch.next().await.is_err());
    session.delete_tree(container).await.unwrap();
    session.close().await.unwrap();
    assert!(other.next().await.unwrap().is_object(), "the tree delete");
    other.close().await.unwrap();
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
    assert!(LdapSession::connect(url.clone(), simple).await.is_err());
}

/// What JavaScript passes without a type check is refused, instead of a promise that never settles.
#[wasm_bindgen_test]
async fn missing_arguments() {
    let Some(url) = env("IRONLDAP_WEB_TEST_URL") else {
        return;
    };
    let options = LdapOptions::new()
        .credentials("EXAMPLE\\admin".to_owned(), "P@ssw0rd".to_owned())
        .package("ntlm".to_owned());
    let session = LdapSession::connect(url, options).await.unwrap();
    for operation in ["add", "modify"] {
        let object = Object::new();
        Reflect::set(&object, &"operation".into(), &operation.into()).unwrap();
        Reflect::set(&object, &"dn".into(), &ADMIN.into()).unwrap();
        let operations: Array = [JsValue::from(object)].into_iter().collect();
        assert!(session.batch(operations).await.is_err(), "{operation}");
    }
    let undefined = || JsValue::UNDEFINED;
    assert!(session.batch(undefined().unchecked_into()).await.is_err());
    assert!(
        session
            .modify(ADMIN.to_owned(), undefined().unchecked_into())
            .await
            .is_err()
    );
    assert!(
        session
            .add(ADMIN.to_owned(), undefined().unchecked_into())
            .await
            .is_err()
    );
    // One value, not the last of several.
    let two: Array = [JsValue::from("Other"), JsValue::from("Admin")].into_iter().collect();
    assert!(
        session
            .compare(ADMIN.to_owned(), "cn".to_owned(), two.into())
            .await
            .is_err()
    );
    assert!(
        session
            .compare(ADMIN.to_owned(), "cn".to_owned(), "Admin".into())
            .await
            .unwrap()
    );
    session.close().await.unwrap();
}

/// The web services of a domain controller, with Kerberos through the KDC proxy and with NTLM. This only reads.
#[wasm_bindgen_test]
async fn web_services_of_a_domain_controller() {
    let (Some(url), Some(user), Some(password), Some(server), Some(kdc_proxy)) = (
        env("IRONLDAP_WEB_TEST_LIVE_ADWS_URL"),
        env("IRONLDAP_WEB_TEST_USER"),
        env("IRONLDAP_WEB_TEST_PASSWORD"),
        env("IRONLDAP_WEB_TEST_SERVER"),
        env("IRONLDAP_WEB_TEST_KDC_PROXY"),
    ) else {
        return;
    };
    for package in ["kerberos", "negotiate", "ntlm"] {
        let options = LdapOptions::new()
            .credentials(user.clone(), password.clone())
            .package(package.to_owned())
            .kdc_proxy_url(kdc_proxy.clone())
            .server_name(server.clone());
        let session = AdwsSession::connect(url.clone(), url.clone(), options)
            .await
            .unwrap_or_else(|error| panic!("{package}: {error:?}"));
        let root = session
            .get(String::new(), vec!["defaultNamingContext".to_owned()])
            .await;
        let base = first(&root.unwrap(), "defaultNamingContext").unwrap();
        let search = |page_size| {
            session.search(
                base.clone(),
                "sub".to_owned(),
                "(objectCategory=person)".to_owned(),
                vec!["cn".to_owned(), "objectSid".to_owned()],
                page_size,
            )
        };
        let users = search(Some(5)).await.unwrap();
        assert!(users.length() > 5, "{package}: more than a page");
        assert_eq!(users.length(), search(None).await.unwrap().length());
        let dn = get(&users.get(0), "dn").as_string().unwrap();
        let user = session.get(dn.clone(), vec!["objectSid".to_owned()]).await.unwrap();
        assert_eq!(get(&user, "dn").as_string(), Some(dn));
        let sid = Array::from(&get(&get(&user, "attributes"), "objectSid")).get(0);
        assert!(sid.is_instance_of::<js_sys::Uint8Array>(), "{package}: a SID is bytes");
        session.close().await;
    }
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
        let session = LdapSession::connect(url.clone(), options).await.expect("Kerberos bind");
        assert!(session.has_security_layer());
        let identity = session.who_am_i().await.unwrap();
        assert!(identity.starts_with("u:"), "{identity}");
        let root = session.root_dse().await.unwrap();
        let base = first(&root, "defaultNamingContext").unwrap();
        let users = session
            .search(
                base.clone(),
                "sub".to_owned(),
                "(objectCategory=person)".to_owned(),
                vec!["cn".to_owned()],
                Some(5),
            )
            .await
            .unwrap();
        assert!(users.length() > 5, "{}", users.length());
        if mechanism == "gss-spnego" {
            live_search_controls(&session, &base).await;
            live_watches_and_concurrent_calls(&session, &base).await;
        }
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
        let session = LdapSession::connect(url.clone(), options)
            .await
            .expect("StartTLS and bind");
        assert!(!session.has_security_layer());
        let identity = session.who_am_i().await.unwrap();
        assert!(identity.starts_with("u:"), "{identity}");
        session.close().await.unwrap();
    }
}

/// Calls at once on a sealed session to a domain controller, a change notification search beside them that sees
/// an add and a modify under a temporary organizational unit, and the domain controller's limit of 5 notification
/// searches per connection (`MaxNotificationPerConn`): the 6th is refused.
async fn live_watches_and_concurrent_calls(session: &LdapSession, base: &str) {
    let people = || {
        session.search(
            base.to_owned(),
            "sub".to_owned(),
            "(objectCategory=person)".to_owned(),
            vec!["cn".to_owned()],
            Some(5),
        )
    };
    let (who, one, two) = futures_util::future::join3(session.who_am_i(), people(), people()).await;
    assert!(who.unwrap().starts_with("u:"));
    assert_eq!(one.unwrap().length(), two.unwrap().length());

    let unit = format!("OU=ildweb{},{base}", (js_sys::Math::random() * 1e9) as u64);
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"organizationalUnit".into()).unwrap();
    session.add(unit.clone(), attributes).await.unwrap();
    let watch = || {
        session.watch(
            unit.clone(),
            "one".to_owned(),
            "(objectClass=*)".to_owned(),
            vec!["description".to_owned()],
        )
    };
    let watcher = watch().await.unwrap();
    sleep(500).await;
    let contact = format!("CN=Contact,{unit}");
    let attributes = Object::new();
    Reflect::set(&attributes, &"objectClass".into(), &"contact".into()).unwrap();
    session.add(contact.clone(), attributes).await.unwrap();
    let entry = watcher.next().await.unwrap();
    assert!(get(&entry, "dn").as_string().unwrap().eq_ignore_ascii_case(&contact));
    let change = Object::new();
    Reflect::set(&change, &"operation".into(), &"replace".into()).unwrap();
    Reflect::set(&change, &"attribute".into(), &"description".into()).unwrap();
    Reflect::set(&change, &"values".into(), &"watched".into()).unwrap();
    let changes: Array = [JsValue::from(change)].into_iter().collect();
    session.modify(contact, changes).await.unwrap();
    let entry = watcher.next().await.unwrap();
    assert_eq!(first(&entry, "description").as_deref(), Some("watched"));

    // Four more are accepted; the 6th ends at once.
    let mut others = Vec::new();
    for _ in 0..4 {
        others.push(watch().await.unwrap());
    }
    let sixth = watch().await.unwrap();
    let error = sixth.next().await.unwrap_err();
    let message = error.dyn_into::<js_sys::Error>().unwrap().message();
    assert!(String::from(message).contains("00002024"), "not the notification limit");
    sixth.close().await.unwrap();
    for other in others {
        other.close().await.unwrap();
    }
    watcher.close().await.unwrap();
    session.delete_tree(unit).await.unwrap();
}

/// The search controls and helpers against a domain controller: a virtual list view, an extended DN, the owner,
/// group and DACL of a security descriptor, a DirSync (of `name`: a DirSync of `cn` alone, the RDN attribute,
/// returns next to nothing), and the members of `Administrators` through ranged
/// retrieval.
async fn live_search_controls(session: &LdapSession, base: &str) {
    let people = || "(objectCategory=person)".to_owned();
    let options = SearchOptions::new().sort("cn".to_owned()).vlv(0, 2, 1, 0);
    let window = session
        .search_with(
            base.to_owned(),
            "sub".to_owned(),
            people(),
            vec!["cn".to_owned()],
            options,
        )
        .await
        .unwrap();
    assert_eq!(Array::from(&get(&window, "entries")).length(), 3);
    let count = get(&get(&window, "vlv"), "contentCount").as_f64().unwrap();
    assert!(count > 5.0, "{count}");

    let options = SearchOptions::new().extended_dn(false).sd_flags(7);
    let found = session
        .search_with(
            base.to_owned(),
            "base".to_owned(),
            "(objectClass=*)".to_owned(),
            vec!["nTSecurityDescriptor".to_owned()],
            options,
        )
        .await
        .unwrap();
    let entry = Array::from(&get(&found, "entries")).get(0);
    let dn = get(&entry, "dn").as_string().unwrap();
    assert!(dn.starts_with("<GUID=") && dn.contains(";<SID=S-1-5-21-"), "{dn}");
    let descriptor = Array::from(&get(&get(&entry, "attributes"), "nTSecurityDescriptor")).get(0);
    assert!(descriptor.is_instance_of::<js_sys::Uint8Array>());

    let synced = session
        .dirsync(base.to_owned(), people(), vec!["name".to_owned()], None, 0)
        .await
        .unwrap();
    assert!(Array::from(&get(&synced, "entries")).length() > 5);
    assert!(js_sys::Uint8Array::from(get(&synced, "cookie")).length() > 0);

    let administrators = format!("CN=Administrators,CN=Builtin,{base}");
    let members = session
        .read_all_values(administrators, "member".to_owned())
        .await
        .unwrap();
    assert!(members.length() > 0);
}
