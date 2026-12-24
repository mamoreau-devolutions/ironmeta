//! The client against the server of the crate, in memory with NTLM at packet privacy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unused_crate_dependencies)]

use std::sync::Arc;

use ironmsrpc_iisa::server::{IisStore, Node, application_pools, sites};
use ironmsrpc_iisa::{
    APPHOST, APPLICATION_POOLS, IdentityPlace, IisAdmin, PoolIdentity, RunState, SITES, Value, hresult,
};
use ironmsrpc_server::dcom::DcomServer;
use ironmsrpc_server::{ConnectionConfig, Server, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{ByteStream, Connecting, Connector, Error};

const DOCUMENTS: &str = "system.webServer/defaultDocument";

fn store() -> Arc<IisStore> {
    let store = IisStore::new();
    store.set_section(
        APPLICATION_POOLS,
        APPHOST,
        application_pools()
            .add("add", |pool| pool.set("name", "DefaultAppPool"))
            .add("add", |pool| {
                pool.set("name", "Intranet").edit("processModel", |process| {
                    process
                        .set("identityType", "SpecificUser")
                        .set("userName", r"EXAMPLE\svc-web")
                        .set("password", "old secret")
                })
            }),
    );
    store.set_section(
        SITES,
        APPHOST,
        sites().add("site", |site| {
            site.set("name", "Default Web Site")
                .set("id", 1u32)
                .edit("bindings", |bindings| {
                    bindings.add("binding", |binding| {
                        binding.set("protocol", "http").set("bindingInformation", "*:80:")
                    })
                })
                .add("application", |application| {
                    application
                        .set("path", "/")
                        .set("applicationPool", "DefaultAppPool")
                        .add("virtualDirectory", |directory| {
                            directory.set("path", "/").set("physicalPath", r"C:\inetpub\wwwroot")
                        })
                        .add("virtualDirectory", |directory| {
                            directory
                                .set("path", "/files")
                                .set("physicalPath", r"\\files\web")
                                .set("userName", "svc-web@example.com")
                                .set("password", "old secret")
                        })
                })
        }),
    );
    store.set_section(
        DOCUMENTS,
        APPHOST,
        Node::new("defaultDocument").with("enabled", true).with_child(
            Node::new("files")
                .with_items(Node::new("add").with("value", ""))
                .add("add", |file| file.set("value", "default.htm")),
        ),
    );
    store
}

/// The server in memory, at whatever port the client asks for.
struct InMemory {
    server: Server,
    /// Kept here: the objects refer to it weakly.
    _dcom: Arc<DcomServer>,
}

impl Connector for InMemory {
    fn connect<'a>(&'a self, _host: &'a str, _port: u16) -> Connecting<'a> {
        let (client, stream) = tokio::io::duplex(0x1_0000);
        let server = self.server.clone();
        tokio::spawn(async move { server.serve_stream(stream).await });
        Box::pin(async move { Ok(Box::new(client) as Box<dyn ByteStream>) })
    }
}

/// A client of a server of `store`.
fn serve(store: &Arc<IisStore>) -> DcomClient {
    let dcom = store.server();
    dcom.set_endpoint("testserver", 49_152);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = Server::new(Services::new(dcom.services()), config);
    let mut credentials = Credentials::new(r"EXAMPLE\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    DcomClient::new("testserver.invalid", credentials).with_connector(Arc::new(InMemory { server, _dcom: dcom }))
}

fn status<T: core::fmt::Debug>(result: Result<T, Error>) -> u32 {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("not a status: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pools_and_sites() {
    let store = store();
    let iis = IisAdmin::connect_read_only(&serve(&store)).await.unwrap();
    let pools = iis.application_pools().await.unwrap();
    assert_eq!(pools.len(), 2);
    assert_eq!(pools[0].name, "DefaultAppPool");
    assert_eq!(pools[0].identity, PoolIdentity::ApplicationPoolIdentity);
    assert_eq!(pools[0].state, RunState::Started);
    assert_eq!(pools[0].pipeline_mode, "Integrated");
    assert_eq!(
        pools[1].identity,
        PoolIdentity::SpecificUser(String::from(r"EXAMPLE\svc-web"))
    );

    let sites = iis.sites().await.unwrap();
    assert_eq!(sites[0].name, "Default Web Site");
    assert_eq!(sites[0].id, 1);
    assert_eq!(sites[0].bindings, [(String::from("http"), String::from("*:80:"))]);

    let directories = iis.virtual_directories().await.unwrap();
    assert_eq!(directories.len(), 2);
    assert_eq!(directories[1].physical_path, r"\\files\web");
    assert_eq!(directories[1].application_pool, "DefaultAppPool");

    // The read-only manager changes nothing.
    let pool = IdentityPlace::ApplicationPool(String::from("Intranet"));
    assert_eq!(
        status(iis.set_password(&pool, "new secret").await),
        hresult::LOCK_VIOLATION
    );
    assert!(iis.commit().await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_password_of_an_account() {
    let store = store();
    let dcom = serve(&store);
    let iis = IisAdmin::connect(&dcom).await.unwrap();
    assert_eq!(iis.manager().commit_path().await.unwrap(), APPHOST);
    let uses = iis.identities().await.unwrap();
    assert_eq!(uses.len(), 2);
    assert_eq!(uses[0].place, IdentityPlace::ApplicationPool(String::from("Intranet")));
    assert_eq!(uses[1].user_name, "svc-web@example.com");
    for used in &uses {
        iis.set_password(&used.place, "new secret").await.unwrap();
    }

    let pool_password = || {
        let pools = store.section(APPLICATION_POOLS, APPHOST).unwrap();
        let pool = pools.item("name", "Intranet").unwrap();
        pool.child("processModel").unwrap().value("password").cloned().unwrap()
    };
    assert!(pool_password() == Value::from("old secret"), "nothing is written yet");
    iis.commit().await.unwrap();
    assert!(pool_password() == Value::from("new secret"));
    let sites = store.section(SITES, APPHOST).unwrap();
    let application = sites.items.as_ref().unwrap()[0].item("path", "/").unwrap();
    let files = application.item("path", "/files").unwrap();
    assert!(files.value("password") == Some(&Value::from("new secret")));

    // Another account, then none.
    let place = IdentityPlace::ApplicationPool(String::from("defaultapppool"));
    iis.set_identity(&place, r"EXAMPLE\other", "another").await.unwrap();
    iis.commit().await.unwrap();
    let pools = iis.application_pools().await.unwrap();
    assert_eq!(
        pools[0].identity,
        PoolIdentity::SpecificUser(String::from(r"EXAMPLE\other"))
    );
    iis.set_system_identity("DefaultAppPool", &PoolIdentity::NetworkService)
        .await
        .unwrap();
    iis.commit().await.unwrap();
    assert_eq!(
        iis.application_pools().await.unwrap()[0].identity,
        PoolIdentity::NetworkService
    );
    iis.set_password(&IdentityPlace::ApplicationPoolDefaults, "x")
        .await
        .unwrap();

    // The defaults use an account only as long as they are of a specific user: its name may stay there after that.
    let place = IdentityPlace::ApplicationPoolDefaults;
    iis.set_identity(&place, r"EXAMPLE\left", "x").await.unwrap();
    let is_used = async || iis.identities().await.unwrap().iter().any(|u| u.place == place);
    assert!(is_used().await);
    let pools = iis.section(APPLICATION_POOLS, APPHOST).await.unwrap();
    let defaults = pools.element("applicationPoolDefaults").await.unwrap();
    let kind = defaults
        .element("processModel")
        .await
        .unwrap()
        .property("identityType")
        .await;
    kind.unwrap()
        .set_value(&"ApplicationPoolIdentity".into())
        .await
        .unwrap();
    assert!(!is_used().await);

    let nowhere = IdentityPlace::VirtualDirectory {
        site: String::from("Default Web Site"),
        application: String::from("/"),
        path: String::from("/missing"),
    };
    assert_eq!(
        status(iis.set_password(&nowhere, "new secret").await),
        hresult::INVALID_INDEX
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_never_shown() {
    let store = store();
    let iis = IisAdmin::connect(&serve(&store)).await.unwrap();
    let pools = iis.section(APPLICATION_POOLS, APPHOST).await.unwrap();
    let pool = pools.collection().await.unwrap().unwrap().item(1).await.unwrap();
    let process = pool.element("processModel").await.unwrap();
    let password = process.property("password").await.unwrap();
    let value = password.value().await.unwrap();
    assert!(value == Value::from("old secret"));
    assert_eq!(
        password.metadata("isPropertyEncrypted").await.unwrap(),
        Value::Bool(true)
    );
    let values = IisAdmin::values(&process).await.unwrap();
    // A value that the server refuses is not in the error either.
    let kind = process.property("identityType").await.unwrap();
    let error = kind.set_value(&Value::from("old secret")).await.unwrap_err();
    for shown in [
        format!("{value:?} {values:?} {password:?} {iis:?}"),
        format!("{error} {error:?}"),
        format!("{store:?}"),
    ] {
        assert!(!shown.contains("secret"), "{shown}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn start_stop_and_recycle() {
    let store = store();
    let iis = IisAdmin::connect(&serve(&store)).await.unwrap();
    iis.recycle_pool("intranet").await.unwrap();
    assert_eq!(status(iis.start_pool("Intranet").await), hresult::ALREADY_RUNNING);
    iis.stop_pool("Intranet").await.unwrap();
    assert_eq!(iis.application_pools().await.unwrap()[1].state, RunState::Stopped);
    assert_eq!(status(iis.recycle_pool("Intranet").await), hresult::NOT_ACTIVE);
    iis.start_pool("Intranet").await.unwrap();
    iis.stop_site("Default Web Site").await.unwrap();
    assert_eq!(iis.sites().await.unwrap()[0].state, RunState::Stopped);
    iis.start_site("Default Web Site").await.unwrap();
    assert_eq!(status(iis.recycle_pool("Missing").await), hresult::INVALID_INDEX);
    let executed = store.executed();
    let methods: Vec<_> = executed.iter().map(|(method, _)| method.as_str()).collect();
    assert_eq!(methods, ["Recycle", "Stop", "Start", "Stop", "Start"]);
    assert_eq!(executed[0].1, "Intranet");
}

#[tokio::test(flavor = "multi_thread")]
async fn any_section() {
    let store = store();
    let dcom = serve(&store);
    let iis = IisAdmin::connect(&dcom).await.unwrap();
    let site = "MACHINE/WEBROOT/APPHOST/Default Web Site";
    let documents = iis.section(DOCUMENTS, site).await.unwrap();
    assert_eq!(documents.name().await.unwrap(), "defaultDocument");
    let enabled = documents.property("enabled").await.unwrap();
    assert_eq!(enabled.metadata("isDefaultValue").await.unwrap(), Value::Bool(true));
    enabled.set_value(&false.into()).await.unwrap();
    assert_eq!(enabled.string_value().await.unwrap(), "false");
    assert_eq!(
        status(enabled.set_value(&"perhaps".into()).await),
        hresult::INVALID_DATA
    );
    assert_eq!(
        status(iis.manager().set_commit_path(site).await),
        hresult::FILE_CHECKED_OUT
    );

    let children = documents.child_elements().await.unwrap();
    assert_eq!(children.len(), 1);
    assert!(documents.collection().await.unwrap().is_none());
    let files = children[0].collection().await.unwrap().unwrap();
    let file = files.create("add").await.unwrap();
    file.property("value")
        .await
        .unwrap()
        .set_value(&"index.htm".into())
        .await
        .unwrap();
    files.add(&file, Some(0)).await.unwrap();
    assert_eq!(status(files.add(&file, None).await), hresult::ALREADY_EXISTS);
    assert_eq!(files.len().await.unwrap(), 2);
    files.delete(1).await.unwrap();
    assert_eq!(status(files.item(1).await), hresult::INVALID_INDEX);
    iis.commit().await.unwrap();

    // Only that site has it.
    let committed = store.section(DOCUMENTS, site).unwrap();
    assert_eq!(committed.value("enabled"), Some(&Value::Bool(false)));
    let names = committed.child("files").unwrap();
    assert!(names.item("value", "index.htm").is_some() && names.item("value", "default.htm").is_none());
    let server = store.section(DOCUMENTS, APPHOST).unwrap();
    assert_eq!(server.value("enabled"), Some(&Value::Bool(true)));

    let sections = iis.manager().metadata("availableSections").await.unwrap();
    assert!(
        sections
            .as_str()
            .unwrap()
            .contains("system.applicationhost/applicationpools")
    );
    assert_eq!(
        status(iis.section("missing", APPHOST).await.map(drop)),
        hresult::FILE_NOT_FOUND
    );
}
