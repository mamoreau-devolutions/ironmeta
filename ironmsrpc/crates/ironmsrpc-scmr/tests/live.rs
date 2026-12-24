//! Live tests against a Windows server; one of them creates and deletes a demand-start service named
//! `ironmsrpc-test-<pid>` that never runs, another one a service `ironmsrpc-restart-<pid>` that runs the program of the
//! RPC locator, which Windows has and which does nothing: both only if
//! `IRONMSRPC_TEST_CREATE_SERVICES` is 1. A third changes the account of the service that `IRONMSRPC_TEST_SERVICE` names. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. The TCP test also needs
//! `IRONMSRPC_TEST_SCMR_TCP=1`: Windows Firewall blocks svcctl's dynamic port unless the "Remote Service
//! Management (RPC)" rule is enabled.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use ironmsrpc_scmr::{
    ConfigInfo, NewService, SVCCTL, ScmClient, ServiceConfigChange, ServicePassword, access, control, current_state,
    error, error_control, security_information, service_state, service_type, start_type,
};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::ndr::ContextHandle;
use ironmsrpc_tokio::{Error, RpcClient, Transport, epm, smb, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn settings() -> Option<(String, String, String)> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    Some((server, env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?))
}

async fn exercise<T: Transport>(scm: &ScmClient<T>) {
    let manager = scm
        .open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_ENUMERATE_SERVICE)
        .await
        .expect("ROpenSCManagerW");
    let services = scm
        .enum_services(&manager, service_type::WIN32, service_state::ALL)
        .await
        .expect("REnumServicesStatusW");
    assert!(services.len() > 50, "only {} services", services.len());
    // The RPC endpoint mapper runs on every Windows host.
    let rpcss = services
        .iter()
        .find(|s| s.service_name.eq_ignore_ascii_case("RpcSs"))
        .expect("RpcSs");
    assert_eq!(rpcss.status.current_state, current_state::RUNNING);

    let service = scm
        .open_service(
            &manager,
            "RpcSs",
            access::SERVICE_QUERY_STATUS | access::SERVICE_QUERY_CONFIG | access::SERVICE_ENUMERATE_DEPENDENTS,
        )
        .await
        .expect("ROpenServiceW");
    let status = scm.query_status(&service).await.expect("RQueryServiceStatus");
    assert_eq!(status.current_state, current_state::RUNNING);
    let config = scm.query_config(&service).await.expect("RQueryServiceConfigW");
    assert!(config.binary_path_name.to_ascii_lowercase().contains("svchost"));
    assert!(!config.display_name.is_empty());
    let process = scm.query_status_process(&service).await.expect("RQueryServiceStatusEx");
    assert_eq!(process.status.current_state, current_state::RUNNING);
    assert_ne!(process.process_id, 0);
    let description = scm
        .description(&service)
        .await
        .expect("RQueryServiceConfig2W description");
    assert!(description.is_some_and(|d| d.len() > 20));
    assert!(
        !scm.delayed_auto_start(&service)
            .await
            .expect("RQueryServiceConfig2W delayed")
    );
    // Many services need RPC: some of them run.
    let dependents = scm
        .dependent_services(&service, service_state::ACTIVE)
        .await
        .expect("REnumDependentServicesW");
    assert!(!dependents.is_empty());
    scm.close(&service).await.expect("close the service");

    let display = scm
        .display_name(&manager, "RpcSs")
        .await
        .expect("RGetServiceDisplayNameW");
    assert_eq!(display, config.display_name);
    let key = scm.key_name(&manager, &display).await.expect("RGetServiceKeyNameW");
    assert!(key.eq_ignore_ascii_case("RpcSs"), "{key}");

    let missing = scm
        .open_service(&manager, "NoSuchService", access::SERVICE_QUERY_STATUS)
        .await;
    assert!(matches!(missing, Err(Error::Status { status: 1060, .. })));
    scm.close(&manager).await.expect("close the manager");
}

#[tokio::test(flavor = "multi_thread")]
async fn services_over_tcp() {
    let Some((server, user, password)) = settings() else {
        return;
    };
    if env("IRONMSRPC_TEST_SCMR_TCP").is_none() {
        return;
    }
    let binder = sspi_binder(
        BindConfig::new(vec![SVCCTL]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = epm::connect_tcp_mapped(&server, SVCCTL, binder)
        .await
        .expect("bind svcctl");
    exercise(&ScmClient::new(rpc)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn services_over_named_pipe() {
    let Some((server, user, password)) = settings() else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    // The SMB session authenticates the pipe: the RPC layer needs none.
    let binder = ironmsrpc_tokio::connector::Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, ironmsrpc_scmr::PIPE, binder)
        .await
        .expect("bind svcctl");
    let scm = ScmClient::new(rpc);
    exercise(&scm).await;
    scm.into_rpc().close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn create_control_and_delete_over_named_pipe() {
    // It creates a service, so the variables of the lab alone are not enough.
    if env("IRONMSRPC_TEST_CREATE_SERVICES").as_deref() != Some("1") {
        return;
    }
    let Some((server, user, password)) = settings() else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = ironmsrpc_tokio::connector::Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let scm = ScmClient::new(
        RpcClient::connect_pipe(&ipc, ironmsrpc_scmr::PIPE, binder)
            .await
            .expect("bind svcctl"),
    );
    let manager = scm
        .open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_CREATE_SERVICE)
        .await
        .expect("ROpenSCManagerW");

    // Starting a running service and interrogating it change nothing.
    let rpcss = scm
        .open_service(&manager, "RpcSs", access::SERVICE_START | access::SERVICE_INTERROGATE)
        .await
        .expect("open RpcSs");
    let started = scm.start_service(&rpcss, &[]).await;
    assert!(
        matches!(
            started,
            Err(Error::Status {
                status: error::SERVICE_ALREADY_RUNNING,
                ..
            })
        ),
        "{started:?}"
    );
    let status = scm
        .control_service(&rpcss, control::INTERROGATE)
        .await
        .expect("RControlService");
    assert_eq!(status.current_state, current_state::RUNNING);
    scm.close(&rpcss).await.expect("close RpcSs");

    let name = format!("ironmsrpc-test-{}", std::process::id());
    let created = scm
        .create_service(
            &manager,
            &NewService {
                service_name: &name,
                display_name: Some("ironmsrpc live test"),
                service_type: service_type::WIN32_OWN_PROCESS,
                start_type: start_type::DEMAND_START,
                error_control: error_control::IGNORE,
                binary_path_name: r"%SystemRoot%\System32\cmd.exe /c exit 0",
                service_start_name: None,
                password: None,
            },
            access::SERVICE_QUERY_CONFIG
                | access::SERVICE_CHANGE_CONFIG
                | access::SERVICE_QUERY_STATUS
                | access::READ_CONTROL
                | access::WRITE_DAC
                | access::DELETE,
        )
        .await
        .expect("RCreateServiceW");
    let changed = scm
        .change_config(
            &created,
            &ServiceConfigChange {
                start_type: start_type::DISABLED,
                display_name: Some("ironmsrpc live test (changed)"),
                ..ServiceConfigChange::default()
            },
        )
        .await;
    let described = scm
        .change_config2(
            &created,
            &ConfigInfo::description(Some("Created by a test; safe to delete.")),
        )
        .await;
    // The DACL, read, written back as it is, read again.
    let dacl = scm.object_security(&created, security_information::DACL).await;
    let rewritten = match &dacl {
        Ok(dacl) => Some(
            scm.set_object_security(&created, security_information::DACL, dacl)
                .await,
        ),
        Err(_) => None,
    };
    let dacl_again = scm.object_security(&created, security_information::DACL).await;
    let config = scm.query_config(&created).await;
    let description = scm.description(&created).await;
    let status = scm.query_status(&created).await;
    // Delete first, so that a failed check leaves nothing behind.
    scm.delete_service(&created).await.expect("RDeleteService");
    scm.close(&created).await.expect("close the new service");
    let dacl = dacl.expect("RQueryServiceObjectSecurity");
    assert_eq!(dacl[0], 1, "revision");
    // SE_SELF_RELATIVE and SE_DACL_PRESENT.
    assert_eq!(u16::from_le_bytes([dacl[2], dacl[3]]) & 0x8004, 0x8004, "{dacl:02x?}");
    rewritten
        .expect("a DACL to write back")
        .expect("RSetServiceObjectSecurity");
    assert_eq!(dacl_again.expect("RQueryServiceObjectSecurity again"), dacl);
    changed.expect("RChangeServiceConfigW");
    described.expect("RChangeServiceConfig2W");
    let config = config.expect("RQueryServiceConfigW");
    assert_eq!(config.display_name, "ironmsrpc live test (changed)");
    assert_eq!(config.start_type, start_type::DISABLED);
    assert_eq!(
        description.expect("RQueryServiceConfig2W").as_deref(),
        Some("Created by a test; safe to delete.")
    );
    assert!(config.binary_path_name.ends_with("cmd.exe /c exit 0"), "{config:?}");
    assert_eq!(
        status.expect("RQueryServiceStatus").current_state,
        current_state::STOPPED
    );
    let gone = scm.open_service(&manager, &name, access::SERVICE_QUERY_STATUS).await;
    assert!(
        matches!(
            gone,
            Err(Error::Status {
                status: error::SERVICE_DOES_NOT_EXIST,
                ..
            })
        ),
        "{gone:?}"
    );
    scm.close(&manager).await.expect("close the manager");
    scm.into_rpc().close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_over_named_pipe() {
    // It creates a service, so the variables of the lab alone are not enough.
    if env("IRONMSRPC_TEST_CREATE_SERVICES").as_deref() != Some("1") {
        return;
    }
    let Some((server, user, password)) = settings() else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = ironmsrpc_tokio::connector::Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let scm = ScmClient::new(
        RpcClient::connect_pipe(&ipc, ironmsrpc_scmr::PIPE, binder)
            .await
            .expect("bind svcctl"),
    );
    let manager = scm
        .open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_CREATE_SERVICE)
        .await
        .expect("ROpenSCManagerW");
    let name = format!("ironmsrpc-restart-{}", std::process::id());
    let service = scm
        .create_service(
            &manager,
            &NewService {
                service_name: &name,
                display_name: Some("ironmsrpc live test"),
                service_type: service_type::WIN32_OWN_PROCESS,
                start_type: start_type::DEMAND_START,
                error_control: error_control::IGNORE,
                binary_path_name: r"%SystemRoot%\System32\locator.exe",
                service_start_name: None,
                password: None,
            },
            access::SERVICE_ALL_ACCESS,
        )
        .await
        .expect("RCreateServiceW");

    let time = Duration::from_secs(60);
    let started = scm.restart_service(&manager, &name, time).await;
    let first = scm.query_status_process(&service).await;
    let restarted = scm.restart_service(&manager, &name, time).await;
    let second = scm.query_status_process(&service).await;
    let stopped = scm.stop_with_dependents(&manager, &name, time).await;
    let status = scm.wait_for_state(&service, current_state::STOPPED, time).await;
    // Delete first, so that a failed check leaves nothing behind.
    scm.delete_service(&service).await.expect("RDeleteService");
    scm.close(&service).await.expect("close the new service");

    started.expect("the first start");
    restarted.expect("restart");
    assert!(stopped.expect("stop").is_empty());
    status.expect("stopped");
    let (first, second) = (first.expect("status"), second.expect("status"));
    assert_eq!(second.status.current_state, current_state::RUNNING);
    assert_ne!(first.process_id, second.process_id);
    scm.close(&manager).await.expect("close the manager");
    scm.into_rpc().close().await.unwrap();
}

/// Has the service `IRONMSRPC_TEST_SERVICE`, which is there for nothing else, run as the local account
/// `IRONMSRPC_TEST_ACCOUNT`, whose password is `IRONMSRPC_TEST_ACCOUNT_PASSWORD` and which may log on as a service. Its
/// program is no service, so it never runs: the error of the start tells whether the account logged on, which makes a
/// profile of it on the server. Then the service is that of the system again.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_runs_as_an_account() {
    let (Some((server, user, password)), Some(service), Some(account), Some(account_password)) = (
        settings(),
        env("IRONMSRPC_TEST_SERVICE"),
        env("IRONMSRPC_TEST_ACCOUNT"),
        env("IRONMSRPC_TEST_ACCOUNT_PASSWORD"),
    ) else {
        return;
    };
    let account = format!(".\\{account}");
    let binder = || {
        sspi_binder(
            BindConfig::new(vec![SVCCTL]),
            &Credentials::new(user.clone(), password.clone()),
            &format!("host/{server}"),
        )
        .unwrap()
    };

    // Windows takes no RPC authentication over the pipe: SMB encrypts.
    let config = smb::ClientConfig {
        encryption: smb::connector::EncryptionMode::Required,
        ..smb::ClientConfig::default()
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, config)
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user.clone(), password.clone()))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let plain = ironmsrpc_tokio::connector::Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, ironmsrpc_scmr::PIPE, plain)
        .await
        .expect("bind svcctl");
    run_as(&ScmClient::new(rpc), &service, &account, &account_password).await;

    if env("IRONMSRPC_TEST_SCMR_TCP").is_some() {
        let rpc = epm::connect_tcp_mapped(&server, SVCCTL, binder())
            .await
            .expect("bind svcctl");
        run_as(&ScmClient::new(rpc), &service, &account, &account_password).await;
    }
}

async fn run_as<T: Transport>(scm: &ScmClient<T>, service: &str, account: &str, password: &str) {
    let manager = scm
        .open_sc_manager(access::SC_MANAGER_CONNECT)
        .await
        .expect("ROpenSCManagerW");
    let service = scm
        .open_service(
            &manager,
            service,
            access::SERVICE_QUERY_CONFIG | access::SERVICE_CHANGE_CONFIG | access::SERVICE_START,
        )
        .await
        .expect("ROpenServiceW");
    let before = scm.query_config(&service).await.expect("RQueryServiceConfigW");
    assert_eq!(before.service_start_name, "LocalSystem");

    let changed = change_account(scm, &service, account, password).await;
    let config = scm.query_config(&service).await;
    let started = scm.start_service(&service, &[]).await;
    // With one character more: Windows takes it, and the account cannot log on.
    let changed_again = change_account(scm, &service, account, &format!("{password}x")).await;
    let refused = scm.start_service(&service, &[]).await;
    // Before the checks, so that a failed one leaves nothing behind.
    change_account(scm, &service, "LocalSystem", "")
        .await
        .expect("RChangeServiceConfigW back");

    changed.expect("RChangeServiceConfigW");
    let name = config.expect("RQueryServiceConfigW").service_start_name;
    assert!(name.eq_ignore_ascii_case(account), "{name}");
    assert!(
        matches!(
            started,
            Err(Error::Status {
                status: error::SERVICE_REQUEST_TIMEOUT,
                ..
            })
        ),
        "{started:?}"
    );
    changed_again.expect("RChangeServiceConfigW with another password");
    assert!(
        matches!(
            refused,
            Err(Error::Status {
                status: error::SERVICE_LOGON_FAILED,
                ..
            })
        ),
        "{refused:?}"
    );
    let after = scm.query_config(&service).await.expect("RQueryServiceConfigW after");
    assert_eq!(after.service_start_name, before.service_start_name);
    assert_eq!(after.binary_path_name, before.binary_path_name);
    assert_eq!(after.start_type, before.start_type);
    scm.close(&service).await.expect("close the service");
    scm.close(&manager).await.expect("close the manager");
}

async fn change_account<T: Transport>(
    scm: &ScmClient<T>,
    service: &ContextHandle,
    account: &str,
    password: &str,
) -> Result<(), Error> {
    let change = ServiceConfigChange {
        service_start_name: Some(account),
        password: Some(ServicePassword(password)),
        ..ServiceConfigChange::default()
    };
    scm.change_config(service, &change).await
}
