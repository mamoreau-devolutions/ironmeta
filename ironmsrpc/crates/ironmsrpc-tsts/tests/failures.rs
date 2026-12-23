//! What a client sees of a Windows server that refuses it, directly or through a gateway: an error, and with injection
//! nothing about the account that the gateway used. They do nothing without the variables of the `lab` module.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use core::fmt;
use std::time::Duration;

use ironmsrpc_lsa::{LSARPC, LsaClient, OPNUM_LOOKUP_NAMES, access, lookup_names_stub};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::epm::{EPM, EPM_PORT};
use ironmsrpc_tsts::{PIPE, TERMSRV_ENUMERATION, TERMSRV_SESSION, TerminalServicesClient};
use lab::Lab;

/// More than any of these answers takes, less than the time after which a connection is given up.
const LIMIT: Duration = Duration::from_secs(20);

/// The error of `attempt`, which has to come soon and must not have the account of the server in it.
#[expect(clippy::print_stderr, reason = "the errors are what a run in the lab is for")]
async fn refused<T, E: fmt::Display + fmt::Debug>(lab: &Lab, what: &str, attempt: impl Future<Output = Result<T, E>>) {
    let result = tokio::time::timeout(LIMIT, attempt).await;
    let Err(error) = result.unwrap_or_else(|_| panic!("{what}: no answer")) else {
        panic!("{what}: not refused");
    };
    let text = format!("{error} {error:?}").to_lowercase();
    eprintln!("{what}: {error}");
    if lab.injects {
        let user = lab.user.rsplit('\\').next().unwrap().to_lowercase();
        assert!(!text.contains(&user), "{what} names the account");
    }
    assert!(!text.contains(&lab.password.to_lowercase()), "{what} has the password");
}

/// With injection, the client authenticates to the gateway with success, and the gateway to the server without.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password() {
    let Some(mut lab) = Lab::from_env() else {
        return;
    };
    lab.password = "not-the-password".to_owned();
    for package in Lab::packages() {
        let attempt = lab.pipes(package);
        refused(&lab, &format!("SMB session, {package:?}"), attempt).await;
        // Windows checks an NTLM bind with the first call.
        let attempt = async {
            let rpc = lab.connect_tcp(EPM_PORT, BindConfig::new(vec![EPM]), package).await?;
            ironmsrpc_tokio::epm::map_tcp_with(&rpc, EPM).await
        };
        refused(&lab, &format!("endpoint mapper, {package:?}"), attempt).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_connections() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    for package in Lab::packages() {
        let pipes = lab.pipes(package).await.expect("IPC$");
        let config = || BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]);
        refused(
            &lab,
            "a pipe that does not exist",
            pipes.connect("no-such-pipe", config()),
        )
        .await;
        // The security authority does not have this interface. A proxy in between binds at the first call only.
        let attempt = async {
            let rpc = pipes.connect(ironmsrpc_lsa::PIPE, config()).await?;
            TerminalServicesClient::new(rpc).sessions().await
        };
        refused(&lab, "an interface that the pipe does not have", attempt).await;
        // The session goes on.
        let ts = TerminalServicesClient::new(pipes.connect(PIPE, config()).await.expect("bind LSM"));
        ts.sessions().await.expect("RpcGetEnumResult");
        ts.into_rpc().close().await.unwrap();
        // Nobody listens on the discard port of the gateway, or of this machine.
        let nobody = Lab {
            server: "127.0.0.1".to_owned(),
            ..Lab::from_env().unwrap()
        };
        let attempt = nobody.connect_tcp(9, config(), AuthPackage::Ntlm);
        refused(&lab, "a closed port", attempt).await;
    }
}

/// Clients that go away in the middle of an answer of many fragments, without a word, leave the next ones alone.
#[tokio::test(flavor = "multi_thread")]
async fn clients_that_leave() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    for _ in 0..5 {
        let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
        let rpc = pipes.connect(ironmsrpc_lsa::PIPE, BindConfig::new(vec![LSARPC])).await;
        let lsa = LsaClient::new(rpc.expect("bind lsarpc"));
        let policy = lsa
            .open_policy(access::POLICY_LOOKUP_NAMES)
            .await
            .expect("LsarOpenPolicy2");
        let syntax = lsa.rpc().context(&LSARPC).unwrap().syntax;
        let stub = lookup_names_stub(syntax, &policy, &["Everyone"; 900], 1).unwrap();
        let call = lsa.rpc().start_call(&LSARPC, OPNUM_LOOKUP_NAMES, None).await.unwrap();
        let mut answer = call.finish(&stub).unwrap();
        let part = answer.next().await.expect("LsarLookupNames").expect("a first fragment");
        assert!(part.len() < 900 * 16, "the whole answer in one fragment");
    }
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let rpc = pipes.connect(ironmsrpc_lsa::PIPE, BindConfig::new(vec![LSARPC])).await;
    let lsa = LsaClient::new(rpc.expect("bind lsarpc"));
    lsa.get_user_name().await.expect("LsarGetUserName");
    lsa.into_rpc().close().await.unwrap();
}
