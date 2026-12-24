//! What a Windows server runs, over its named pipes. It does nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and only reads.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout, reason = "tests")]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use ironmsrpc_identities::{
    Account, IdentitySource, Mode, Outcome, ServiceSource, TaskSource, find_uses, set_password,
};
use ironmsrpc_lsa::{LSARPC, LsaClient};
use ironmsrpc_scmr::{SVCCTL, ScmClient};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::pdu::AuthLevel;
use ironmsrpc_tsch::{TASK_SCHEDULER, TaskSchedulerClient};
use lab::Lab;

#[tokio::test(flavor = "multi_thread")]
async fn uses_of_accounts() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    // Windows refuses the authentication of RPC over the pipe of the services: that of SMB is enough to read.
    let bind = |interface| BindConfig::new(vec![interface]).with_auth_level(AuthLevel::NONE);
    let scm = pipes.connect(ironmsrpc_scmr::PIPE, bind(SVCCTL)).await.expect("svcctl");
    let config = bind(TASK_SCHEDULER).with_auth_level(AuthLevel::PKT_PRIVACY);
    let scheduler = pipes
        .connect(ironmsrpc_tsch::PIPE, config)
        .await
        .expect("the scheduler");
    let lsa = LsaClient::new(pipes.connect(ironmsrpc_lsa::PIPE, bind(LSARPC)).await.expect("lsarpc"));
    let services = ServiceSource::new(ScmClient::new(scm));
    let tasks = TaskSource::new(TaskSchedulerClient::new(scheduler));
    let sources: [&dyn IdentitySource; 2] = [&services, &tasks];

    for name in [lab.user.as_str(), r"NT AUTHORITY\NETWORK SERVICE", "S-1-5-18"] {
        let account = Account::look_up(&lsa, name)
            .await
            .expect("a lookup")
            .expect("an account");
        let found = find_uses(&sources, &account, Some(&lsa)).await;
        println!("{} uses, {} failures", found.uses.len(), found.failures.len());
        for failure in &found.failures {
            println!("{} {}: {}", failure.kind, failure.place, failure.error);
        }
        let report = set_password(&sources, &found.uses, &account, "", Mode::DryRun).await;
        let changes = report
            .results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::WouldChange));
        println!("{} passwords", changes.count());
        if name != lab.user {
            assert!(found.uses.iter().any(|used| used.kind == services.kind()));
            assert!(found.uses.iter().any(|used| used.kind == tasks.kind()));
        }
    }
}
