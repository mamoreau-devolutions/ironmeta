//! Live, read-only tests against a Windows server. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and skip a server whose
//! spooler does not listen. They use TCP: Windows only opens `\PIPE\spoolss` to remote clients when the
//! "Allow Print Spooler to accept client connections" policy is on.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_rprn::{DocInfo1, PrintClient, SPOOLSS, WideString, access, enum_flags, job_status};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, epm, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn printers_over_tcp() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    // Windows wants packet privacy on winspool: an authenticated binding.
    let binder = sspi_binder(
        BindConfig::new(vec![SPOOLSS]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = match epm::connect_tcp_mapped(&server, SPOOLSS, binder).await {
        Ok(rpc) => rpc,
        Err(Error::EndpointNotFound) => return,
        Err(e) => panic!("bind winspool: {e}"),
    };
    let print = PrintClient::new(rpc);

    let printers = print
        .enum_printers(enum_flags::LOCAL, None)
        .await
        .expect("RpcEnumPrinters level 1");
    let detailed = print
        .enum_printers_detailed(enum_flags::LOCAL, None)
        .await
        .expect("RpcEnumPrinters level 2");
    assert_eq!(printers.len(), detailed.len());
    for (brief, printer) in printers.iter().zip(&detailed) {
        let name = printer.printer_name.as_deref().expect("printer name");
        assert_eq!(brief.name.as_deref(), Some(name));
        assert!(
            printer.driver_name.is_some() && printer.port_name.is_some(),
            "{printer:?}"
        );

        let handle = print
            .open_printer(Some(name), access::PRINTER_ACCESS_USE)
            .await
            .expect("RpcOpenPrinter");
        let again = print.get_printer(&handle).await;
        // A document started, found among the printer's jobs, then aborted. Printers with a v4 driver or a
        // prompting port (Microsoft Print to PDF) refuse with ERROR_NOT_SUPPORTED.
        let document = format!("ironmsrpc-test-{}", std::process::id());
        let doc = DocInfo1 {
            doc_name: Some(WideString::from(document.as_str())),
            output_file: None,
            datatype: None,
        };
        let started = print.start_doc(&handle, &doc).await;
        let jobs = print.enum_jobs(&handle, 0, 100).await;
        if started.is_ok() {
            print.abort(&handle).await.expect("RpcAbortPrinter");
        }
        let after = print.enum_jobs(&handle, 0, 100).await;
        print.close(&handle).await.expect("RpcClosePrinter");
        let jobs = jobs.expect("RpcEnumJobs");
        match started {
            Err(Error::Status { status: 50, .. }) => {}
            started => {
                let job_id = started.expect("RpcStartDocPrinter");
                let job = jobs
                    .iter()
                    .find(|j| j.job_id == job_id)
                    .unwrap_or_else(|| panic!("job {job_id} among {jobs:?}"));
                assert_eq!(job.document.as_deref(), Some(document.as_str()));
                assert_eq!(job.printer_name.as_deref(), Some(name));
                assert!(job.submitted.year >= 2024, "{job:?}");
                let after = after.expect("RpcEnumJobs after abort");
                assert!(
                    after
                        .iter()
                        .all(|j| j.job_id != job_id || j.status & job_status::DELETING != 0),
                    "{after:?}"
                );
            }
        }
        let again = again.expect("RpcGetPrinter");
        assert_eq!(again.printer_name.as_deref(), Some(name));
        assert_eq!(again.driver_name, printer.driver_name);
    }

    // Every printer's driver and port are installed.
    let drivers = print.enum_printer_drivers(None).await.expect("RpcEnumPrinterDrivers");
    let ports = print.enum_ports().await.expect("RpcEnumPorts");
    for printer in &detailed {
        assert!(drivers.iter().any(|d| d.name == printer.driver_name), "{drivers:?}");
        let port = printer.port_name.as_deref().unwrap();
        assert!(ports.iter().any(|p| p == port), "{ports:?}");
    }
    assert!(
        drivers
            .iter()
            .all(|d| d.environment.is_some() && d.driver_path.is_some()),
        "{drivers:?}"
    );

    // The print server itself.
    let server_handle = print
        .open_printer(None, access::SERVER_ACCESS_ENUMERATE)
        .await
        .expect("RpcOpenPrinter server");
    print.close(&server_handle).await.expect("RpcClosePrinter server");
    print.into_rpc().close().await.unwrap();
}
