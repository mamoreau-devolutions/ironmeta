//! Lists the sessions of a server with their clients and processes, and its listeners:
//!
//! ```text
//! sessions <server> [TCP port]
//! ```
//!
//! `IRONMSRPC_USER` (`DOMAIN\user`) and `IRONMSRPC_PASSWORD` have the account. Windows has the interfaces on named
//! pipes. A port is for another server that has them all there, such as the one of the tests of the C# port.

#![allow(clippy::print_stdout)]

use std::env;
use std::error::Error;

use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::connector::{BindConfig, Binder, Credentials};
use ironmsrpc_tokio::{RpcClient, Transport, smb, sspi_binder};
use ironmsrpc_tsts::{
    FileTime, Processes, RCM_LISTENER, RCM_PIPE, RCM_PUBLIC, RemoteConnectionClient, ServerSessions, WINSTATION,
    WINSTATION_PIPE, WinStationClient, WinStationInformation, server_sessions,
};

/// The time in seconds since 1970, or `-`.
fn seconds(time: Option<FileTime>) -> String {
    time.and_then(FileTime::to_system_time)
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or_else(|| "-".to_owned(), |t| t.as_secs().to_string())
}

fn print(read: &ServerSessions) {
    for session in &read.sessions {
        let user = session.user_name.as_deref().unwrap_or("-");
        let client = session.client.as_ref().map_or("-", |c| c.computer_name.as_str());
        let address = session.remote_address.map_or_else(|| "-".to_owned(), |a| a.to_string());
        println!(
            "session {} {} {} {user} {client} {address} logon {} input {}",
            session.session_id,
            session.state,
            session.name,
            seconds(session.logon_time),
            seconds(session.last_input_time)
        );
        for process in session.processes.iter().flatten() {
            let name = process.information.name().unwrap_or("-");
            let owner = process.owner.as_deref().unwrap_or("-");
            println!("  process {} {name} {owner}", process.information.process_id);
        }
    }
    for failure in &read.failures {
        println!(
            "failure {:?} {}: {}",
            failure.session_id, failure.operation, failure.error
        );
    }
}

async fn list<T: Transport>(
    connect: impl AsyncFn(&'static str, Vec<SyntaxId>) -> ironmsrpc_tokio::Result<RpcClient<T>>,
) -> Result<(), Box<dyn Error>> {
    let read = server_sessions(&connect, Processes::Read).await?;
    print(&read);

    let client = WinStationClient::new(connect(WINSTATION_PIPE, vec![WINSTATION]).await?);
    for session in &read.sessions {
        if let Some(information) = client.query::<WinStationInformation>(session.session_id).await? {
            println!(
                "counters {} in {} out {}",
                information.session_id, information.status.input.bytes, information.status.output.bytes
            );
        }
    }
    client.into_rpc().close().await?;

    let client = RemoteConnectionClient::new(connect(RCM_PIPE, vec![RCM_PUBLIC, RCM_LISTENER]).await?);
    for listener in client.listeners().await? {
        println!("listener {} {}", listener.listening, listener.name);
    }
    client.into_rpc().close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);
    let server = arguments.next().ok_or("sessions <server> [TCP port]")?;
    let port: Option<u16> = arguments.next().map(|port| port.parse()).transpose()?;
    let (user, password) = (env::var("IRONMSRPC_USER")?, env::var("IRONMSRPC_PASSWORD")?);
    let credentials = Credentials::new(user.clone(), password.clone());
    let spn = format!("host/{server}");
    let binder = |interfaces| -> ironmsrpc_tokio::Result<Binder> {
        sspi_binder(BindConfig::new(interfaces), &credentials, &spn)
    };

    if let Some(port) = port {
        return list(async |_, interfaces| RpcClient::connect_tcp(&server, port, binder(interfaces)?).await).await;
    }
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default()).await?;
    let session = client.authenticate(&smb::Credentials::new(user, password)).await?;
    let ipc = session.tree_connect("IPC$").await?;
    list(async |pipe, interfaces| RpcClient::connect_pipe(&ipc, pipe, binder(interfaces)?).await).await
}
