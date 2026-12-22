//! Calls the echo service of the tests of the C# port, over TCP or a named pipe of a server of this machine:
//!
//! ```text
//! echo <tcp|pipe> <port> <ntlm|kerberos|negotiate> <user@REALM> <service principal name> <tcp://kdc:88>
//! ```
//!
//! The password is in `IRONMSRPC_PASSWORD`; for a pipe, `IRONMSRPC_SMB_USER` and `IRONMSRPC_SMB_PASSWORD` open the SMB
//! session. It prints the name that the server gives the client.

#![allow(clippy::print_stdout)]

use std::env;
use std::error::Error;

use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_tokio::{RpcClient, Transport, sspi_binder};
use ironsmb_tokio as smb;

const OPNUM_ECHO: u16 = 0;
const OPNUM_WHO_AM_I: u16 = 1;
const PIPE: &str = "echorpc";

async fn call<T: Transport>(rpc: &RpcClient<T>, echo: SyntaxId) -> Result<(), Box<dyn Error>> {
    let name = rpc.call(&echo, OPNUM_WHO_AM_I, None, &[]).await?;
    // Several fragments each way, of lengths that are not those of a block.
    for length in [0, 1, 15, 16, 17, 100_003] {
        let stub: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        if rpc.call(&echo, OPNUM_ECHO, None, &stub).await? != stub {
            return Err(format!("another answer to {length} bytes").into());
        }
    }
    println!("{}", String::from_utf8(name)?);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [transport, port, package, user, spn, kdc] = arguments.as_slice() else {
        return Err("six arguments are needed".into());
    };
    let port: u16 = port.parse()?;
    let echo = SyntaxId::new("12345678-9abc-def0-0102-030405060708".parse()?, 1, 0);
    let mut credentials = Credentials::new(user, env::var("IRONMSRPC_PASSWORD")?);
    credentials.kdc_url = Some(kdc.clone());
    credentials.package = match package.as_str() {
        "ntlm" => AuthPackage::Ntlm,
        "kerberos" => AuthPackage::Kerberos,
        _ => AuthPackage::Negotiate,
    };
    for level in [AuthLevel::PKT_INTEGRITY, AuthLevel::PKT_PRIVACY] {
        let binder = sspi_binder(BindConfig::new(vec![echo]).with_auth_level(level), &credentials, spn)?;
        if transport == "tcp" {
            call(&RpcClient::connect_tcp("127.0.0.1", port, binder).await?, echo).await?;
        } else {
            let client = smb::Client::connect(("127.0.0.1", port), "localhost", smb::ClientConfig::default()).await?;
            let account = smb::Credentials::new(env::var("IRONMSRPC_SMB_USER")?, env::var("IRONMSRPC_SMB_PASSWORD")?);
            let session = client.authenticate(&account).await?;
            let ipc = session.tree_connect("IPC$").await?;
            call(&RpcClient::connect_pipe(&ipc, PIPE, binder).await?, echo).await?;
        }
    }
    Ok(())
}
