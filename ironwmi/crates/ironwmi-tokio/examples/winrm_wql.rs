//! Runs a WQL query over WinRM (HTTP, port 5985, message encryption) and prints the instances.
//!
//! ```sh
//! IRONWMI_SERVER=host IRONWMI_USER='DOMAIN\user' IRONWMI_PASSWORD=... \
//!     cargo run -p ironwmi-tokio --features winrm --example winrm_wql -- "SELECT * FROM Win32_OperatingSystem"
//! ```

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use ironwmi_tokio::wsman::Value;
use ironwmi_tokio::{Credentials, WinRmClient};

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn show(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_owned(),
        Value::Text(s) | Value::DateTime(s) | Value::Interval(s) => s.clone(),
        Value::Reference(r) => r.to_path(),
        Value::Instance(i) => format!("<instance of {}>", i.class_name.as_deref().unwrap_or("?")),
        Value::Array(items) => format!("{{{}}}", items.iter().map(show).collect::<Vec<_>>().join(", ")),
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let query = args.next().ok_or("usage: winrm_wql <query> [namespace]")?;
    let namespace = args.next().unwrap_or_else(|| "root\\cimv2".to_owned());
    let credentials = Credentials::new(env("IRONWMI_USER")?, env("IRONWMI_PASSWORD")?);
    let mut client = WinRmClient::connect(&env("IRONWMI_SERVER")?, credentials, &namespace).await?;
    for instance in client.query(&query).await? {
        println!("{}", instance.class_name.as_deref().unwrap_or("(fragment)"));
        for (name, value) in &instance.properties {
            println!("  {name} = {}", show(value));
        }
    }
    client.close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
