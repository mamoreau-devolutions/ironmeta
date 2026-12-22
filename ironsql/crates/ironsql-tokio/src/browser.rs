//! SQL Server Browser resolution of named instances ([MC-SQLR]).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::{Error, Result};

/// UDP port of the SQL Server Browser service.
pub const BROWSER_PORT: u16 = 1434;

const CLNT_UCAST_INST: u8 = 0x04;
const SVR_RESP: u8 = 0x05;

/// Asks the SQL Server Browser on `host` for the TCP port of `instance` ([MC-SQLR] 2.2.4, 2.2.5). Every address of the
/// host, IPv4 or IPv6, is asked at once: the first good answer wins.
pub async fn resolve_instance_port(host: &str, instance: &str, timeout: Duration) -> Result<u16> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, BROWSER_PORT)).await?.collect();
    ask_any(&addrs, instance, timeout)
        .await
        .unwrap_or_else(|| Err(Error::Protocol(format!("SQL Server Browser on {host} did not answer"))))
}

/// The first good answer of `addrs`, else the last error; `None` when nothing came in time.
async fn ask_any(addrs: &[SocketAddr], instance: &str, timeout: Duration) -> Option<Result<u16>> {
    let mut requests = JoinSet::new();
    for addr in addrs.iter().copied() {
        let instance = instance.to_owned();
        requests.spawn(async move { ask(addr, &instance).await });
    }
    let mut last_error = None;
    let answered = tokio::time::timeout(timeout, async {
        while let Some(answer) = requests.join_next().await {
            match answer {
                Ok(Ok(port)) => return Some(port),
                Ok(Err(error)) => last_error = Some(error),
                Err(error) => last_error = Some(Error::Io(io::Error::other(error))),
            }
        }
        None
    })
    .await;
    match answered {
        Ok(Some(port)) => Some(Ok(port)),
        _ => last_error.map(Err),
    }
}

async fn ask(browser: SocketAddr, instance: &str) -> Result<u16> {
    let local = match browser {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    // Connected: datagrams from anyone else are not received.
    socket.connect(browser).await?;

    let mut request = Vec::with_capacity(instance.len() + 2);
    request.push(CLNT_UCAST_INST);
    request.extend_from_slice(instance.as_bytes());
    request.push(0);
    socket.send(&request).await?;

    let mut buf = vec![0u8; 4096];
    let n = socket.recv(&mut buf).await?;
    parse_response(&buf[..n], instance)
}

fn parse_response(data: &[u8], instance: &str) -> Result<u16> {
    let invalid = || Error::Protocol(String::from("invalid SQL Server Browser response"));
    let (&kind, rest) = data.split_first().ok_or_else(invalid)?;
    if kind != SVR_RESP {
        return Err(invalid());
    }
    let (size, rest) = rest.split_at_checked(2).ok_or_else(invalid)?;
    let size = usize::from(u16::from_le_bytes([size[0], size[1]]));
    let text = rest.get(..size).unwrap_or(rest);
    let text = String::from_utf8_lossy(text);

    // Instances are separated by ";;", fields are "key;value" pairs.
    for record in text.split(";;") {
        let fields: Vec<&str> = record.split(';').collect();
        let value = |key: &str| {
            fields
                .chunks(2)
                .find(|pair| pair.first().is_some_and(|k| k.eq_ignore_ascii_case(key)))
                .and_then(|pair| pair.get(1).copied())
        };
        if value("InstanceName").is_some_and(|name| name.eq_ignore_ascii_case(instance)) {
            return value("tcp")
                .and_then(|port| port.parse().ok())
                .ok_or_else(|| Error::Protocol(format!("instance {instance} does not listen on TCP")));
        }
    }

    Err(Error::Protocol(format!(
        "instance {instance} not found by SQL Server Browser"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_every_address_of_both_families() {
        // An IPv4 host that does not know the instance, and the browser on IPv6.
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let Ok(browser) = UdpSocket::bind("[::1]:0").await else {
            return; // No IPv6 on this machine.
        };
        let addrs = [other.local_addr().unwrap(), browser.local_addr().unwrap()];
        let answer = |socket: UdpSocket, port: Option<u16>| async move {
            let mut request = [0u8; 64];
            let (n, peer) = socket.recv_from(&mut request).await.unwrap();
            assert_eq!(&request[..n], b"\x04SQLEXPRESS\0");
            let tcp = port.map(|port| format!("tcp;{port};")).unwrap_or_default();
            let body = format!("ServerName;HOST;InstanceName;SQLEXPRESS;IsClustered;No;Version;16.0.1000.6;{tcp};");
            let mut data = vec![SVR_RESP];
            data.extend_from_slice(&u16::try_from(body.len()).unwrap().to_le_bytes());
            data.extend_from_slice(body.as_bytes());
            socket.send_to(&data, peer).await.unwrap();
        };
        let servers = tokio::spawn(async move { tokio::join!(answer(other, None), answer(browser, Some(49823))) });
        let port = ask_any(&addrs, "SQLEXPRESS", Duration::from_secs(5)).await;
        assert_eq!(port.unwrap().unwrap(), 49823);
        servers.await.unwrap();
    }

    #[test]
    fn parse_browser_response() {
        let body = b"ServerName;HOST;InstanceName;SQLEXPRESS;IsClustered;No;Version;16.0.1000.6;tcp;49823;;";
        let mut data = vec![SVR_RESP];
        data.extend_from_slice(&u16::try_from(body.len()).expect("small").to_le_bytes());
        data.extend_from_slice(body);
        assert_eq!(parse_response(&data, "sqlexpress").ok(), Some(49823));
        assert!(parse_response(&data, "OTHER").is_err());
    }
}
