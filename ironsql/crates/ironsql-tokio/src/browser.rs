//! SQL Server Browser resolution of named instances ([MC-SQLR]).

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::{Error, Result};

/// UDP port of the SQL Server Browser service.
pub const BROWSER_PORT: u16 = 1434;

const CLNT_BCAST_EX: u8 = 0x02;
const CLNT_UCAST_EX: u8 = 0x03;
const CLNT_UCAST_INST: u8 = 0x04;
const SVR_RESP: u8 = 0x05;

/// The largest response: the size is 16 bits.
const MAX_RESPONSE: usize = 64 * 1024 + 3;

/// An instance SQL Server Browser told about.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Instance {
    pub server_name: String,
    /// `MSSQLSERVER` for the default instance.
    pub instance_name: String,
    pub is_clustered: bool,
    pub version: String,
    /// `None` when the instance does not listen on TCP.
    pub tcp_port: Option<u16>,
    /// The full path of its named pipe, `None` when it has none for the network.
    pub pipe_name: Option<String>,
}

/// Lists the instances of the local networks that answer a broadcast within `wait`, by server and name. Browsers that
/// are stopped, and networks behind a router, are not heard.
pub async fn list_instances(wait: Duration) -> Result<Vec<Instance>> {
    let browsers: Vec<SocketAddr> = crate::interfaces::broadcast_addresses()
        .into_iter()
        .map(|address| (address, BROWSER_PORT).into())
        .collect();
    broadcast(&browsers, wait).await
}

/// Lists the instances of `host`. Every address of it is asked at once: the first good answer wins.
pub async fn list_instances_of(host: &str, timeout: Duration) -> Result<Vec<Instance>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, BROWSER_PORT)).await?.collect();
    ask_any(&addrs, &[CLNT_UCAST_EX], parse_instances, timeout)
        .await
        .unwrap_or_else(|| Err(no_answer(host)))
}

fn no_answer(host: &str) -> Error {
    Error::Protocol(format!("SQL Server Browser on {host} did not answer"))
}

/// Asks every address from one socket, and collects what is answered until the time is up.
async fn broadcast(browsers: &[SocketAddr], wait: Duration) -> Result<Vec<Instance>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.set_broadcast(true)?;
    let mut sent = false;
    let mut last_error = None;
    for browser in browsers {
        // A network that is down does not keep the others from answering.
        match socket.send_to(&[CLNT_BCAST_EX], browser).await {
            Ok(_) => sent = true,
            Err(error) => last_error = Some(error),
        }
    }
    if let (false, Some(error)) = (sent, last_error) {
        return Err(error.into());
    }

    let mut found = BTreeMap::new();
    let mut buf = vec![0u8; MAX_RESPONSE];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(received) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
        // Anything may answer a broadcast, also that there is no browser.
        let instances = received
            .map_err(Error::Io)
            .and_then(|(n, _)| parse_instances(&buf[..n]));
        for instance in instances.unwrap_or_default() {
            let key = (
                instance.server_name.to_ascii_uppercase(),
                instance.instance_name.to_ascii_uppercase(),
            );
            found.insert(key, instance);
        }
    }
    Ok(found.into_values().collect())
}

/// Asks the SQL Server Browser on `host` for the TCP port of `instance` ([MC-SQLR] 2.2.4, 2.2.5). Every address of the
/// host, IPv4 or IPv6, is asked at once: the first good answer wins.
pub async fn resolve_instance_port(host: &str, instance: &str, timeout: Duration) -> Result<u16> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, BROWSER_PORT)).await?.collect();
    ask_port(&addrs, instance, timeout)
        .await
        .unwrap_or_else(|| Err(no_answer(host)))
}

async fn ask_port(addrs: &[SocketAddr], instance: &str, timeout: Duration) -> Option<Result<u16>> {
    let mut request = Vec::with_capacity(instance.len() + 2);
    request.push(CLNT_UCAST_INST);
    request.extend_from_slice(instance.as_bytes());
    request.push(0);
    ask_any(addrs, &request, |response| parse_response(response, instance), timeout).await
}

/// The first good answer of `addrs`, else the last error; `None` when nothing came in time.
async fn ask_any<T>(
    addrs: &[SocketAddr],
    request: &[u8],
    parse: impl Fn(&[u8]) -> Result<T>,
    timeout: Duration,
) -> Option<Result<T>> {
    let mut requests = JoinSet::new();
    for addr in addrs.iter().copied() {
        let request = request.to_vec();
        requests.spawn(async move { ask(addr, &request).await });
    }
    let mut last_error = None;
    let answered = tokio::time::timeout(timeout, async {
        while let Some(answer) = requests.join_next().await {
            match answer.map(|response| response.and_then(|response| parse(&response))) {
                Ok(Ok(parsed)) => return Some(parsed),
                Ok(Err(error)) => last_error = Some(error),
                Err(error) => last_error = Some(Error::Io(io::Error::other(error))),
            }
        }
        None
    })
    .await;
    match answered {
        Ok(Some(parsed)) => Some(Ok(parsed)),
        _ => last_error.map(Err),
    }
}

async fn ask(browser: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let local = match browser {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    // Connected: datagrams from anyone else are not received.
    socket.connect(browser).await?;

    socket.send(request).await?;

    let mut buf = vec![0u8; MAX_RESPONSE];
    let n = socket.recv(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

fn parse_response(data: &[u8], instance: &str) -> Result<u16> {
    parse_instances(data)?
        .into_iter()
        .find(|found| found.instance_name.eq_ignore_ascii_case(instance))
        .ok_or_else(|| Error::Protocol(format!("instance {instance} not found by SQL Server Browser")))?
        .tcp_port
        .ok_or_else(|| Error::Protocol(format!("instance {instance} does not listen on TCP")))
}

/// Instances are separated by ";;", and their fields are "key;value" pairs.
fn parse_instances(data: &[u8]) -> Result<Vec<Instance>> {
    let invalid = || Error::Protocol(String::from("invalid SQL Server Browser response"));
    let (&kind, rest) = data.split_first().ok_or_else(invalid)?;
    if kind != SVR_RESP {
        return Err(invalid());
    }
    let (size, rest) = rest.split_at_checked(2).ok_or_else(invalid)?;
    let size = usize::from(u16::from_le_bytes([size[0], size[1]]));
    let text = rest.get(..size).unwrap_or(rest);
    let text = String::from_utf8_lossy(text);

    let instances = text.split(";;").filter_map(|record| {
        let fields: Vec<&str> = record.split(';').collect();
        let value = |key: &str| {
            fields
                .chunks(2)
                .find(|pair| pair.first().is_some_and(|k| k.eq_ignore_ascii_case(key)))
                .and_then(|pair| pair.get(1).copied())
        };
        Some(Instance {
            server_name: value("ServerName").unwrap_or_default().to_owned(),
            instance_name: value("InstanceName")?.to_owned(),
            is_clustered: value("IsClustered").is_some_and(|clustered| clustered.eq_ignore_ascii_case("yes")),
            version: value("Version").unwrap_or_default().to_owned(),
            tcp_port: value("tcp")
                .and_then(|port| port.parse().ok())
                .filter(|&port| port != 0),
            pipe_name: value("np").map(str::to_owned),
        })
    });
    Ok(instances.collect())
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
        let port = ask_port(&addrs, "SQLEXPRESS", Duration::from_secs(5)).await;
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

    fn response(text: &str) -> Vec<u8> {
        let mut data = vec![SVR_RESP];
        data.extend_from_slice(&u16::try_from(text.len()).unwrap().to_le_bytes());
        data.extend_from_slice(text.as_bytes());
        data
    }

    const DB1: &str = "ServerName;DB1;InstanceName;MSSQLSERVER;IsClustered;No;Version;16.0.1000.6;tcp;1433;;\
        ServerName;DB1;InstanceName;SQLEXPRESS;IsClustered;Yes;Version;15.0.2000.5;np;\\\\DB1\\pipe\\MSSQL$SQLEXPRESS\\sql\\query;;";

    /// What every browser told, once, whatever else answers.
    #[tokio::test]
    async fn lists_the_instances_of_every_browser() {
        let answers = [
            vec![response(DB1), response(DB1)],
            vec![
                b"garbage".to_vec(),
                Vec::new(),
                response("ServerName;DB0;InstanceName;A;;"),
            ],
            Vec::new(),
        ];
        let mut addrs = Vec::new();
        for answers in answers {
            let browser = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addrs.push(browser.local_addr().unwrap());
            tokio::spawn(async move {
                let mut request = [0u8; 8];
                let (n, client) = browser.recv_from(&mut request).await.unwrap();
                assert_eq!(request[..n], [CLNT_BCAST_EX]);
                for answer in answers {
                    browser.send_to(&answer, client).await.unwrap();
                }
            });
        }
        // A port that nobody listens on: Windows tells the socket so.
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        addrs.insert(1, closed);

        let found = broadcast(&addrs, Duration::from_secs(2)).await.unwrap();
        let names: Vec<_> = found
            .iter()
            .map(|found| (found.server_name.as_str(), found.instance_name.as_str(), found.tcp_port))
            .collect();
        assert_eq!(
            names,
            [
                ("DB0", "A", None),
                ("DB1", "MSSQLSERVER", Some(1433)),
                ("DB1", "SQLEXPRESS", None)
            ]
        );
        assert!(found[2].is_clustered);
        assert_eq!(found[2].version, "15.0.2000.5");
        assert_eq!(
            found[2].pipe_name.as_deref(),
            Some(r"\\DB1\pipe\MSSQL$SQLEXPRESS\sql\query")
        );
    }
}
