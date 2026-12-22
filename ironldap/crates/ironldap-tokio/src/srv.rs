//! Looking up SRV records, which the standard library has no function for.

use core::future::Future;
use core::pin::Pin;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ironldap_pdu::dns::{SrvQuery, SrvRecord};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::transport::{Connector, open_to};

/// How often a query goes to a server over UDP.
const ATTEMPTS: u32 = 2;

/// The future of [`SrvResolver::resolve`].
pub type Resolving<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SrvRecord>>> + Send + 'a>>;

/// Looks up SRV records. An application can supply its own, for example the resolver of its platform.
pub trait SrvResolver: Send + Sync {
    /// The SRV records of a name such as `_ldap._tcp.dc._msdcs.example.com`, in any order; empty when there are
    /// none, an error when nothing could tell.
    fn resolve<'a>(&'a self, name: &'a str) -> Resolving<'a>;
}

/// Asks DNS servers for SRV records: over UDP, then over TCP when the answer does not fit a datagram.
///
/// It asks every server at once and takes the first answer with records: with a VPN, only some of them know the
/// names of a private network. DNS answers are not authenticated.
#[derive(Debug, Clone)]
pub struct DnsResolver {
    /// The servers to ask. `None` for those of the system, which only Windows and the systems with an
    /// `/etc/resolv.conf` tell: elsewhere (iOS, Android), give them, or use another [`SrvResolver`].
    pub servers: Option<Vec<SocketAddr>>,
    /// Opens the connections to the servers, to go through a tunnel or a gateway: the queries then all use TCP.
    /// `None` to ask directly.
    pub connector: Option<Connector>,
    /// The time for a server to answer.
    pub timeout: Duration,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self {
            servers: None,
            connector: None,
            timeout: Duration::from_secs(4),
        }
    }
}

impl SrvResolver for DnsResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> Resolving<'a> {
        Box::pin(self.query(name))
    }
}

impl DnsResolver {
    async fn query(&self, name: &str) -> io::Result<Vec<SrvRecord>> {
        let [low, high] = random()?;
        let query = SrvQuery::new(u16::from_be_bytes([low, high]), name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut servers = Vec::new();
        for server in match &self.servers {
            Some(servers) => servers.clone(),
            None => system_servers()?,
        } {
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if servers.is_empty() {
            return Err(io::Error::other("no DNS server is known (DnsResolver::servers)"));
        }

        // Dropping the set stops those that have not answered.
        let mut asking = JoinSet::new();
        for server in servers {
            let (resolver, query) = (self.clone(), query.clone());
            asking.spawn(async move {
                tokio::time::timeout(resolver.timeout, resolver.ask(server, &query))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time")))
            });
        }
        let (mut answered, mut failure) = (false, None);
        while let Some(answer) = asking.join_next().await {
            match answer.unwrap_or_else(|e| Err(io::Error::other(e))) {
                Ok(records) if !records.is_empty() => return Ok(records),
                Ok(_) => answered = true,
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        match failure {
            Some(error) if !answered => Err(io::Error::new(
                error.kind(),
                format!("no DNS server answered the query for {name}: {error}"),
            )),
            _ => Ok(Vec::new()),
        }
    }

    async fn ask(&self, server: SocketAddr, query: &SrvQuery) -> io::Result<Vec<SrvRecord>> {
        let malformed = |e| io::Error::new(io::ErrorKind::InvalidData, e);
        if self.connector.is_none() {
            let response = query.read(&self.ask_udp(server, query).await?).map_err(malformed)?;
            if !response.truncated {
                return Ok(response.records);
            }
        }
        let response = query.read(&self.ask_tcp(server, query).await?).map_err(malformed)?;
        if response.truncated {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated DNS response"));
        }
        Ok(response.records)
    }

    async fn ask_udp(&self, server: SocketAddr, query: &SrvQuery) -> io::Result<Vec<u8>> {
        let any: SocketAddr = match server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(any).await?;
        // Connected: the system drops what comes from elsewhere.
        socket.connect(server).await?;
        let mut buffer = vec![0; usize::from(u16::MAX)];
        let mut attempt = 1;
        loop {
            socket.send(query.message()).await?;
            let answer = async {
                loop {
                    let len = socket.recv(&mut buffer).await?;
                    if query.is_answered_by(&buffer[..len]) {
                        return Ok(buffer[..len].to_vec());
                    }
                }
            };
            if attempt == ATTEMPTS {
                return answer.await;
            }
            if let Ok(answer) = tokio::time::timeout(self.timeout / ATTEMPTS, answer).await {
                return answer;
            }
            // The query or its answer got lost: once more.
            attempt += 1;
        }
    }

    async fn ask_tcp(&self, server: SocketAddr, query: &SrvQuery) -> io::Result<Vec<u8>> {
        let host = server.ip().to_string();
        let mut stream = open_to(self.connector.as_ref(), &host, server.port()).await?;
        // Each message has its length before it.
        let len = u16::try_from(query.message().len()).map_err(io::Error::other)?;
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(query.message());
        stream.write_all(&framed).await?;
        stream.flush().await?;
        let mut message = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut message).await?;
        Ok(message)
    }
}

/// Random bytes from the TLS library's generator.
pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no random numbers"))?;
    Ok(bytes)
}

#[cfg(windows)]
fn system_servers() -> io::Result<Vec<SocketAddr>> {
    system::dns_servers()
}

#[cfg(not(windows))]
fn system_servers() -> io::Result<Vec<SocketAddr>> {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(text) => Ok(resolv_conf_servers(&text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// The `nameserver` lines of `resolv.conf`.
#[cfg(any(not(windows), test))]
fn resolv_conf_servers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            words.next().filter(|word| *word == "nameserver")?;
            let address = words.next()?;
            address.parse().ok().map(|ip| SocketAddr::new(ip, 53)).or_else(|| {
                // `fe80::1%2`, with the index of its interface; the name of one is not resolved here.
                let (ip, scope) = address.split_once('%')?;
                Some(std::net::SocketAddrV6::new(ip.parse().ok()?, 53, 0, scope.parse().ok()?).into())
            })
        })
        .collect()
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "calls into iphlpapi.dll")]
mod system {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    /// The DNS servers of the network interfaces that are up.
    pub(super) fn dns_servers() -> io::Result<Vec<SocketAddr>> {
        let flags =
            GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size = 16 * 1024_u32;
        loop {
            // Of `u64`, for the alignment of the structures.
            let mut buffer = vec![0_u64; usize::try_from(size).map_err(io::Error::other)?.div_ceil(8)];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: the buffer has `size` bytes and the alignment of the structure.
            let status =
                unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, core::ptr::null(), first, &mut size) };
            match status {
                // SAFETY: the call succeeded, so the buffer, which outlives the walk, has a list of adapters.
                ERROR_SUCCESS => return Ok(unsafe { servers_of(first) }),
                ERROR_NO_DATA => return Ok(Vec::new()),
                // Again, with the size it asks for.
                ERROR_BUFFER_OVERFLOW => {}
                error => return Err(io::Error::from_raw_os_error(error.cast_signed())),
            }
        }
    }

    /// # Safety
    ///
    /// `adapter` starts a list that `GetAdaptersAddresses` wrote, or is null.
    unsafe fn servers_of(mut adapter: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<SocketAddr> {
        let mut servers = Vec::new();
        // SAFETY: the pointers of the list are null or point to structures of the list.
        while let Some(current) = unsafe { adapter.as_ref() } {
            let mut server = current.FirstDnsServerAddress.cast_const();
            // SAFETY: as above.
            while let Some(address) = unsafe { server.as_ref() } {
                if current.OperStatus == IfOperStatusUp {
                    // SAFETY: the address belongs to the list.
                    servers.extend(unsafe { socket_address(&address.Address) });
                }
                server = address.Next;
            }
            adapter = current.Next;
        }
        servers
    }

    /// # Safety
    ///
    /// `address` points to a socket address of the length it says, or is null.
    unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<SocketAddr> {
        let len = usize::try_from(address.iSockaddrLength).ok()?;
        // SAFETY: a socket address starts with its family.
        let family = unsafe { address.lpSockaddr.as_ref() }?.sa_family;
        match family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                // SAFETY: the family and the length are those of the structure.
                let v4 = unsafe { address.lpSockaddr.cast::<SOCKADDR_IN>().read_unaligned() };
                // SAFETY: every view of the union is plain bytes.
                let ip = Ipv4Addr::from(unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes());
                Some((ip, 53).into())
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                // SAFETY: the family and the length are those of the structure.
                let v6 = unsafe { address.lpSockaddr.cast::<SOCKADDR_IN6>().read_unaligned() };
                // SAFETY: every view of the unions is plain bytes.
                let ip = Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte });
                // SAFETY: as above.
                let scope = unsafe { v6.Anonymous.sin6_scope_id };
                // Windows lists site-local addresses (fec0::) that no server has when IPv6 has no DNS server.
                (ip.segments()[0] & 0xFFC0 != 0xFEC0).then(|| SocketAddrV6::new(ip, 53, 0, scope).into())
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        /// Nothing to compare them with: only that the walk ends, with port 53.
        #[test]
        fn servers_of_the_system() {
            let servers = super::dns_servers().unwrap();
            assert!(servers.iter().all(|server| server.port() == 53), "{servers:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf() {
        let text = "# nameserver 192.0.2.9\nsearch example.com\nnameserver 192.0.2.1\n nameserver\t2001:db8::1 # x\n\
            nameserver fe80::1%3\nnameserver fe80::1%eth0\nnameserver\nnameserver dns.example\noptions rotate";
        let servers: Vec<String> = resolv_conf_servers(text).iter().map(ToString::to_string).collect();
        assert_eq!(servers, ["192.0.2.1:53", "[2001:db8::1]:53", "[fe80::1%3]:53"]);
    }
}
