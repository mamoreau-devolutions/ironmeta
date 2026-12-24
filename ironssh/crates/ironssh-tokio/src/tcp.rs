//! How the client reaches the server over TCP.

use core::time::Duration;
use std::io;
use std::net::SocketAddr;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpStream, ToSocketAddrs, lookup_host};

/// Which addresses of a host are tried first. The others follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AddressOrder {
    /// As the system gives them.
    #[default]
    System,
    Ipv4First,
    Ipv6First,
}

impl AddressOrder {
    fn sort(self, addresses: &mut [SocketAddr]) {
        // The order stays among those of one kind.
        match self {
            Self::System => {}
            Self::Ipv4First => addresses.sort_by_key(|address| !address.is_ipv4()),
            Self::Ipv6First => addresses.sort_by_key(|address| !address.is_ipv6()),
        }
    }
}

pub(crate) async fn connect(
    address: impl ToSocketAddrs,
    order: AddressOrder,
    keepalive: Option<Duration>,
) -> io::Result<TcpStream> {
    let mut addresses: Vec<SocketAddr> = lookup_host(address).await?.collect();
    order.sort(&mut addresses);
    let mut error = io::Error::new(io::ErrorKind::NotFound, "the host has no address");
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                if let Some(interval) = keepalive.filter(|interval| !interval.is_zero()) {
                    let keepalive = TcpKeepalive::new().with_time(interval).with_interval(interval);
                    SockRef::from(&stream).set_tcp_keepalive(&keepalive)?;
                }
                return Ok(stream);
            }
            Err(e) => error = e,
        }
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_order_of_addresses() {
        let parse = |addresses: [&str; 4]| addresses.map(|address| address.parse::<SocketAddr>().unwrap());
        let system = parse(["[::1]:22", "192.0.2.1:22", "[::2]:22", "192.0.2.2:22"]);
        for (order, expected) in [
            (AddressOrder::System, system),
            (
                AddressOrder::Ipv4First,
                parse(["192.0.2.1:22", "192.0.2.2:22", "[::1]:22", "[::2]:22"]),
            ),
            (
                AddressOrder::Ipv6First,
                parse(["[::1]:22", "[::2]:22", "192.0.2.1:22", "192.0.2.2:22"]),
            ),
        ] {
            let mut addresses = system;
            order.sort(&mut addresses);
            assert_eq!(addresses, expected);
        }
    }

    #[tokio::test]
    async fn keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for (interval, is_on) in [
            (None, false),
            (Some(Duration::ZERO), false),
            (Some(Duration::from_secs(20)), true),
        ] {
            let stream = connect(address, AddressOrder::Ipv6First, interval).await.unwrap();
            assert_eq!(SockRef::from(&stream).keepalive().unwrap(), is_on);
            assert!(stream.nodelay().unwrap());
        }
    }
}
