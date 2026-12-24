//! The networks this computer is in.

#![expect(unsafe_code, reason = "std does not list the addresses of the computer")]

use std::net::Ipv4Addr;

/// The broadcast address of every IPv4 network of this computer, after that of all networks: systems send the latter to
/// one of them only.
pub(crate) fn broadcast_addresses() -> Vec<Ipv4Addr> {
    let mut found = vec![Ipv4Addr::BROADCAST];
    for (address, prefix) in own_addresses() {
        // A network of one or two addresses has no broadcast.
        if !address.is_loopback() && (1..31).contains(&prefix) {
            let broadcast = address | Ipv4Addr::from_bits(u32::MAX >> prefix);
            if !found.contains(&broadcast) {
                found.push(broadcast);
            }
        }
    }
    found
}

/// The IPv4 addresses of the interfaces that are up, with the lengths of their prefixes. Empty when the system does not
/// tell.
#[cfg(windows)]
fn own_addresses() -> Vec<(Ipv4Addr, u32)> {
    use core::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST;

    // The size Windows recommends, then the one it asks for. In u64, for the alignment of the structures.
    let mut buffer = vec![0u64; 2048];
    let mut status = ERROR_BUFFER_OVERFLOW;
    for _ in 0..3 {
        let Ok(mut size) = u32::try_from(buffer.len() * 8) else {
            return Vec::new();
        };
        // SAFETY: `buffer` is writable for `size` bytes, and aligned for the structures.
        status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                FLAGS,
                ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status != ERROR_BUFFER_OVERFLOW {
            break;
        }
        buffer = vec![0u64; usize::try_from(size).unwrap_or_default().div_ceil(8)];
    }
    if status != NO_ERROR {
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: the list that Windows wrote is in `buffer`, and ends with a null pointer.
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        let mut unicast = adapter.FirstUnicastAddress.cast_const();
        // SAFETY: as above.
        while let Some(entry) = unsafe { unicast.as_ref() } {
            unicast = entry.Next;
            let socket_address = entry.Address.lpSockaddr.cast::<SOCKADDR_IN>();
            // SAFETY: only IPv4 addresses were asked for, and the buffer holds the whole of each.
            let address = unsafe { socket_address.read_unaligned() }.sin_addr;
            // SAFETY: every member of the union is the same 4 bytes.
            let bits = unsafe { address.S_un.S_addr };
            found.push((Ipv4Addr::from(bits.to_ne_bytes()), u32::from(entry.OnLinkPrefixLength)));
        }
    }
    found
}

#[cfg(unix)]
fn own_addresses() -> Vec<(Ipv4Addr, u32)> {
    use core::ptr;

    /// # Safety
    ///
    /// `address` is null or points to a socket address, whole for its family.
    unsafe fn ipv4(address: *const libc::sockaddr) -> Option<Ipv4Addr> {
        // SAFETY: the caller's promise.
        let family = unsafe { address.as_ref() }?.sa_family;
        if i32::from(family) != libc::AF_INET {
            return None;
        }
        // SAFETY: an address of this family is a `sockaddr_in`.
        let address = unsafe { address.cast::<libc::sockaddr_in>().read_unaligned() };
        Some(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()))
    }

    let mut list: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `list` is a valid out pointer, freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut next = list.cast_const();
    // SAFETY: the list ends with a null pointer, and is not freed yet.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        // SAFETY: the pointers of an entry are null or valid.
        let (address, mask) = (unsafe { ipv4(entry.ifa_addr) }, unsafe { ipv4(entry.ifa_netmask) });
        let up = entry.ifa_flags & u32::try_from(libc::IFF_UP).unwrap_or_default() != 0;
        if let (true, Some(address), Some(mask)) = (up, address, mask) {
            found.push((address, mask.to_bits().leading_ones()));
        }
    }
    // SAFETY: `list` comes from getifaddrs, and nothing points to it anymore.
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(not(any(unix, windows)))]
fn own_addresses() -> Vec<(Ipv4Addr, u32)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_network_has_its_broadcast_address() {
        let own = own_addresses();
        assert!(own.iter().any(|(address, _)| address.is_loopback()), "{own:?}");
        let found = broadcast_addresses();
        assert_eq!(found[0], Ipv4Addr::BROADCAST);
        assert!(!found.contains(&Ipv4Addr::new(127, 255, 255, 255)), "{found:?}");
    }
}
