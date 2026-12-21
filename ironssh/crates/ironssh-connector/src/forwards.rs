//! Which remote forwarding a `forwarded-tcpip` channel belongs to.

/// The remote forwardings of a connection, by address and port, each with where its channels go.
#[derive(Debug)]
pub struct RemoteForwards<T> {
    forwards: Vec<(String, u32, T)>,
}

impl<T> Default for RemoteForwards<T> {
    fn default() -> Self {
        Self { forwards: Vec::new() }
    }
}

impl<T> RemoteForwards<T> {
    /// Adds a forwarding (the bound port, when the server chose it), replacing the same one.
    pub fn insert(&mut self, address: String, port: u32, target: T) {
        self.remove(&address, port);
        self.forwards.push((address, port, target));
    }

    pub fn remove(&mut self, address: &str, port: u32) {
        self.forwards.retain(|(a, p, _)| a != address || *p != port);
    }

    /// The forwarding a connection to `address:port` came through. Servers may report another form of the
    /// address than the one asked for (`127.0.0.1` for `localhost`): then the forwarding of every address on
    /// that port, or else any one on it.
    pub fn get(&self, address: &str, port: u32) -> Option<&T> {
        let on_port = || self.forwards.iter().filter(move |(_, p, _)| *p == port);
        on_port()
            .find(|(a, ..)| a == address)
            .or_else(|| on_port().find(|(a, ..)| matches!(a.as_str(), "" | "*" | "0.0.0.0" | "::")))
            .or_else(|| on_port().next())
            .map(|(.., target)| target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_of_one_port_are_told_apart() {
        let mut forwards = RemoteForwards::default();
        forwards.insert("10.0.0.1".to_owned(), 80, 1);
        forwards.insert("localhost".to_owned(), 80, 2);
        assert_eq!(forwards.get("10.0.0.1", 80), Some(&1));
        assert_eq!(forwards.get("localhost", 80), Some(&2));
        assert_eq!(forwards.get("10.0.0.1", 81), None);
        forwards.remove("10.0.0.1", 80);
        assert_eq!(forwards.get("127.0.0.1", 80), Some(&2));
        forwards.insert(String::new(), 80, 3);
        assert_eq!(forwards.get("127.0.0.1", 80), Some(&3));
    }
}
