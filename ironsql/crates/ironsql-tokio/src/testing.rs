//! For the tests of this repository only: what a client that opens its own connections gets instead of TCP.

use std::sync::OnceLock;

use crate::transport::{BoxedStream, Stream};

type Connector = Box<dyn Fn(&str, u16) -> Option<BoxedStream> + Send + Sync>;

static CONNECTOR: OnceLock<Connector> = OnceLock::new();

/// Asks `connector` first for every connection to a host and port, of this process: `None` leaves it to TCP. Only the first
/// call counts.
pub fn set_connector<S: Stream>(connector: impl Fn(&str, u16) -> Option<S> + Send + Sync + 'static) {
    let _ = CONNECTOR.set(Box::new(move |host, port| connector(host, port).map(BoxedStream::new)));
}

pub(crate) fn connect(host: &str, port: u16) -> Option<BoxedStream> {
    CONNECTOR.get()?(host, port)
}
