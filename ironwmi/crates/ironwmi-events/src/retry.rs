//! When to connect again, and how long to wait before.

use core::fmt;
use core::hash::{BuildHasher as _, Hasher as _};
use std::hash::RandomState;
use std::io;

use ironmsrpc_tokio::Error as RpcError;
use ironmsrpc_tokio::connector::ConnectorError;
use ironmsrpc_tokio::pdu::RejectReason;
use ironwmi_tokio::{Error, Result};
use tokio::time::{Duration, Instant};

/// How a subscription reads and connects again.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// The events that are read at a time, and kept in memory: 100.
    pub batch: u32,
    /// How long the server waits for an event before it answers that there is none: 20 seconds.
    pub wait: Duration,
    /// The wait before the first attempt to connect again: a second. Each attempt doubles it.
    pub first_delay: Duration,
    /// The longest wait between two attempts: 5 minutes.
    pub longest_delay: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            batch: 100,
            wait: Duration::from_secs(20),
            first_delay: Duration::from_secs(1),
            longest_delay: Duration::from_secs(300),
        }
    }
}

/// What a subscription does, for a log or a display.
#[derive(Debug)]
pub enum State<'a> {
    /// It is connected, at first or again.
    Connected,
    /// It connects again after `delay`.
    Waiting { error: &'a Error, delay: Duration },
}

/// How long a connection has to last before the next break is a new one, when there are no events.
const STABLE: Duration = Duration::from_secs(60);
/// How long connecting may take, and an answer beyond the time that the server waits for events.
pub(crate) const LIMIT: Duration = Duration::from_secs(60);

type Observer = Box<dyn FnMut(State<'_>) + Send>;

pub(crate) struct Retry {
    pub(crate) options: Options,
    observer: Option<Observer>,
    /// The wait after the next failure.
    delay: Duration,
    not_before: Option<Instant>,
    connected: Option<Instant>,
}

impl fmt::Debug for Retry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Retry")
            .field("options", &self.options)
            .field("delay", &self.delay)
            .field("connected", &self.connected)
            .finish_non_exhaustive()
    }
}

impl Retry {
    pub(crate) fn new() -> Self {
        let options = Options::default();
        Self {
            options,
            observer: None,
            delay: options.first_delay,
            not_before: None,
            connected: None,
        }
    }

    pub(crate) fn set_options(&mut self, options: Options) {
        self.options = options;
        self.delay = options.first_delay;
    }

    pub(crate) fn observe(&mut self, observer: impl FnMut(State<'_>) + Send + 'static) {
        self.observer = Some(Box::new(observer));
    }

    /// Waits until the next attempt may start.
    pub(crate) async fn pause(&mut self) {
        if let Some(until) = self.not_before {
            tokio::time::sleep_until(until).await;
            self.not_before = None;
        }
    }

    pub(crate) fn connected(&mut self) {
        self.connected = Some(Instant::now());
        if let Some(observer) = &mut self.observer {
            observer(State::Connected);
        }
    }

    /// The server answered, with events or not.
    pub(crate) fn answered(&mut self, has_events: bool) {
        if has_events || self.connected.is_some_and(|since| since.elapsed() >= STABLE) {
            self.delay = self.options.first_delay;
        }
    }

    /// Plans the next attempt; gives the error back when another one would not help.
    pub(crate) fn failed(&mut self, error: Error) -> Result<()> {
        self.connected = None;
        if !is_transient(&error) {
            return Err(error);
        }
        let longest = self.options.longest_delay;
        let delay = self.delay.min(longest);
        self.delay = delay.saturating_mul(2).min(longest);
        // Between half of it and all of it, so that many clients of a server that comes back do not come together.
        let delay = delay.mul_f64(0.5 + 0.5 * random());
        tracing::debug!(%error, ?delay, "the subscription connects again");
        self.not_before = Some(Instant::now() + delay);
        if let Some(observer) = &mut self.observer {
            observer(State::Waiting { error: &error, delay });
        }
        Ok(())
    }
}

/// From 0 to 1.
fn random() -> f64 {
    let bits = RandomState::new().build_hasher().finish();
    f64::from(u32::try_from(bits >> 32).unwrap_or(0)) / f64::from(u32::MAX)
}

/// `future`, unless it takes longer than `limit`.
pub(crate) async fn limited<T, E: Into<Error>>(
    limit: Duration,
    what: &str,
    future: impl Future<Output = core::result::Result<T, E>>,
) -> Result<T> {
    match tokio::time::timeout(limit, future).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(Error::Timeout(format!("{what} took more than {} s", limit.as_secs()))),
    }
}

/// `nca_s_fault_context_mismatch`: the service started again, and does not know the handles of before.
const CONTEXT_MISMATCH: u32 = 0x1C00_001A;

/// Whether the same attempt can succeed later without a change: the server or the domain controller is not reachable, is
/// starting, or closed the connection.
///
/// A login that is refused is never one, nor an error that is not known: trying again could lock the account.
pub fn is_transient(error: &Error) -> bool {
    match error {
        Error::Timeout(_) => true,
        Error::Io(e) | Error::Rpc(RpcError::Io(e)) => !matches!(
            e.kind(),
            io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::Unsupported
        ),
        Error::Rpc(RpcError::Closed | RpcError::EndpointNotFound) => true,
        Error::Rpc(RpcError::Fault { status, .. }) if *status == CONTEXT_MISMATCH => true,
        // The client of WinRM connected again by itself, to a server that does not know the subscription.
        Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))
            if fault
                .subcode
                .as_deref()
                .is_some_and(|s| s.ends_with(":InvalidEnumerationContext")) =>
        {
            true
        }
        Error::Rpc(RpcError::Connector(ConnectorError::BindNak(reason))) => {
            matches!(
                *reason,
                RejectReason::TEMPORARY_CONGESTION | RejectReason::LOCAL_LIMIT_EXCEEDED
            )
        }
        error => matches!(
            error.hresult(),
            0x8007_045B // ERROR_SHUTDOWN_IN_PROGRESS
            | 0x8007_05B4 // ERROR_TIMEOUT
            | 0x8007_06BA // RPC_S_SERVER_UNAVAILABLE
            | 0x8007_06BB // RPC_S_SERVER_TOO_BUSY
            | 0x8007_06BE // RPC_S_CALL_FAILED
            | 0x8007_06BF // RPC_S_CALL_FAILED_DNE
            | 0x8007_06D9 // EPT_S_NOT_REGISTERED
            | 0x8009_0311 // SEC_E_NO_AUTHENTICATING_AUTHORITY
            | 0x8001_0012 // RPC_E_SERVER_DIED_DNE
            | 0x8001_0007 // RPC_E_SERVER_DIED
            | 0x8001_0108 // RPC_E_DISCONNECTED
            | 0x8004_01FD // CO_E_OBJNOTCONNECTED
            | 0x8004_1015 // WBEM_E_TRANSPORT_FAILURE
            | 0x8004_1033 // WBEM_E_SHUTTING_DOWN
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_tried_again() {
        let io = |kind| Error::Io(io::Error::from(kind));
        let status = |status| {
            Error::Rpc(RpcError::Status {
                operation: "Call",
                status,
            })
        };
        assert!(is_transient(&io(io::ErrorKind::ConnectionRefused)));
        assert!(is_transient(&Error::Rpc(RpcError::Closed)));
        assert!(is_transient(&Error::Rpc(RpcError::Fault {
            opnum: 2,
            status: CONTEXT_MISMATCH
        })));
        assert!(is_transient(&status(1722)));
        let fault = |subcode: &str| {
            let fault = ironwmi_tokio::wsman::Fault {
                subcode: Some(subcode.to_owned()),
                ..Default::default()
            };
            Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))
        };
        assert!(is_transient(&fault("n:InvalidEnumerationContext")));
        assert!(!is_transient(&fault("w:AccessDenied")));
        // A certificate that is not trusted.
        assert!(!is_transient(&io(io::ErrorKind::InvalidData)));
        // Access denied, locked account, wrong password, unknown channel.
        for code in [5, 1909, 1326, 15007] {
            assert!(!is_transient(&status(code)), "{code}");
        }
        assert!(!is_transient(&Error::Rpc(RpcError::Fault { opnum: 0, status: 5 })));
    }

    #[test]
    fn delays_grow_until_the_server_answers() {
        let mut retry = Retry::new();
        let mut next = |answered: bool| {
            if answered {
                retry.answered(true);
            }
            let before = retry.delay;
            retry.failed(Error::Rpc(RpcError::Closed)).expect("tried again");
            before.as_secs()
        };
        let delays: Vec<u64> = (0..11).map(|_| next(false)).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        assert_eq!(next(true), 1);
        assert!((0.0..=1.0).contains(&random()));
    }
}
