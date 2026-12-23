//! The channels of RPC over HTTP v2 virtual connections that wait for their other half.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ironmsrpc_core::Uuid;

use crate::{Error, Result};

/// The most channels waiting at a time.
const MAX_PENDING: usize = 1024;

/// How long a channel waits for its other half: a client opens both at once.
pub(crate) const PENDING_TIMEOUT: Duration = Duration::from_secs(30);

struct Entries<T> {
    /// Each waiting channel, with the number it got when it came.
    waiting: HashMap<Uuid, (u64, T)>,
    next: u64,
}

/// Pairs channels by connection cookie. One whose other half does not come in time is dropped, with its
/// connection: abandoned channels would otherwise fill the table for good and shut every new client out.
pub(crate) struct Pending<T>(Arc<Mutex<Entries<T>>>);

impl<T> Clone for Pending<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Entries {
            waiting: HashMap::new(),
            next: 0,
        })))
    }
}

fn lock<T>(entries: &Mutex<Entries<T>>) -> MutexGuard<'_, Entries<T>> {
    entries.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T: Send + 'static> Pending<T> {
    pub(crate) fn len(&self) -> usize {
        lock(&self.0).waiting.len()
    }

    /// `channel` and the one waiting for it under `connection`, or `None` if it is the first: it then waits for
    /// at most `timeout`.
    pub(crate) fn pair(&self, connection: Uuid, channel: T, timeout: Duration) -> Result<Option<(T, T)>> {
        let mut entries = lock(&self.0);
        if let Some((_, other)) = entries.waiting.remove(&connection) {
            return Ok(Some((channel, other)));
        }
        if entries.waiting.len() >= MAX_PENDING {
            return Err(Error::protocol("too many half-open RPC over HTTP virtual connections"));
        }
        let number = entries.next;
        entries.next += 1;
        entries.waiting.insert(connection, (number, channel));
        drop(entries);
        let entries = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let Some(entries) = entries.upgrade() else { return };
            let mut entries = lock(&entries);
            // The cookie may be another channel's by now.
            if entries.waiting.get(&connection).is_some_and(|(n, _)| *n == number) {
                tracing::debug!(%connection, "no other channel for the virtual connection: dropped");
                entries.waiting.remove(&connection);
            }
        });
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn cookie(n: u32) -> Uuid {
        Uuid::new(n, 2, 3, [4; 8])
    }

    /// A full table of abandoned channels empties by itself; it used to refuse every client from then on.
    #[tokio::test(start_paused = true)]
    async fn abandoned_channels_expire() {
        let pending = Pending::default();
        let timeout = Duration::from_millis(200);
        for n in 0..u32::try_from(MAX_PENDING).unwrap() {
            assert!(pending.pair(cookie(n), n, timeout).unwrap().is_none());
        }
        assert!(pending.pair(cookie(9999), 0, timeout).is_err());
        tokio::time::timeout(Duration::from_secs(10), async {
            while pending.len() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the abandoned channels are still there");
        assert!(pending.pair(cookie(9999), 0, timeout).unwrap().is_none());
    }

    /// The expiry of a channel already paired leaves a later one with the same cookie alone.
    #[tokio::test(start_paused = true)]
    async fn an_expiry_only_drops_its_own_channel() {
        let pending = Pending::default();
        assert!(
            pending
                .pair(cookie(1), 'a', Duration::from_millis(100))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            pending.pair(cookie(1), 'b', Duration::from_millis(100)).unwrap(),
            Some(('b', 'a'))
        );
        assert!(pending.pair(cookie(1), 'c', Duration::from_secs(60)).unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(pending.len(), 1);
    }
}
