use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many connections may be between their start and their login at once, as OpenSSH's `MaxStartups`. The
/// connectors that share it, through [`ServerConfig::login_slots`](crate::ServerConfig::login_slots), are
/// counted together; so are its clones. The default is 100.
#[derive(Debug, Clone)]
pub struct LoginSlots {
    used: Arc<AtomicUsize>,
    max: usize,
}

impl Default for LoginSlots {
    fn default() -> Self {
        Self::new(100)
    }
}

impl LoginSlots {
    pub fn new(max: usize) -> Self {
        Self {
            used: Arc::default(),
            max,
        }
    }

    /// The connections that did not log in yet.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub(crate) fn take(&self) -> Option<LoginSlot> {
        let earlier = self.used.fetch_add(1, Ordering::Relaxed);
        // Dropped, and so given back, when it is one too many.
        let slot = LoginSlot(Arc::clone(&self.used));
        (earlier < self.max).then_some(slot)
    }
}

/// Taken until it is dropped.
#[derive(Debug)]
pub(crate) struct LoginSlot(Arc<AtomicUsize>);

impl Drop for LoginSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
