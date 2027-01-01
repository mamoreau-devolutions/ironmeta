//! Following an operation that takes time: how far it is, and a way to stop it.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shared by the operation and by who waits for it.
#[derive(Clone, Default)]
pub struct Follower {
    report: Option<Arc<dyn Fn(String) + Send + Sync>>,
    is_cancelled: Arc<AtomicBool>,
}

impl fmt::Debug for Follower {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Follower")
            .field("is_cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Follower {
    /// `report` gets a sentence each time the operation advances.
    pub fn new(report: impl Fn(String) + Send + Sync + 'static) -> Self {
        Self {
            report: Some(Arc::new(report)),
            is_cancelled: Arc::default(),
        }
    }

    pub fn report(&self, text: impl Into<String>) {
        if let Some(report) = &self.report {
            report(text.into());
        }
    }

    /// Ask the operation to stop. It ends with an error, after it has undone what it can.
    pub fn cancel(&self) {
        self.is_cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.is_cancelled.load(Ordering::Relaxed)
    }
}
