//! Error types for Hyper-V management operations.

use thiserror::Error;

/// Result alias used across `hvmanager-core`.
pub type Result<T> = std::result::Result<T, HvError>;

/// Structured error for Hyper-V host and virtual machine operations.
#[derive(Debug, Error)]
pub enum HvError {
    /// Underlying WMI transport, authentication, or protocol error.
    #[error("WMI error: {0}")]
    Wmi(#[from] ironwmi::Error),

    /// A Hyper-V WMI method returned a non-zero status code or failed job.
    #[error("{operation} failed (code {code}): {message}")]
    OperationFailed {
        operation: String,
        code: u32,
        message: String,
    },

    /// Requested object (VM, checkpoint, switch, controller, disk) was not found.
    #[error("{kind} not found: {id}")]
    NotFound { kind: &'static str, id: String },

    /// Stopped by the user.
    #[error("cancelled")]
    Cancelled,

    /// Invalid user input or unsupported configuration combination.
    #[error("{0}")]
    InvalidInput(String),

    /// Local filesystem or configuration persistence error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization error for persisted server profiles or preferences.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// TLS configuration error when connecting over WinRM HTTPS.
    #[error("TLS configuration error: {0}")]
    Tls(String),

    /// The event log service of the host could not be read.
    #[error("event log: {0}")]
    EventLog(String),
}

impl HvError {
    /// Whether a guest did not shut down or restart because someone is signed in and its screen is locked.
    pub fn is_guest_locked(&self) -> bool {
        matches!(self, Self::Wmi(ironwmi::Error::Machine(ironwmi::MachineError::Locked)))
    }
}
