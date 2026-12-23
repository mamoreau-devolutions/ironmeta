//! Limits on what a client gathers for a caller, against a server that sends without end.

use core::fmt;

use ironldap_pdu::{LdapMessage, ProtocolOp};

/// The most a call that gathers results (a search read to its end, a DirSync, the values of a large attribute) takes
/// from the server, all its pages and rounds together: past it, it gives the search up and fails. Without limits, the
/// default, what the server sends has to fit in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResultLimits {
    /// Entries and continuation references.
    pub max_results: Option<usize>,
    /// Bytes of the encoded messages. Decoded, they take several times that when their values are short.
    pub max_bytes: Option<usize>,
}

impl ResultLimits {
    /// The stricter of both, for each.
    #[must_use]
    pub fn min(self, other: Self) -> Self {
        let min = |a: Option<usize>, b: Option<usize>| a.into_iter().chain(b).min();
        Self {
            max_results: min(self.max_results, other.max_results),
            max_bytes: min(self.max_bytes, other.max_bytes),
        }
    }
}

/// What a call has gathered so far, against its [`ResultLimits`].
#[derive(Debug, Clone, Default)]
pub struct ResultTally {
    limits: ResultLimits,
    results: usize,
    bytes: usize,
}

impl ResultTally {
    pub fn new(limits: ResultLimits) -> Self {
        Self {
            limits,
            results: 0,
            bytes: 0,
        }
    }

    /// Counts a message of `size` encoded bytes; an error once that is more than a limit.
    pub fn add(&mut self, message: &LdapMessage, size: usize) -> Result<(), LimitExceeded> {
        // Every message, also those without a result: pages can be empty without end.
        self.bytes = self.bytes.saturating_add(size);
        if matches!(
            message.protocol_op,
            ProtocolOp::SearchResultEntry(_) | ProtocolOp::SearchResultReference(_)
        ) {
            self.results += 1;
        }
        if let Some(max) = self.limits.max_results
            && self.results > max
        {
            return Err(LimitExceeded::Results(max));
        }
        if let Some(max) = self.limits.max_bytes
            && self.bytes > max
        {
            return Err(LimitExceeded::Bytes(max));
        }
        Ok(())
    }
}

/// The server sent more than one of the [`ResultLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitExceeded {
    Results(usize),
    Bytes(usize),
}

impl fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Results(max) => write!(f, "the server returned more than {max} results"),
            Self::Bytes(max) => write!(f, "the server returned more than {max} bytes"),
        }
    }
}

impl core::error::Error for LimitExceeded {}
