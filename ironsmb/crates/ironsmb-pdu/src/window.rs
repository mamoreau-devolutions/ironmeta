//! The message ids a server accepts ([MS-SMB2] 3.3.1.1, 3.3.1.7).

use std::collections::BTreeSet;

/// How many used ids above the oldest unused one are remembered.
const MAX_USED: usize = 16 * 1024;

/// `Connection.CommandSequenceWindow` of a server: each credit granted allows one more message id, usable once.
#[derive(Debug, Clone)]
pub struct SequenceWindow {
    /// Every id below was used.
    low: u64,
    /// No id from here on is allowed yet.
    high: u64,
    /// The ids used in between.
    used: BTreeSet<u64>,
}

impl Default for SequenceWindow {
    /// The window of a new connection: id 0 only, for the NEGOTIATE.
    fn default() -> Self {
        Self {
            low: 0,
            high: 1,
            used: BTreeSet::new(),
        }
    }
}

impl SequenceWindow {
    /// The credits the client holds: ids it may still use.
    pub fn credits(&self) -> u32 {
        let unused = (self.high - self.low).saturating_sub(self.used.len() as u64);
        u32::try_from(unused).unwrap_or(u32::MAX)
    }

    /// Allows `credits` more ids.
    pub fn grant(&mut self, credits: u32) {
        self.high = self.high.saturating_add(u64::from(credits));
    }

    /// Uses `charge` ids (at least one) from `message_id`; `false`, using none, when one of them is not allowed or was
    /// used before.
    #[must_use]
    pub fn take(&mut self, message_id: u64, charge: u16) -> bool {
        let Some(end) = message_id.checked_add(u64::from(charge.max(1))) else {
            return false;
        };
        if message_id < self.low || end > self.high || self.used.range(message_id..end).next().is_some() {
            return false;
        }
        self.used.extend(message_id..end);
        // Ids a client skips would make the set grow for ever: past a limit, they are lost to it.
        while self.used.remove(&self.low) || self.used.len() > MAX_USED {
            self.low += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_id_is_used_once_and_only_when_granted() {
        let mut window = SequenceWindow::default();
        assert!(!window.take(1, 1), "not granted yet");
        assert!(window.take(0, 0));
        assert_eq!(window.credits(), 0);
        window.grant(4);
        assert!(window.take(2, 2), "out of order, two at once");
        assert!(!window.take(3, 1), "used");
        assert!(!window.take(1, 2), "one of them used");
        assert!(!window.take(4, 2), "one of them not granted");
        assert_eq!(window.credits(), 2);
        assert!(window.take(1, 1) && window.take(4, 1));
        assert_eq!(window.credits(), 0);
        assert!(!window.take(u64::MAX, 2));
    }

    #[test]
    fn a_skipped_id_does_not_make_the_window_grow_for_ever() {
        let mut window = SequenceWindow::default();
        for id in 1..100_000 {
            window.grant(1);
            assert!(window.take(id, 1));
        }
        assert!(window.used.len() <= MAX_USED);
        assert_eq!(window.credits(), 0);
    }
}
