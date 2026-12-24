use core::time::Duration;

/// When to send a request again over UDP, as [RFC 5080] section 2.2.1 says.
///
/// [RFC 5080]: https://www.rfc-editor.org/rfc/rfc5080
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// The wait before the first retransmission. Each one after it waits twice as long.
    pub initial: Duration,
    /// The longest wait between two.
    pub max_interval: Duration,
    /// How often the request goes out at most, with the first time.
    pub max_transmissions: u32,
    /// When to give the server up. Over TCP and TLS it is the only limit: nothing is sent again there. Where the server waits
    /// for the user to confirm on a phone, it needs a minute or so.
    pub max_duration: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(2),
            max_interval: Duration::from_secs(16),
            max_transmissions: 5,
            max_duration: Duration::from_secs(30),
        }
    }
}

/// The waits of one request.
#[derive(Debug, Clone)]
pub struct Retransmitter {
    policy: RetryPolicy,
    previous: Option<Duration>,
    sent: u32,
}

impl Retransmitter {
    /// The request was just sent for the first time.
    pub fn new(policy: RetryPolicy) -> Self {
        Self {
            policy,
            previous: None,
            sent: 1,
        }
    }

    /// How long to wait before the request goes out again; `None` when it was sent often enough. `random` spreads the waits by
    /// up to a tenth, so that clients that start together do not stay together.
    pub fn next_wait(&mut self, random: u8) -> Option<Duration> {
        if self.sent >= self.policy.max_transmissions {
            return None;
        }
        self.sent += 1;
        let base = match self.previous {
            Some(previous) => previous.saturating_mul(2).min(self.policy.max_interval),
            None => self.policy.initial,
        };
        // From 0.9 to 1.1.
        let wait = base.saturating_mul(900 + u32::from(random) * 200 / 255) / 1000;
        self.previous = Some(wait);
        Some(wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits() {
        let mut retransmitter = Retransmitter::new(RetryPolicy::default());
        let waits: Vec<_> = core::iter::from_fn(|| retransmitter.next_wait(128))
            .map(|w| w.as_secs())
            .collect();
        assert_eq!(waits, [2, 4, 8, 16]);
        let mut low = Retransmitter::new(RetryPolicy::default());
        let mut high = low.clone();
        assert_eq!(low.next_wait(0), Some(Duration::from_millis(1800)));
        assert_eq!(high.next_wait(255), Some(Duration::from_millis(2200)));
        let once = RetryPolicy {
            max_transmissions: 1,
            ..RetryPolicy::default()
        };
        assert_eq!(Retransmitter::new(once).next_wait(0), None);
    }
}
