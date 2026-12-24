//! The connect timeout, which stops while the application answers a question.

use core::future::poll_fn;
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::time::{Instant, Sleep};

use crate::{Error, Result};

/// How long a login may go on.
#[derive(Debug, Default)]
pub(crate) struct ConnectClock {
    /// `None` without a limit, and while the clock is stopped.
    deadline: Mutex<Option<Instant>>,
    /// The clock of the whole, when this one is for a part.
    outer: Option<Arc<Self>>,
}

impl ConnectClock {
    /// Runs a login within `Config::connect_timeout`; zero is no limit.
    pub(crate) fn run<T, Fut>(
        timeout: Duration,
        login: impl FnOnce(Arc<Self>) -> Fut,
    ) -> impl Future<Output = Result<T>>
    where
        Fut: Future<Output = Result<T>>,
    {
        Self::default().run_for(timeout, login)
    }

    /// Runs a part of the login of this clock within a limit of its own.
    pub(crate) fn run_part<T, Fut>(
        self: &Arc<Self>,
        timeout: Duration,
        login: impl FnOnce(Arc<Self>) -> Fut,
    ) -> impl Future<Output = Result<T>>
    where
        Fut: Future<Output = Result<T>>,
    {
        let part = Self {
            outer: Some(Arc::clone(self)),
            ..Self::default()
        };
        part.run_for(timeout, login)
    }

    fn run_for<T, Fut>(self, timeout: Duration, login: impl FnOnce(Arc<Self>) -> Fut) -> impl Future<Output = Result<T>>
    where
        Fut: Future<Output = Result<T>>,
    {
        let clock = Arc::new(self);
        // A login's future is large: boxed once here, not held by every caller's future.
        let mut login = Box::pin(login(Arc::clone(&clock)));
        async move {
            if !timeout.is_zero() {
                clock.set(Instant::now().checked_add(timeout));
            }
            let mut timer: Option<Pin<Box<Sleep>>> = None;
            poll_fn(|cx| {
                if let Poll::Ready(result) = login.as_mut().poll(cx) {
                    return Poll::Ready(result);
                }
                // Only the login stops the clock or starts it again, so this sees every change.
                let Some(deadline) = clock.deadline() else {
                    return Poll::Pending;
                };
                let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                if timer.deadline() != deadline {
                    timer.as_mut().reset(deadline);
                }
                timer.as_mut().poll(cx).map(|()| Err(Error::Timeout))
            })
            .await
        }
    }

    /// Runs `action`, a part of the login, with the clock stopped.
    pub(crate) async fn stopped<T>(&self, action: impl Future<Output = T>) -> T {
        let now = Instant::now();
        let mut left = Vec::new();
        let mut next = Some(self);
        while let Some(clock) = next {
            if let Some(deadline) = clock.deadline() {
                left.push((clock, deadline.saturating_duration_since(now)));
                clock.set(None);
            }
            next = clock.outer.as_deref();
        }

        let result = action.await;
        let now = Instant::now();
        for (clock, left) in left {
            clock.set(now.checked_add(left));
        }
        result
    }

    fn deadline(&self) -> Option<Instant> {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, deadline: Option<Instant>) {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;

    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[tokio::test(start_paused = true)]
    async fn stops_for_a_question() {
        let start = Instant::now();
        let result = ConnectClock::run(ms(100), |clock| async move {
            sleep(ms(60)).await;
            clock.stopped(sleep(ms(1000))).await;
            sleep(ms(30)).await;
            Ok(())
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(start.elapsed(), ms(1090));

        let start = Instant::now();
        let result = ConnectClock::run(ms(100), |clock| async move {
            let part = clock
                .run_part(ms(50), |part| async move {
                    part.stopped(sleep(ms(1000))).await;
                    sleep(ms(1000)).await;
                    Ok(())
                })
                .await;
            assert!(matches!(part, Err(Error::Timeout)));
            sleep(ms(1000)).await;
            Ok(())
        })
        .await;
        assert!(matches!(result, Err(Error::Timeout)));
        assert_eq!(start.elapsed(), ms(1100));
    }

    #[tokio::test(start_paused = true)]
    async fn zero_is_no_limit() {
        let login = |clock: Arc<ConnectClock>| async move {
            clock.stopped(sleep(ms(10))).await;
            sleep(Duration::from_secs(3600)).await;
            Ok(())
        };
        assert!(ConnectClock::run(Duration::ZERO, login).await.is_ok());
        assert!(ConnectClock::run(Duration::MAX, login).await.is_ok());
    }
}
