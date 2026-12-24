//! What takes several calls and time: to wait for a state, to stop a service with those that depend on it, to restart
//! it.

use core::time::Duration;

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, Transport};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::client::ScmClient;
use crate::stubs::{ServiceStatus, access, control, current_state, error, service_state};

/// The pause between two looks at a service.
const PAUSES: (Duration, Duration) = (Duration::from_millis(50), Duration::from_secs(1));
/// How long the services get to start again after a failure, all together, whatever is left of the time.
const RECOVERY_TIME: Duration = Duration::from_secs(30);
/// The pause between two looks at the services that are still stopping after a failure.
const RECOVERY_PAUSE: Duration = Duration::from_millis(250);
/// How long closing the services may take, all together.
const CLOSE_TIME: Duration = Duration::from_secs(10);
/// `SERVICE_ACCEPT_STOP` of `dwControlsAccepted`.
const ACCEPT_STOP: u32 = 0x0000_0001;

/// The end of the time of an operation.
#[derive(Clone, Copy)]
struct Limit {
    time: Duration,
    /// `None` for a time without end.
    end: Option<Instant>,
}

impl Limit {
    fn new(time: Duration) -> Self {
        Self {
            time,
            end: Instant::now().checked_add(time),
        }
    }

    /// The result of a call or a pause, unless the time ends before it. `goal` completes "waiting for".
    async fn hold<V>(&self, goal: &str, future: impl Future<Output = Result<V>>) -> Result<V> {
        let Some(end) = self.end else {
            return future.await;
        };
        timeout_at(end, future).await.unwrap_or_else(|_| {
            Err(Error::Protocol(format!(
                "the {:?} are over, waiting for {goal}",
                self.time
            )))
        })
    }

    /// Between two looks at a service. Its wait hint paces them and is no limit: many services give a wrong one.
    async fn pause(&self, goal: &str, status: &ServiceStatus) -> Result<()> {
        let hint = Duration::from_millis(u64::from(status.wait_hint)) / 10;
        self.hold(goal, async {
            sleep(hint.clamp(PAUSES.0, PAUSES.1)).await;
            Ok(())
        })
        .await
    }
}

/// A service that stays open during an operation.
#[derive(Clone)]
struct Opened {
    name: String,
    handle: ContextHandle,
}

/// The services of an operation.
struct Transition {
    service: Opened,
    dependents: Vec<Opened>,
    /// Those that ran and were told to stop, in that order, and have not been told to start since.
    stopped: Vec<Opened>,
}

fn is_status(error: &Error, wanted: u32) -> bool {
    matches!(error, Error::Status { status, .. } if *status == wanted)
}

/// What a service that stopped instead of running says of it.
fn stopped_after_start(name: &str, status: &ServiceStatus) -> Error {
    let code = status.win32_exit_code;
    let specific = if code == error::SERVICE_SPECIFIC_ERROR {
        format!(" ({} of its own)", status.service_specific_exit_code)
    } else {
        String::new()
    };
    Error::Protocol(format!(
        "the service {name} stopped after its start, with the exit code {code}{specific}"
    ))
}

impl<T: Transport> ScmClient<T> {
    /// Waits for `service` (opened with `SERVICE_QUERY_STATUS`) to be in a [`current_state`](crate::current_state), and
    /// returns its status then. After `timeout`, fails with an [`Error::Protocol`] that says what it was waiting for.
    ///
    /// This only looks at the state, which another client may change: a service that stops while it starts is not seen
    /// as a failure, and waited for until the end.
    pub async fn wait_for_state(
        &self,
        service: &ContextHandle,
        state: u32,
        timeout: Duration,
    ) -> Result<ServiceStatus> {
        self.wait(service, "the service", state, &Limit::new(timeout)).await
    }

    /// Stops the service `name` and first, in the order that the server gives, the services that depend on it. Returns
    /// the names of those that ran, in the order in which they were stopped: to start them again, take the last one
    /// first. A service that is stopped is no error.
    ///
    /// `timeout` is for all of it; after it, the error is an [`Error::Protocol`] that says what was waited for. All the
    /// dependent services are opened before the first one is told to stop: without the rights to one of them, nothing
    /// stops.
    ///
    /// After a later error, those that ran are started again as well as that goes, the service itself too, and the first
    /// error is returned. This takes up to 30 seconds more: a service that did not stop in time may still do so, and is
    /// waited for. When the future is dropped, they stay stopped: use `timeout` rather than a timeout around this.
    /// Closing the services takes up to 10 seconds more, with a server that no longer answers.
    ///
    /// The caller needs the rights `SERVICE_STOP`, `SERVICE_START` and `SERVICE_QUERY_STATUS` to each service, and
    /// `SERVICE_ENUMERATE_DEPENDENTS` to this one.
    pub async fn stop_with_dependents(
        &self,
        sc_manager: &ContextHandle,
        name: &str,
        timeout: Duration,
    ) -> Result<Vec<String>> {
        let limit = Limit::new(timeout);
        let mut transition = self.open_target(sc_manager, name, &limit).await?;
        let result = self.stop_all(sc_manager, &mut transition, &limit).await;
        self.finish(&transition, result).await?;
        let service = transition.service.handle;
        let dependents = transition.stopped.into_iter().filter(|s| s.handle != service);
        Ok(dependents.map(|s| s.name).collect())
    }

    /// Restarts the service `name`: stops those that depend on it, then it, starts it, then starts those that ran, one
    /// after the other. A service that is stopped is only started.
    ///
    /// `timeout`, errors, a dropped future and the rights are as for
    /// [`stop_with_dependents`](Self::stop_with_dependents). A service that stops instead of running is an error with
    /// its exit code; it is not started a second time.
    pub async fn restart_service(&self, sc_manager: &ContextHandle, name: &str, timeout: Duration) -> Result<()> {
        let limit = Limit::new(timeout);
        let mut transition = self.open_target(sc_manager, name, &limit).await?;
        let result = self.restart(sc_manager, &mut transition, &limit).await;
        self.finish(&transition, result).await
    }

    async fn restart(&self, sc_manager: &ContextHandle, transition: &mut Transition, limit: &Limit) -> Result<()> {
        self.stop_all(sc_manager, transition, limit).await?;
        // It starts even if it was stopped, or stopping, before.
        let service = transition.service.clone();
        transition.stopped.retain(|s| s.handle != service.handle);
        transition.stopped.push(service);
        while let Some(next) = transition.stopped.pop() {
            self.start(&next.handle, &next.name, limit).await?;
        }
        Ok(())
    }

    /// Starts again what is stopped after an error, and closes the services.
    async fn finish(&self, transition: &Transition, result: Result<()>) -> Result<()> {
        if result.is_err() {
            let _ = timeout(RECOVERY_TIME, self.recover(transition)).await;
        }
        // The server closes them too, when the connection ends.
        let _ = timeout(CLOSE_TIME, async {
            for opened in transition.dependents.iter().chain([&transition.service]) {
                let _ = self.close(&opened.handle).await;
            }
        })
        .await;
        result
    }

    /// Starts the services that stopped, and those that still stop once they have. The caller limits the time.
    async fn recover(&self, transition: &Transition) {
        let mut left: Vec<&Opened> = transition.stopped.iter().rev().collect();
        loop {
            let mut later = Vec::new();
            let mut is_stopping = false;
            let mut is_service_stopping = false;
            for opened in left {
                // The others depend on the service, which comes first.
                if is_service_stopping {
                    later.push(opened);
                    continue;
                }
                match self.start_again(opened).await {
                    Ok(true) => {
                        is_stopping = true;
                        is_service_stopping = opened.handle == transition.service.handle;
                        later.push(opened);
                    }
                    // It may depend on the one that is stopping.
                    Err(Error::Status { .. }) if is_stopping => later.push(opened),
                    // The next one may start.
                    Ok(false) | Err(_) => {}
                }
            }
            if !is_stopping {
                return;
            }
            left = later;
            sleep(RECOVERY_PAUSE).await;
        }
    }

    /// Starts a service if it is stopped; whether it is still stopping.
    async fn start_again(&self, opened: &Opened) -> Result<bool> {
        let status = self.query_status(&opened.handle).await?;
        if status.current_state == current_state::STOPPED {
            let limit = Limit::new(RECOVERY_TIME);
            self.start(&opened.handle, &opened.name, &limit).await?;
        }
        Ok(status.current_state == current_state::STOP_PENDING)
    }

    async fn open_target(&self, sc_manager: &ContextHandle, name: &str, limit: &Limit) -> Result<Transition> {
        let more = access::SERVICE_ENUMERATE_DEPENDENTS;
        Ok(Transition {
            service: self.open_to_change(sc_manager, name, more, limit).await?,
            dependents: Vec::new(),
            stopped: Vec::new(),
        })
    }

    async fn open_to_change(
        &self,
        sc_manager: &ContextHandle,
        name: &str,
        more_access: u32,
        limit: &Limit,
    ) -> Result<Opened> {
        let rights = access::SERVICE_STOP | access::SERVICE_START | access::SERVICE_QUERY_STATUS | more_access;
        let open = self.open_service(sc_manager, name, rights);
        let handle = limit.hold(&format!("the service {name} to open"), open).await?;
        Ok(Opened {
            name: name.to_owned(),
            handle,
        })
    }

    /// Stops a service after its dependents.
    async fn stop_all(&self, sc_manager: &ContextHandle, transition: &mut Transition, limit: &Limit) -> Result<()> {
        let service = transition.service.clone();
        let goal = format!("the services that depend on {}", service.name);
        loop {
            let status = limit.hold(&goal, self.query_status(&service.handle)).await?;
            if status.current_state == current_state::STOPPED {
                return Ok(());
            }
            // With those that depend on them in turn, which come first.
            let active = self.dependent_services(&service.handle, service_state::ACTIVE);
            let mut to_stop = Vec::new();
            for dependent in limit.hold(&goal, active).await? {
                let name = dependent.service_name;
                let known = transition.dependents.iter().find(|d| d.name == name).cloned();
                let opened = match known {
                    Some(opened) => opened,
                    None => {
                        let opened = self.open_to_change(sc_manager, &name, 0, limit).await?;
                        transition.dependents.push(opened.clone());
                        opened
                    }
                };
                to_stop.push((opened, dependent.status.current_state));
            }
            to_stop.push((service.clone(), status.current_state));
            let mut result = Ok(());
            for (opened, state) in to_stop {
                if state != current_state::STOP_PENDING {
                    // Somebody may have started one that was stopped here.
                    transition.stopped.retain(|s| s.handle != opened.handle);
                    transition.stopped.push(opened.clone());
                }
                result = self.stop(&opened.handle, &opened.name, limit).await;
                if result.is_err() {
                    break;
                }
            }
            match result {
                // One started meanwhile.
                Err(e) if is_status(&e, error::DEPENDENT_SERVICES_RUNNING) => limit.pause(&goal, &status).await?,
                result => return result,
            }
        }
    }

    async fn stop(&self, service: &ContextHandle, name: &str, limit: &Limit) -> Result<()> {
        let name = format!("the service {name}");
        let goal = format!("{name} to accept to stop");
        loop {
            let status = limit.hold(&goal, self.query_status(service)).await?;
            match status.current_state {
                current_state::STOPPED => return Ok(()),
                current_state::STOP_PENDING => break,
                _ => {}
            }
            match limit.hold(&goal, self.control_service(service, control::STOP)).await {
                Ok(_) => break,
                Err(e) if is_status(&e, error::SERVICE_NOT_ACTIVE) => break,
                Err(e) if is_status(&e, error::SERVICE_CANNOT_ACCEPT_CTRL) => {
                    // It takes no control while it changes state, or it never takes this one.
                    let status = limit.hold(&goal, self.query_status(service)).await?;
                    if status.current_state == current_state::RUNNING && status.controls_accepted & ACCEPT_STOP == 0 {
                        return Err(e);
                    }
                    limit.pause(&goal, &status).await?;
                }
                Err(e) => return Err(e),
            }
        }
        self.wait(service, &name, current_state::STOPPED, limit).await?;
        Ok(())
    }

    async fn wait(&self, service: &ContextHandle, name: &str, state: u32, limit: &Limit) -> Result<ServiceStatus> {
        let goal = match state {
            current_state::STOPPED => format!("{name} to stop"),
            current_state::RUNNING => format!("{name} to run"),
            _ => format!("{name} to be in the state {state}"),
        };
        loop {
            let status = limit.hold(&goal, self.query_status(service)).await?;
            if status.current_state == state {
                return Ok(status);
            }
            limit.pause(&goal, &status).await?;
        }
    }

    /// Tells a service to start, even if it is still stopping.
    async fn request_start(&self, service: &ContextHandle, name: &str, limit: &Limit) -> Result<()> {
        let goal = format!("the service {name} to accept to start");
        loop {
            match limit.hold(&goal, self.start_service(service, &[])).await {
                Err(e) if is_status(&e, error::SERVICE_ALREADY_RUNNING) => {
                    // Also what the server says of a service that is not stopped yet.
                    let status = limit.hold(&goal, self.query_status(service)).await?;
                    match status.current_state {
                        current_state::STOP_PENDING | current_state::STOPPED => limit.pause(&goal, &status).await?,
                        _ => return Ok(()),
                    }
                }
                result => return result,
            }
        }
    }

    async fn start(&self, service: &ContextHandle, name: &str, limit: &Limit) -> Result<()> {
        self.request_start(service, name, limit).await?;
        let goal = format!("the service {name} to run");
        loop {
            let status = limit.hold(&goal, self.query_status(service)).await?;
            match status.current_state {
                current_state::RUNNING => return Ok(()),
                current_state::STOPPED => return Err(stopped_after_start(name, &status)),
                _ => limit.pause(&goal, &status).await?,
            }
        }
    }
}
