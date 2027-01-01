//! The connections to Hyper-V hosts, each in a task of its own off the UI thread.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use hvmanager_core::{HostInfo, HvError, HyperVClient, ServerConnectionConfig, VmSummary};
use tokio::sync::{mpsc, oneshot};
use tracing::info;

/// What an operation on a client returns: `Box::pin(async move { … })`.
pub type ClientFuture<'a, T> = Pin<Box<dyn Future<Output = hvmanager_core::Result<T>> + Send + 'a>>;

/// An operation sent by [`crate::state::AppState::run`]. It gets the error when there is no connection to use.
pub type ClientJob = Box<
    dyn for<'a> FnOnce(hvmanager_core::Result<&'a mut HyperVClient>) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>
        + Send,
>;

/// The connection that an operation runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The one that serves the window: later operations on the host wait for this one.
    Shared,
    /// One of its own, for what can take minutes.
    Dedicated,
}

/// What the main window shows of a host.
pub struct HostContent {
    pub info: HostInfo,
    /// Empty when the service that knows them does not run.
    pub vms: Vec<VmSummary>,
}

pub async fn read_host(client: &mut HyperVClient) -> hvmanager_core::Result<HostContent> {
    let info = client.host_info().await?;
    let vms = if info.vmms_running {
        client.list_vms().await?
    } else {
        Vec::new()
    };
    Ok(HostContent { info, vms })
}

struct Link {
    config: ServerConnectionConfig,
    jobs: mpsc::UnboundedSender<ClientJob>,
}

/// Runs operations on hosts for the UI thread.
#[derive(Clone)]
pub struct BackendHandle {
    runtime: tokio::runtime::Handle,
    links: Rc<RefCell<HashMap<String, Link>>>,
}

impl BackendHandle {
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        Self {
            runtime,
            links: Rc::default(),
        }
    }

    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }

    /// Connect to a host, in place of the connection that `server_key` has.
    pub fn connect(
        &self,
        server_key: &str,
        config: ServerConnectionConfig,
    ) -> oneshot::Receiver<hvmanager_core::Result<HostContent>> {
        let (content_tx, content_rx) = oneshot::channel();
        let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
        let link = Link {
            config: config.clone(),
            jobs: jobs_tx,
        };
        self.links.borrow_mut().insert(server_key.to_owned(), link);
        self.runtime.spawn(serve(config, content_tx, jobs_rx));
        content_rx
    }

    /// The connection ends after the operations that wait for it.
    pub fn disconnect(&self, server_key: &str) {
        self.links.borrow_mut().remove(server_key);
    }

    pub fn run(&self, server_key: &str, lane: Lane, job: ClientJob) {
        let links = self.links.borrow();
        let refused = match links.get(server_key) {
            Some(link) if lane == Lane::Shared => link.jobs.send(job).err().map(|unsent| unsent.0),
            Some(link) => {
                let config = link.config.clone();
                self.runtime.spawn(async move {
                    match HyperVClient::connect(config).await {
                        Ok(mut client) => {
                            job(Ok(&mut client)).await;
                            let _ = client.close().await;
                        }
                        Err(err) => job(Err(err)).await,
                    }
                });
                None
            }
            None => Some(job),
        };
        if let Some(job) = refused {
            self.runtime.spawn(job(Err(not_connected())));
        }
    }
}

fn not_connected() -> HvError {
    HvError::InvalidInput("There is no connection to the server.".to_owned())
}

/// Run the operations of a host one after the other, until the [`Link`] is dropped.
async fn serve(
    config: ServerConnectionConfig,
    content: oneshot::Sender<hvmanager_core::Result<HostContent>>,
    mut jobs: mpsc::UnboundedReceiver<ClientJob>,
) {
    let label = config.label().to_owned();
    let connected = async {
        let mut client = HyperVClient::connect(config).await?;
        let content = read_host(&mut client).await?;
        Ok((client, content))
    };
    let mut client = match connected.await {
        Ok((client, first)) => {
            info!(host = %label, machines = first.vms.len(), "Connected");
            let _ = content.send(Ok(first));
            client
        }
        Err(err) => {
            let _ = content.send(Err(err));
            jobs.close();
            while let Some(job) = jobs.recv().await {
                job(Err(not_connected())).await;
            }
            return;
        }
    };
    while let Some(job) = jobs.recv().await {
        job(Ok(&mut client)).await;
    }
    let _ = client.close().await;
}
