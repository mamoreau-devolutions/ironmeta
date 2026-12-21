//! A WMI refresher over DCOM: objects and enumerations read again with one call.

use core::ops::Deref;

use ironmsrpc_async::dcom::{ComObject, Connect, new_cid, orpc_this};
use ironwmi_connector::{RefreshMode, RefreshTarget, Refreshed, RefresherState};
use ironwmi_pdu::{IID_IWBEM_REFRESHING_SERVICES, WbemStatus};
use ironwmi_wmio::EncodingUnit;

use crate::client::WmiClient;
use crate::error::{Error, Result};

/// A refresher on the namespace of a [`WmiClient`] ([MS-WMI] 3.2.4.5), from [`WmiClient::refresher`].
///
/// Add objects ([`Refresher::add_object`], [`Refresher::add_template`]) and enumerations
/// ([`Refresher::add_enum`]), then read all of them with [`Refresher::refresh`]. What the server refreshes
/// itself (high-performance classes, such as `Win32_PerfRawData_*` on Windows) comes in one
/// `RemoteRefresh`; the rest is read with `GetObject` and `CreateInstanceEnum`.
///
/// `H` is how the refresher holds its client: a reference from [`WmiClient::refresher`], or a shared
/// handle (`Rc<WmiClient<C>>`, `Arc<WmiClient<C>>`) from [`Refresher::with_client`], for a refresher that
/// outlives a borrow (a JavaScript object in the browser).
///
/// [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
#[derive(Debug)]
pub struct Refresher<C: Connect, H: Deref<Target = WmiClient<C>>> {
    client: H,
    refreshing: ComObject<C>,
    remote: Option<ComObject<C>>,
    state: RefresherState,
}

impl<C: Connect> WmiClient<C> {
    /// A new refresher (`IWbemRefreshingServices` of this client's `IWbemServices`), named `IRONWMI` with
    /// a new refresher id.
    pub async fn refresher(&self) -> Result<Refresher<C, &Self>> {
        Refresher::with_client(self, "IRONWMI").await
    }

    /// [`WmiClient::refresher`] for the client machine `machine_name` (its NetBIOS name).
    pub async fn refresher_named(&self, machine_name: &str) -> Result<Refresher<C, &Self>> {
        Refresher::with_client(self, machine_name).await
    }
}

impl<C: Connect, H: Deref<Target = WmiClient<C>>> Refresher<C, H> {
    /// A new refresher on the namespace of `client`, for the client machine `machine_name` (its NetBIOS
    /// name).
    pub async fn with_client(client: H, machine_name: &str) -> Result<Self> {
        let refreshing = client.services().query_interface(IID_IWBEM_REFRESHING_SERVICES).await?;
        let refresher_id = new_cid()?;
        // A process id is not known everywhere (WebAssembly): any number unique within the client will do.
        let [a, b, c, d, ..] = refresher_id.to_le_bytes();
        Ok(Self {
            client,
            refreshing,
            remote: None,
            state: RefresherState::new(machine_name, u32::from_le_bytes([a, b, c, d]), refresher_id),
        })
    }

    /// The entries and their mode.
    pub fn state(&self) -> &RefresherState {
        &self.state
    }

    /// Whether the entry `id` is refreshed by the server (`WBEM_REFRESH_TYPE_REMOTE`) rather than read by
    /// the client.
    pub fn is_remote(&self, id: u32) -> Option<bool> {
        self.state.entry(id).map(|e| e.mode == RefreshMode::Remote)
    }

    /// Adds the instance at `path`; returns the id of its entry.
    pub async fn add_object(&mut self, path: &str) -> Result<u32> {
        self.add(RefreshTarget::Object(path.to_owned())).await
    }

    /// Adds the instance that `template` identifies by its keys.
    pub async fn add_template(&mut self, template: EncodingUnit) -> Result<u32> {
        self.add(RefreshTarget::Template(Box::new(template))).await
    }

    /// Adds all the instances of `class`.
    pub async fn add_enum(&mut self, class: &str) -> Result<u32> {
        self.add(RefreshTarget::Enum(class.to_owned())).await
    }

    async fn add(&mut self, target: RefreshTarget) -> Result<u32> {
        let (opnum, request) = self.state.add_request(&orpc_this()?, &target, self.client.context())?;
        let response = self.refreshing.call(opnum, &request).await?;
        let added = self.state.add_response(&target, &response)?;
        if let Some(objref) = added.refresher {
            let remote = self.refreshing.unmarshal(&objref).await?;
            if let Some(old) = self.remote.replace(remote)
                && let Err(error) = old.release().await
            {
                tracing::debug!(%error, "releasing IWbemRemoteRefresher");
            }
        }
        Ok(added.id)
    }

    /// The current instances of every entry, in the order of the entries.
    pub async fn refresh(&mut self) -> Result<Vec<Refreshed>> {
        let mut remote = Vec::new();
        if self.state.has_remote() {
            let refresher = self.remote()?;
            let response = refresher
                .call(
                    RefresherState::REFRESH_OPNUM,
                    &RefresherState::refresh_request(&orpc_this()?)?,
                )
                .await?;
            remote = self.state.refresh_response(&response)?;
        }
        let mut refreshed = Vec::with_capacity(self.state.entries().len());
        for entry in self.state.entries() {
            match &entry.mode {
                RefreshMode::Remote => {
                    if let Some(index) = remote.iter().position(|r| r.id == entry.id) {
                        refreshed.push(remote.swap_remove(index));
                    }
                }
                RefreshMode::Fallback { path, .. } => {
                    let instances = if entry.enumeration {
                        self.client.instances(path).await?
                    } else {
                        match self.client.get_instance(path).await {
                            Ok(instance) => vec![instance],
                            Err(error) if error.status() == Some(WbemStatus::WBEM_E_NOT_FOUND) => Vec::new(),
                            Err(error) => return Err(error),
                        }
                    };
                    refreshed.push(Refreshed {
                        id: entry.id,
                        instances,
                    });
                }
            }
        }
        Ok(refreshed)
    }

    /// Stops refreshing the entry `id`.
    pub async fn remove(&mut self, id: u32) -> Result<()> {
        if let Some(request) = self.state.remove(&orpc_this()?, id)? {
            let response = self.remote()?.call(RefresherState::STOP_OPNUM, &request).await?;
            RefresherState::stop_response(&response)?;
        }
        Ok(())
    }

    /// Finds the remote refresher again (`GetRemoteRefresher`), as after a lost connection; when the server
    /// made a new one, adds the remote entries back (`ReconnectRemoteRefresher`) and returns those that
    /// failed, which are dropped.
    pub async fn reconnect(&mut self) -> Result<Vec<(u32, WbemStatus)>> {
        let response = self
            .refreshing
            .call(
                RefresherState::GET_REMOTE_OPNUM,
                &self.state.get_remote_request(&orpc_this()?)?,
            )
            .await?;
        let (objref, new) = self.state.get_remote_response(&response)?;
        let remote = self.refreshing.unmarshal(&objref).await?;
        if let Some(old) = self.remote.replace(remote)
            && let Err(error) = old.release().await
        {
            tracing::debug!(%error, "releasing IWbemRemoteRefresher");
        }
        if !new {
            return Ok(Vec::new());
        }
        let response = self
            .refreshing
            .call(
                RefresherState::RECONNECT_OPNUM,
                &self.state.reconnect_request(&orpc_this()?)?,
            )
            .await?;
        Ok(self.state.reconnect_response(&response)?)
    }

    fn remote(&self) -> Result<&ComObject<C>> {
        self.remote
            .as_ref()
            .ok_or_else(|| Error::Wmi(ironwmi_connector::Error::Protocol("no remote refresher".into())))
    }

    /// Releases the refresher's objects.
    pub async fn close(mut self) -> Result<()> {
        if let Some(remote) = self.remote.take() {
            remote.release().await?;
        }
        self.refreshing.release().await?;
        Ok(())
    }
}
