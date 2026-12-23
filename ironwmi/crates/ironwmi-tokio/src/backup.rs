//! `IWbemBackupRestore` and `IWbemBackupRestoreEx` ([MS-WMI] 3.1.4.10, 3.1.4.11): backing the server's CIM
//! repository up to a file on the server, restoring it, or pausing it while it is copied.
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::dcom::{DcomClient, orpc_this};
use ironwmi_pdu::{
    CLSID_WBEM_BACKUP_RESTORE, IID_IWBEM_BACKUP_RESTORE, IID_IWBEM_BACKUP_RESTORE_EX, OPNUM_BACKUP, OPNUM_PAUSE,
    OPNUM_RESTORE, OPNUM_RESUME, WbemStatus, flags,
};

use std::time::Duration;

use crate::error::{Error, Result};
use crate::object::{Object, Timeouts};

/// The `WbemBackupRestore` object of a server. Its calls need an administrator; paths are the server's.
#[derive(Debug)]
pub struct WmiBackupRestore {
    dcom: DcomClient,
    object: Object,
    /// `IWbemBackupRestoreEx`, when the server implements it.
    ex: Option<Object>,
}

impl WmiBackupRestore {
    /// Activates `WbemBackupRestore` on `host`.
    pub async fn connect(host: &str, credentials: Credentials) -> Result<Self> {
        Self::connect_with(DcomClient::new(host, credentials)).await
    }

    /// Activates `WbemBackupRestore` through `dcom`.
    pub async fn connect_with(dcom: DcomClient) -> Result<Self> {
        Self::connect_with_timeouts(dcom, Timeouts::default()).await
    }

    /// [`WmiBackupRestore::connect_with`] with other time limits: a large repository needs a longer
    /// [`Timeouts::request`].
    pub async fn connect_with_timeouts(dcom: DcomClient, timeouts: Timeouts) -> Result<Self> {
        timeouts
            .connecting(Box::pin(Self::activate(dcom, timeouts.request)))
            .await
    }

    async fn activate(dcom: DcomClient, limit: Option<Duration>) -> Result<Self> {
        let object = dcom
            .activate(CLSID_WBEM_BACKUP_RESTORE, IID_IWBEM_BACKUP_RESTORE)
            .await?;
        let object = Object::new(object, limit);
        let ex = match object.query_interface(IID_IWBEM_BACKUP_RESTORE_EX).await {
            Ok(ex) => Some(ex),
            Err(error) => {
                tracing::debug!(%error, "no IWbemBackupRestoreEx");
                None
            }
        };
        Ok(Self { dcom, object, ex })
    }

    /// The DCOM client.
    pub fn dcom(&self) -> &DcomClient {
        &self.dcom
    }

    /// Whether the server implements `IWbemBackupRestoreEx` (`pause` and `resume`).
    pub fn is_extended(&self) -> bool {
        self.ex.is_some()
    }

    /// `Backup`: writes the repository to `file`, a path on the server.
    pub async fn backup(&self, file: &str) -> Result<()> {
        let stub = ironwmi_pdu::backup_request(&orpc_this(), file).map_err(wmi)?;
        call(&self.object, "IWbemBackupRestore::Backup", OPNUM_BACKUP, &stub).await
    }

    /// `Restore`: replaces the repository with the backup in `file`, shutting the active clients down first
    /// (`WBEM_FLAG_BACKUP_RESTORE_FORCE_SHUTDOWN`; Windows refuses a restore without it). The connections of
    /// every client, this one's included, then fail with `WBEM_E_INVALID_NAMESPACE`: log in again.
    pub async fn restore(&self, file: &str) -> Result<()> {
        let stub =
            ironwmi_pdu::restore_request(&orpc_this(), file, flags::BACKUP_RESTORE_FORCE_SHUTDOWN).map_err(wmi)?;
        call(&self.object, "IWbemBackupRestore::Restore", OPNUM_RESTORE, &stub).await
    }

    /// `Pause`: the server holds the repository in a consistent state, so that it can be copied, until
    /// `resume` (Windows resumes by itself after 15 minutes). `WBEM_E_INVALID_OPERATION` if it already is.
    pub async fn pause(&self) -> Result<()> {
        self.extended("IWbemBackupRestoreEx::Pause", OPNUM_PAUSE).await
    }

    /// `Resume`: ends `pause`. `WBEM_E_INVALID_OPERATION` if the server is not paused.
    pub async fn resume(&self) -> Result<()> {
        self.extended("IWbemBackupRestoreEx::Resume", OPNUM_RESUME).await
    }

    async fn extended(&self, operation: &'static str, opnum: u16) -> Result<()> {
        let ex = self.ex.as_ref().ok_or_else(|| {
            wmi(ironwmi_connector::Error::Wbem {
                operation,
                status: WbemStatus::WBEM_E_NOT_SUPPORTED,
            })
        })?;
        let stub = ironwmi_pdu::pause_resume_request(&orpc_this()).map_err(wmi)?;
        call(ex, operation, opnum, &stub).await
    }

    /// Releases the object.
    pub async fn close(self) -> Result<()> {
        if let Some(ex) = self.ex {
            ex.release().await?;
        }
        self.object.release().await?;
        Ok(())
    }
}

async fn call(object: &Object, operation: &'static str, opnum: u16, stub: &[u8]) -> Result<()> {
    let response = object.call(opnum, stub).await?;
    let status = ironwmi_pdu::decode_status(&response).map_err(wmi)?;
    if status.is_error() {
        return Err(wmi(ironwmi_connector::Error::Wbem { operation, status }));
    }
    Ok(())
}

fn wmi(error: impl Into<ironwmi_connector::Error>) -> Error {
    Error::Wmi(error.into())
}
