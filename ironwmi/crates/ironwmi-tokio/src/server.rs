//! What administers the server of a client.

use ironwmi_connector::{Features, ServerOverview, Shares, Storage};

use crate::client::WmiClient;
use crate::error::Result;

impl WmiClient {
    /// What to know first about the server. The client is on the namespace `root\cimv2`.
    pub async fn overview(&self) -> Result<ServerOverview> {
        ServerOverview::read(self).await
    }

    /// The roles and features of the server. The client is on the namespace `root\Microsoft\Windows\ServerManager`.
    pub fn features(&self) -> Features<&Self> {
        Features::new(self)
    }

    /// The SMB shares of the server. The client is on the namespace `root\Microsoft\Windows\SMB`.
    pub fn shares(&self) -> Shares<&Self> {
        Shares::new(self)
    }

    /// The disks of the server, their partitions and volumes. The client is on the namespace
    /// `root\Microsoft\Windows\Storage`.
    pub fn storage(&self) -> Storage<&Self> {
        Storage::new(self)
    }
}

#[cfg(feature = "winrm")]
impl crate::WinRmClient {
    /// What to know first about the server. The client is on the namespace `root\cimv2`.
    pub async fn overview(&mut self) -> Result<ServerOverview> {
        ServerOverview::read(self).await
    }

    /// The roles and features of the server. The client is on the namespace `root\Microsoft\Windows\ServerManager`.
    pub fn features(&mut self) -> Features<&mut Self> {
        Features::new(self)
    }

    /// The SMB shares of the server. The client is on the namespace `root\Microsoft\Windows\SMB`.
    pub fn shares(&mut self) -> Shares<&mut Self> {
        Shares::new(self)
    }

    /// The disks of the server, their partitions and volumes. The client is on the namespace
    /// `root\Microsoft\Windows\Storage`.
    pub fn storage(&mut self) -> Storage<&mut Self> {
        Storage::new(self)
    }
}

/// Whatever the namespace of the client.
#[cfg(feature = "winrm")]
impl crate::WmiQueryClient {
    /// What to know first about the server.
    pub async fn overview(&mut self) -> Result<ServerOverview> {
        ServerOverview::read(self.within("root\\cimv2")).await
    }

    /// The roles and features of the server.
    pub fn features(&mut self) -> Features<crate::access::InNamespace<'_>> {
        Features::new(self.within("root\\Microsoft\\Windows\\ServerManager"))
    }

    /// The SMB shares of the server.
    pub fn shares(&mut self) -> Shares<crate::access::InNamespace<'_>> {
        Shares::new(self.within("root\\Microsoft\\Windows\\SMB"))
    }

    /// The disks of the server, their partitions and volumes.
    pub fn storage(&mut self) -> Storage<crate::access::InNamespace<'_>> {
        Storage::new(self.within("root\\Microsoft\\Windows\\Storage"))
    }

    fn within(&mut self, namespace: &str) -> crate::access::InNamespace<'_> {
        crate::access::InNamespace {
            client: self,
            namespace: namespace.to_owned(),
        }
    }
}
