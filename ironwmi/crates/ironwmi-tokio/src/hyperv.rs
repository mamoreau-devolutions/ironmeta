//! The virtual machines of a client.

use ironwmi_connector::HyperV;

use crate::client::WmiClient;

impl WmiClient {
    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv(&self) -> HyperV<&Self> {
        HyperV::new(self)
    }
}

#[cfg(feature = "winrm")]
impl crate::WinRmClient {
    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv(&mut self) -> HyperV<&mut Self> {
        HyperV::new(self)
    }
}

#[cfg(feature = "winrm")]
impl crate::WmiQueryClient {
    /// The virtual machines of the server, whatever the namespace of the client.
    pub fn hyperv(&mut self) -> HyperV<crate::access::InNamespace<'_>> {
        let client = crate::access::InNamespace {
            client: self,
            namespace: "root\\virtualization\\v2".to_owned(),
        };
        HyperV::new(client)
    }
}
