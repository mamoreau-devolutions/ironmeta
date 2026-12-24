//! Methods that go on after they return, and their jobs.

use ironwmi_connector::Jobs;

use crate::client::WmiClient;

impl WmiClient {
    /// Methods that may give a job, and their jobs.
    pub fn jobs(&self) -> Jobs<&Self> {
        Jobs::new(self)
    }
}

#[cfg(feature = "winrm")]
impl crate::WinRmClient {
    /// Methods that may give a job, and their jobs.
    pub fn jobs(&mut self) -> Jobs<&mut Self> {
        Jobs::new(self)
    }
}

#[cfg(feature = "winrm")]
impl crate::WmiQueryClient {
    /// Methods that may give a job, and their jobs. The paths can have a namespace.
    pub fn jobs(&mut self) -> Jobs<crate::access::InNamespace<'_>> {
        Jobs::new(self.in_own_namespace())
    }
}
