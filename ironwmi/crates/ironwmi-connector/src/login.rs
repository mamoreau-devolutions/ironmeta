//! Logging in to a namespace: `IWbemLevel1Login::NTLMLogin` on the activated `WbemLevel1Login` object.

use ironmsrpc_dcom::{ObjRef, OrpcThis};
use ironwmi_pdu::{InterfaceResponse, OPNUM_NTLM_LOGIN, ntlm_login_request};

use crate::error::{Error, Result, check};

/// The `NTLMLogin` call, despite its name the login of every authentication package: the caller is the
/// identity of the DCOM connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The namespace, such as `root\cimv2` or `//./root/cimv2`.
    pub namespace: String,
    /// The preferred locale, such as `MS_409`; `None` lets the server choose.
    pub locale: Option<String>,
}

impl Login {
    pub const OPNUM: u16 = OPNUM_NTLM_LOGIN;

    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            locale: None,
        }
    }

    /// The namespace as `NTLMLogin` expects it: `//./root/cimv2` for `root\cimv2`.
    pub fn network_resource(&self) -> String {
        let namespace = self.namespace.replace('\\', "/");
        if namespace.starts_with("//") {
            namespace
        } else {
            format!("//./{}", namespace.trim_start_matches('/'))
        }
    }

    /// The stub of the `NTLMLogin` request.
    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(ntlm_login_request(
            orpc_this,
            &self.network_resource(),
            self.locale.as_deref(),
        )?)
    }

    /// The `IWbemServices` reference of the response; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemLevel1Login::NTLMLogin", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("NTLMLogin succeeded without IWbemServices".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_resource() {
        assert_eq!(Login::new("root\\cimv2").network_resource(), "//./root/cimv2");
        assert_eq!(Login::new("/root/cimv2").network_resource(), "//./root/cimv2");
        assert_eq!(
            Login::new("//server/root/default").network_resource(),
            "//server/root/default"
        );
    }
}
