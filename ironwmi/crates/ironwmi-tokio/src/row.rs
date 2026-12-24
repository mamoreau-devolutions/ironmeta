//! The paths of WinRM as rows have them.

pub(crate) use ironwmi_connector::row::*;

/// The object path of an endpoint reference, with its namespace.
#[cfg(feature = "winrm")]
pub(crate) fn path_of(reference: &ironwmi_wsman::Reference) -> String {
    let path = reference.to_path();
    let uri = reference
        .resource_uri
        .strip_prefix(ironwmi_wsman::request::WMI_RESOURCE_PREFIX);
    match uri.and_then(|uri| uri.rsplit_once('/')) {
        Some((namespace, _)) => format!("{}:{path}", namespace.replace('/', "\\")),
        None => path,
    }
}
