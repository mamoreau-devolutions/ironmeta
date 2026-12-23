//! The login of the SMB session under named pipes (`ncacn_np`).

use ironmsrpc_connector::{AuthPackage, Credentials, SspiBackend};

use crate::Result;

/// The SMB credentials of the same user, with the same security package and library.
///
/// The SMB session has its own login: this gives it the choice of [`Credentials::backend`], and fails when the library cannot
/// do what the credentials ask for.
pub fn smb_credentials(credentials: &Credentials) -> Result<ironsmb_tokio::Credentials> {
    let mut smb = ironsmb_tokio::Credentials::new(credentials.username.clone(), credentials.password.clone());
    smb.backend = match credentials.checked_backend()? {
        SspiBackend::System => ironsmb_tokio::connector::SspiBackend::System,
        _ => ironsmb_tokio::connector::SspiBackend::Portable,
    };
    smb.domain.clone_from(&credentials.domain);
    smb.kdc_url.clone_from(&credentials.kdc_url);
    smb.package = match credentials.package {
        AuthPackage::Ntlm => ironsmb_tokio::connector::SspiPackage::Ntlm,
        AuthPackage::Kerberos => ironsmb_tokio::connector::SspiPackage::Kerberos,
        AuthPackage::Negotiate => ironsmb_tokio::connector::SspiPackage::Negotiate,
    };
    Ok(match &credentials.logon {
        Some(logon) if credentials.is_current_user() => logon
            .run(|| smb.with_current_logon())?
            .map_err(ironsmb_tokio::Error::from)?,
        _ => smb,
    })
}
