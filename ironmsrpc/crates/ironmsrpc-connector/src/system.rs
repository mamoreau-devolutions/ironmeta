//! Windows' own SSPI as a [`SecurityProvider`].

use ironmsrpc_pdu::{AuthLevel, AuthType};
use system_sspi::{Buffer, Context, Identity, Options, Package, Protection, Sizes};

use crate::config::{AuthPackage, Credentials};
use crate::security::{ProtectedPdu, SecurityProvider, SecurityToken, SecurityUse};
use crate::{ConnectorError, ConnectorResult};

/// A client security context of Windows.
#[derive(Debug)]
pub(crate) struct SystemProvider {
    context: Context,
    auth_type: AuthType,
    /// Known once the context is established, and asked for once: every PDU needs them.
    established: Option<Established>,
}

#[derive(Debug, Clone, Copy)]
struct Established {
    /// NTLM protects the PDUs, raw or chosen by SPNEGO.
    is_ntlm: bool,
    sizes: Sizes,
}

impl SystemProvider {
    /// The current user is that of the calling thread, unless the credentials have one.
    pub(crate) fn new(credentials: &Credentials, target: &str, usage: SecurityUse) -> ConnectorResult<Self> {
        let identity = if !credentials.username.is_empty() {
            Identity::account(
                &credentials.username,
                credentials.domain.as_deref(),
                &credentials.password,
            )
        } else if let Some(logon) = &credentials.logon {
            Identity::User(logon.0.as_ref().map_err(Clone::clone)?)
        } else {
            Identity::CurrentUser
        };
        let (package, auth_type) = match credentials.package {
            AuthPackage::Negotiate => (Package::Negotiate, AuthType::GSS_NEGOTIATE),
            AuthPackage::Ntlm => (Package::Ntlm, AuthType::WINNT),
            AuthPackage::Kerberos => (Package::Kerberos, AuthType::GSS_KERBEROS),
        };
        let options = Options::new(Protection::IntegrityAndPrivacy).with_kdc_proxy(credentials.system_kdc_proxy()?);
        let options = match usage {
            SecurityUse::Rpc => options.with_dce_style(true),
            SecurityUse::Http { channel_bindings } => options.with_channel_bindings(channel_bindings),
        };
        Ok(Self {
            context: Context::new(identity, package, target, options)?,
            auth_type,
            established: None,
        })
    }

    fn established(&mut self) -> ConnectorResult<Established> {
        if let Some(established) = self.established {
            return Ok(established);
        }
        let established = Established {
            is_ntlm: self.context.package()? == Package::Ntlm,
            sizes: self.context.sizes()?,
        };
        Ok(*self.established.insert(established))
    }
}

/// The buffers of a PDU, in the layout of [MS-RPCE] 3.3.1.5.2.2. NTLM signs the header and the trailer whether or not
/// header signing was negotiated, Kerberos only when it was.
fn buffers<'a>(pdu: &'a mut ProtectedPdu<'_>, is_ntlm: bool) -> [Buffer<'a>; 4] {
    let around = if pdu.sign_header || is_ntlm {
        Buffer::ReadOnlyWithChecksum
    } else {
        Buffer::ReadOnly
    };
    [
        around(pdu.header),
        Buffer::Data(pdu.body),
        around(pdu.trailer),
        Buffer::Token(pdu.token),
    ]
}

impl SecurityProvider for SystemProvider {
    fn auth_type(&self) -> AuthType {
        self.auth_type
    }

    fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken> {
        let step = self.context.step(server_token)?;
        tracing::debug!(?step, "Windows InitializeSecurityContext");
        Ok(SecurityToken {
            token: step.token,
            complete: step.complete,
        })
    }

    fn token_size(&mut self, level: AuthLevel) -> ConnectorResult<usize> {
        let sizes = self.established()?.sizes;
        Ok(if level == AuthLevel::PKT_PRIVACY {
            sizes.security_trailer
        } else {
            sizes.signature
        })
    }

    fn protect(&mut self, mut pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        let Established { is_ntlm, .. } = self.established()?;
        let (seal, size) = (pdu.seal, pdu.token.len());
        let mut buffers = buffers(&mut pdu, is_ntlm);
        let lengths = if seal {
            self.context.encrypt(&mut buffers)?
        } else {
            self.context.sign(&mut buffers)?
        };
        if lengths.token != size {
            // The PDU has the length already, and it is signed.
            return Err(ConnectorError::protocol(format!(
                "Windows made a token of {} bytes, and said {size}",
                lengths.token
            )));
        }
        Ok(())
    }

    fn unprotect(&mut self, mut pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        let Established { is_ntlm, .. } = self.established()?;
        let seal = pdu.seal;
        let mut buffers = buffers(&mut pdu, is_ntlm);
        if seal {
            self.context.decrypt(&mut buffers)?;
        } else {
            self.context.verify(&mut buffers)?;
        }
        Ok(())
    }
}
