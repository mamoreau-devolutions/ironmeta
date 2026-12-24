use std::sync::Arc;

use sspi::network_client::NetworkClient;

use crate::network::{AsyncNetworkClient, now};
use crate::sspi_auth::{Mechanism, SspiSession};
use crate::{ConnectorError, ConnectorResult, Credentials};

/// The client side of a SPNEGO authentication without LDAP, for a protocol that carries the tokens and the protected
/// data its own way: Active Directory Web Services.
///
/// What it protects is always signed and encrypted, and must be sent and received in order.
#[derive(Debug)]
pub struct Negotiation {
    sspi: Box<SspiSession>,
}

impl Negotiation {
    /// `target` is the service principal name, unless `credentials` have one. `client_name` is the name of this computer
    /// for NTLM and Kerberos.
    ///
    /// This may block with the system library ([`Credentials::uses_system_library`]).
    pub fn new(
        credentials: &Credentials,
        target: &str,
        client_name: &str,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let target = credentials.spn.clone().unwrap_or_else(|| target.to_owned());
        let sspi = SspiSession::new(credentials, target, client_name, true, Mechanism::Spnego, None, network)?;
        Ok(Self { sspi: Box::new(sspi) })
    }

    /// `true` when a step may block, as for [`Bind::may_block`](crate::Bind::may_block).
    pub fn may_block(&self) -> bool {
        self.sspi.may_block()
    }

    /// `true` when this side has authenticated the server and needs no more tokens.
    pub fn is_complete(&self) -> bool {
        self.sspi.is_complete()
    }

    /// Takes the token of the server, `None` the first time, and gives the next one to send, which may be empty at the end.
    pub fn step(&mut self, token: Option<&[u8]>) -> ConnectorResult<Vec<u8>> {
        now(self.sspi.step(token, None))
            .unwrap_or(Err(ConnectorError::InvalidState("the network client is not blocking")))
    }

    /// [`Negotiation::step`], with the requests of sspi-rs to the KDC sent through `network`, asynchronously.
    pub async fn step_async(
        &mut self,
        token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<Vec<u8>> {
        self.sspi.step(token, Some(network)).await
    }

    /// Signs and encrypts `plaintext`.
    pub fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        self.check_complete()?;
        self.sspi.seal(plaintext)
    }

    /// Verifies and decrypts what the server sealed.
    pub fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        self.check_complete()?;
        self.sspi.unseal(token)
    }

    fn check_complete(&self) -> ConnectorResult<()> {
        if self.is_complete() {
            Ok(())
        } else {
            Err(ConnectorError::InvalidState("the authentication is not complete"))
        }
    }
}
