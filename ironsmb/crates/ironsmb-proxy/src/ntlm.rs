//! Inbound NTLM with the proxy's own users, through ironsmb-server's acceptor.

use std::sync::Arc;

use ironsmb_server::{Acceptor, ServerConfig, User};

use crate::terminate::{AuthStep, Authenticator, AuthenticatorFactory};

struct Ntlm(Acceptor);

impl Authenticator for Ntlm {
    fn step(&mut self, token: &[u8]) -> Result<AuthStep, String> {
        match self.0.step(token).map_err(|e| e.to_string())? {
            ironsmb_server::AuthStep::Continue(token) => Ok(AuthStep::Continue(token)),
            ironsmb_server::AuthStep::Done {
                token,
                user,
                session_key,
                ..
            } => Ok(AuthStep::Done {
                token,
                user,
                session_key,
            }),
        }
    }
}

/// Clients authenticate to the proxy with NTLM (in SPNEGO) as one of `users`: the proxy's own accounts, not those
/// of the server.
pub fn ntlm_users(users: Vec<User>, computer_name: &str) -> AuthenticatorFactory {
    let config = Arc::new(ServerConfig {
        users,
        computer_name: computer_name.to_owned(),
        ..ServerConfig::default()
    });
    Arc::new(move || {
        let acceptor = Acceptor::new(&config).map_err(|e| e.to_string())?;
        Ok(Box::new(Ntlm(acceptor)) as Box<dyn Authenticator>)
    })
}
