//! The dialog to connect to a Hyper-V host.

use hvmanager_core::{AuthMethod, ServerConnectionConfig, TransportKind};
use rustolonia::Result;

use super::form::{Dialog, Form, Page, open_dialog};
use crate::credentials;
use crate::state::AppState;

struct ConnectDraft {
    is_local: bool,
    /// Empty for the usual one.
    port: String,
    config: ServerConnectionConfig,
    saves_password: bool,
}

impl ConnectDraft {
    fn new(config: Option<&ServerConnectionConfig>) -> Self {
        let config = config.cloned().unwrap_or_else(|| ServerConnectionConfig {
            host: String::new(),
            display_name: None,
            ..ServerConnectionConfig::local()
        });
        Self {
            is_local: config.is_local() || (cfg!(windows) && config.host.is_empty()),
            port: config.port.map(|port| port.to_string()).unwrap_or_default(),
            config,
            saves_password: false,
        }
    }

    fn problem(&self) -> Option<String> {
        let config = &self.config;
        if !self.is_local && config.host.trim().is_empty() {
            return Some("Enter the name or the address of the computer.".to_owned());
        }
        if !config.use_current_user && config.username.trim().is_empty() {
            return Some("Enter the name of the user.".to_owned());
        }
        let port = self.port.trim();
        let is_port = port.is_empty() || port.parse::<u16>().is_ok_and(|port| port != 0);
        (!is_port).then(|| "The port is a number from 1 to 65535.".to_owned())
    }

    fn to_config(&self) -> ServerConnectionConfig {
        let mut config = self.config.clone();
        if self.is_local {
            let local = ServerConnectionConfig::local();
            config.host = local.host;
            config.display_name = local.display_name;
        } else {
            let host = config.host.trim().to_owned();
            // A name that the user gave to another host is not one of this host.
            config.display_name = Some(host.clone());
            config.host = host;
        }
        config.port = self.port.trim().parse().ok();
        config.username = config.username.trim().to_owned();
        if config.use_current_user {
            config.username.clear();
            config.password.clear();
        }
        let kdc = config.kdc_url.take().map(|url| url.trim().to_owned());
        config.kdc_url = kdc.filter(|url| !url.is_empty());
        config
    }
}

/// Ask how to connect to a host, starting from the settings of one that is in the list already.
pub fn open_connect_server_dialog(state: &AppState, config: Option<&ServerConnectionConfig>) -> Result<()> {
    let dialog = Dialog {
        title: "Connect to Server".to_owned(),
        size: (540.0, 640.0),
        accept: "Connect",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Server", render).checked(ConnectDraft::problem)],
        submit: |form| {
            let (config, saves) = {
                let draft = form.draft();
                (draft.to_config(), draft.saves_password)
            };
            form.close();
            if saves && !config.use_current_user {
                let name = credentials::name_of(&config.host);
                if let Err(err) = credentials::save(&name, &config.username, &config.password) {
                    form.state.report_error(format!("Cannot remember the password: {err}"));
                }
            }
            form.state.add_and_connect_server(config);
        },
    };
    open_dialog(state, "", dialog, ConnectDraft::new(config))?;
    Ok(())
}

fn render(form: &Form<ConnectDraft>) -> Result<()> {
    let (is_local, port, config, saves_password) = {
        let draft = form.draft();
        let config = draft.config.clone();
        (draft.is_local, draft.port.clone(), config, draft.saves_password)
    };
    form.heading("Computer")?;
    form.choices(
        &[(true, "This computer"), (false, "Another computer")],
        &is_local,
        |draft, value| draft.is_local = value,
    )?;
    if !is_local {
        let host = form.text("Name or address:", &config.host, |draft, value| {
            draft.config.host = value
        })?;
        host.set_placeholder_text("host.example.com")?;
    }

    form.heading("User")?;
    if cfg!(windows) {
        form.toggle(
            "Connect as the current user",
            config.use_current_user,
            |draft, value| {
                draft.config.use_current_user = value;
            },
        )?;
    }
    if !config.use_current_user {
        let user = form.text("User name:", &config.username, |draft, value| {
            draft.config.username = value
        })?;
        user.set_placeholder_text("DOMAIN\\user or user@domain")?;
        let password = form.text("Password:", &config.password, |draft, value| {
            draft.config.password = value
        })?;
        password.set_password_char('●' as u16)?;
        if credentials::CAN_SAVE {
            form.check("Remember the password", saves_password, |draft, value| {
                draft.saves_password = value;
            })?;
        } else {
            form.note("The password is not saved.")?;
        }
    }

    form.heading("Connection")?;
    form.select(
        "Protocol:",
        &TransportKind::ALL.map(|kind| kind.label().to_owned()),
        TransportKind::ALL.iter().position(|kind| *kind == config.transport),
        |form, index| {
            if let Some(kind) = TransportKind::ALL.get(index).copied()
                && form.draft().config.transport != kind
            {
                form.change(|draft| draft.config.transport = kind);
            }
        },
    )?;
    if config.transport == TransportKind::WinRmHttps {
        form.check(
            "Accept any certificate, without proof of the identity of the server",
            config.accept_invalid_certs,
            |draft, value| draft.config.accept_invalid_certs = value,
        )?;
    }
    if config.transport == TransportKind::WinRmCredSsp {
        form.check(
            "Send the password also when only NTLM proves the identity of the server",
            config.allow_ntlm_delegation,
            |draft, value| draft.config.allow_ntlm_delegation = value,
        )?;
    }
    form.select(
        "Authentication:",
        &AuthMethod::ALL.map(|method| method.label().to_owned()),
        AuthMethod::ALL.iter().position(|method| *method == config.auth_method),
        |form, index| {
            if let Some(method) = AuthMethod::ALL.get(index) {
                form.draft_mut().config.auth_method = *method;
            }
        },
    )?;
    let port = form.text("Port:", &port, |draft, value| draft.port = value)?;
    port.set_placeholder_text("The usual one of the protocol")?;
    let kdc = config.kdc_url.unwrap_or_default();
    let kdc = form.text("Kerberos server or proxy:", &kdc, |draft, value| {
        draft.config.kdc_url = Some(value);
    })?;
    kdc.set_placeholder_text("tcp://dc.example.com:88 or https://gateway.example.com/KdcProxy")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_missing_is_asked() {
        let mut draft = ConnectDraft::new(None);
        draft.is_local = false;
        draft.config.use_current_user = false;
        assert!(draft.problem().is_some());
        draft.config.host = " host ".to_owned();
        assert!(draft.problem().is_some());
        draft.config.username = "user".to_owned();
        assert_eq!(draft.problem(), None);
        draft.port = "70000".to_owned();
        assert!(draft.problem().is_some());
        draft.port = "5985".to_owned();
        let config = draft.to_config();
        assert_eq!((config.host.as_str(), config.port), ("host", Some(5985)));
        assert_eq!(config.label(), "host");
    }

    #[test]
    fn the_current_user_needs_no_password() {
        let mut draft = ConnectDraft::new(Some(&ServerConnectionConfig::remote("host", "user", "secret")));
        assert!(!draft.is_local);
        draft.config.use_current_user = true;
        draft.config.kdc_url = Some("  ".to_owned());
        let config = draft.to_config();
        assert_eq!((config.username.as_str(), config.password.as_str()), ("", ""));
        assert_eq!(config.kdc_url, None);
    }
}
