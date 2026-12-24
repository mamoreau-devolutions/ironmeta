//! The Kerberos options that the examples share.

use ironssh_tokio::{AuthMethodKind, Config, KerberosSettings, SspiBackend};

/// What to tell when [`KerberosSettings::delegate`] had no effect.
const NOT_DELEGATED: &str = "delegation was not given, so the server cannot act as the user: Credential Guard on this \
                             computer is the usual reason, or the domain does not trust the server for it";

/// What to tell the user after a login with `config`, if it asked for a delegation that was not given.
pub(crate) fn missing_delegation(config: &Config, is_delegated: bool) -> Option<&'static str> {
    let asked = config.kerberos.as_ref().is_some_and(|kerberos| kerberos.delegate);
    (asked && !is_delegated).then_some(NOT_DELEGATED)
}

/// An unknown option as an error shows it: without a value that was put to it, as in `--password=secret` or `-psecret`.
fn name_of(option: &str) -> String {
    let end = if option.starts_with("--") {
        option.find('=')
    } else {
        option.char_indices().nth(2).map(|(end, _)| end)
    };
    match end.and_then(|end| option.get(..end)) {
        Some(name) => format!("{name}..."),
        None => option.to_owned(),
    }
}

/// How to log in to the server with `gssapi-with-mic`.
#[derive(Debug, Default)]
pub(crate) struct LoginOptions {
    kerberos: bool,
    current_user: bool,
    delegate: bool,
    sspi: SspiBackend,
    kdc: Option<String>,
}

impl LoginOptions {
    /// Takes the options at the start of `args`, up to a `--` or what is no option, and gives the rest.
    ///
    /// - `--kerberos`: `gssapi-with-mic` first, as the user with the password.
    /// - `--current-user`: the same, as the current user of Windows.
    /// - `--kdc URL`: the KDC, or a KDC proxy.
    /// - `--delegate`: lets the server act as the user.
    /// - `--sspi auto|sspi-rs|system`: the security library, for one of the above.
    pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<(Self, Vec<String>), String> {
        let mut options = Self::default();
        let mut args = args.into_iter().peekable();
        while let Some(option) = args.next_if(|arg| arg.len() > 1 && arg.starts_with('-')) {
            let mut value = || args.next().ok_or_else(|| format!("{option} needs a value"));
            match option.as_str() {
                "--" => break,
                "--kerberos" => options.kerberos = true,
                "--current-user" => (options.kerberos, options.current_user) = (true, true),
                "--delegate" => (options.kerberos, options.delegate) = (true, true),
                "--kdc" => (options.kerberos, options.kdc) = (true, Some(value()?)),
                "--sspi" => {
                    let name = value()?;
                    options.sspi = name
                        .parse()
                        .map_err(|_| "--sspi is one of auto, sspi-rs, system".to_owned())?;
                }
                _ => return Err(format!("unknown option {}", name_of(&option))),
            }
        }
        Ok((options, args.collect()))
    }

    /// Puts the Kerberos login first in `config`, for a server at `address` (`host:port`). The current user is that
    /// of this moment, for every connection made with `config`.
    pub(crate) fn apply(self, config: &mut Config, address: &str) -> Result<(), String> {
        if !self.kerberos {
            return Ok(());
        }
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        let account = if self.current_user {
            KerberosSettings::current_user(host).map_err(|e| e.to_string())?
        } else {
            let password = config.credentials.password.clone();
            let password = password.ok_or("Kerberos needs the password, or --current-user")?;
            KerberosSettings::new(config.credentials.username.clone(), password, host)
        };
        let settings = KerberosSettings {
            kdc_url: self.kdc,
            backend: self.sspi,
            delegate: self.delegate,
            ..account
        };
        // Before the connection, rather than as a failed login.
        settings.checked_backend().map_err(|e| e.to_string())?;
        config.kerberos = Some(settings);
        config
            .auth_methods
            .retain(|method| *method != AuthMethodKind::GssapiWithMic);
        config.auth_methods.insert(0, AuthMethodKind::GssapiWithMic);
        Ok(())
    }
}
