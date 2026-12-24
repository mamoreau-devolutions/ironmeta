use std::fmt;
use std::str::FromStr;

use crate::{Error, Guid, Result, Side};

const WHAT: &str = "path";

/// The files of a policy, below its folder or below the one of a side.
pub mod file {
    /// Below the folder of the policy.
    pub const GPT_INI: &str = "gpt.ini";
    /// Below the folder of a side.
    pub const REGISTRY_POLICY: &str = "registry.pol";
    /// Below the folder of the computer.
    pub const SECURITY_TEMPLATE: &str = r"Microsoft\Windows NT\SecEdit\GptTmpl.inf";
    /// Below the folder of a side.
    pub const SCRIPTS: &str = r"Scripts\scripts.ini";
    /// Below the folder of a side.
    pub const POWERSHELL_SCRIPTS: &str = r"Scripts\psscripts.ini";
}

/// `gPCFileSysPath`: the folder of a policy, `\\domain\sysvol\domain\Policies\{GUID}`.
///
/// Whoever may change the policy in the directory chooses this path. Before reading from it with an account that matters,
/// see [`is_in_domain`](Self::is_in_domain).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GpoPath {
    server: String,
    /// The share and the folders.
    names: Vec<String>,
}

/// The names of a relative path. None of them can lead out of the folder that it is relative to, or to something that is not
/// a file: `..` in all its forms, drives, streams and devices are refused.
pub(crate) fn names(path: &str) -> Result<Vec<&str>> {
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    let is_device = |name: &str| {
        let stem = name.split('.').next().unwrap_or_default().trim_end();
        let is_port = |prefix: &str| {
            stem.get(..3).is_some_and(|start| start.eq_ignore_ascii_case(prefix))
                && stem.chars().count() == 4
                && stem.ends_with(|c: char| c.is_ascii_digit() || matches!(c, '\u{B9}' | '\u{B2}' | '\u{B3}'))
        };
        DEVICES.iter().any(|device| stem.eq_ignore_ascii_case(device)) || is_port("COM") || is_port("LPT")
    };
    let names: Vec<_> = path.split(['\\', '/']).collect();
    for name in &names {
        // Windows takes spaces and dots off the end of a name, which makes "..  " and "a." other names than they look.
        if name.is_empty()
            || name.ends_with(['.', ' '])
            || name.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c))
            || is_device(name)
        {
            return Err(Error::malformed(WHAT, format!("{path:?}")));
        }
    }
    Ok(names)
}

impl GpoPath {
    /// Where the policies of a domain are.
    pub fn new(domain: &str, id: Guid) -> Result<Self> {
        format!(r"\\{domain}\sysvol\{domain}\Policies\{id}").parse()
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn share(&self) -> &str {
        self.names.first().map_or("", String::as_str)
    }

    /// The path below the share.
    pub fn folder(&self) -> String {
        self.names.get(1..).unwrap_or_default().join("\\")
    }

    /// Whether this is where the policy `id` of this domain is: another place may be a trap for the account that reads it.
    pub fn is_in_domain(&self, domain: &str, id: Guid) -> bool {
        Self::new(domain, id).is_ok_and(|usual| usual.to_string().eq_ignore_ascii_case(&self.to_string()))
    }

    /// The path below the share of a file of the policy, such as [`file::GPT_INI`].
    pub fn join(&self, path: &str) -> Result<String> {
        Ok(format!("{}\\{}", self.folder(), names(path)?.join("\\")))
    }

    /// The path below the share of a file of one side, such as [`file::REGISTRY_POLICY`].
    pub fn join_side(&self, side: Side, path: &str) -> Result<String> {
        let folder = match side {
            Side::Machine => "Machine",
            Side::User => "User",
        };
        self.join(&format!("{folder}\\{path}"))
    }
}

impl fmt::Display for GpoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, r"\\{}\{}", self.server, self.names.join("\\"))
    }
}

impl FromStr for GpoPath {
    type Err = Error;

    fn from_str(path: &str) -> Result<Self> {
        let error = || Error::malformed("gPCFileSysPath", format!("{path:?}"));
        let names = names(path.strip_prefix(r"\\").ok_or_else(error)?)?;
        let (server, names) = names
            .split_first()
            .filter(|(_, names)| names.len() > 1)
            .ok_or_else(error)?;
        Ok(Self {
            server: (*server).to_owned(),
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        })
    }
}
