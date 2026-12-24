use crate::{Encoding, Error, IniFile, IniItem, Result, path};

const WHAT: &str = "list of scripts";
const CONFIG: &str = "ScriptsConfig";
const START: &str = "StartExecutePSFirst";
const END: &str = "EndExecutePSFirst";

/// When a script runs. The first two are for computers, the others for users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptEvent {
    Startup,
    Shutdown,
    Logon,
    Logoff,
}

impl ScriptEvent {
    /// The name of the section, and of the folder in `Scripts` with the files.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Startup => "Startup",
            Self::Shutdown => "Shutdown",
            Self::Logon => "Logon",
            Self::Logoff => "Logoff",
        }
    }

    const fn config(self) -> &'static str {
        match self {
            Self::Startup | Self::Logon => START,
            Self::Shutdown | Self::Logoff => END,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Script {
    /// The program or the script, which [`location`](Self::location) looks at.
    pub command: String,
    pub parameters: String,
}

/// Where the file of a script is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScriptLocation {
    /// In the policy: the path below the folder of its side.
    Policy(String),
    /// Outside: a path of the computer that runs it, or of another server.
    Elsewhere,
    /// A relative path that leads out of the policy, or that is not one of a file.
    Invalid,
}

impl Script {
    pub fn location(&self, event: ScriptEvent) -> ScriptLocation {
        let command = self.command.trim_matches('"');
        let is_drive = matches!(command.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
        if is_drive || command.starts_with(['\\', '/', '%']) {
            return ScriptLocation::Elsewhere;
        }
        match path::names(command) {
            Ok(names) => ScriptLocation::Policy(format!("Scripts\\{}\\{}", event.name(), names.join("\\"))),
            Err(_) => ScriptLocation::Invalid,
        }
    }
}

/// Which scripts run first, those of `psscripts.ini` or those of `scripts.ini`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerShellOrder {
    NotConfigured,
    First,
    Last,
}

/// `scripts.ini` or `psscripts.ini`: the scripts of a computer or a user (MS-GPSCR). They have the same format; only the
/// second one has the order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scripts {
    ini: IniFile,
}

impl Default for Scripts {
    fn default() -> Self {
        Self {
            ini: IniFile::new(Encoding::Utf16),
        }
    }
}

/// The number of a script, and whether the key is that of the command.
fn parse_key(key: &str) -> Option<(u32, bool)> {
    let digits = key.bytes().take_while(u8::is_ascii_digit).count();
    let (number, kind) = key.split_at_checked(digits)?;
    let is_command = kind.eq_ignore_ascii_case("CmdLine");
    if !is_command && !kind.eq_ignore_ascii_case("Parameters") {
        return None;
    }
    number.parse().ok().map(|number| (number, is_command))
}

impl Scripts {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            ini: IniFile::parse(bytes)?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.ini.to_bytes()
    }

    /// All that is in the file.
    pub const fn ini(&self) -> &IniFile {
        &self.ini
    }

    /// The scripts in the order in which they run: that of their numbers. One without a command is an error.
    pub fn get(&self, event: ScriptEvent) -> Result<Vec<Script>> {
        let mut scripts = std::collections::BTreeMap::<u32, (Option<&str>, Option<&str>)>::new();
        for item in self.ini.items(event.name()) {
            let IniItem::Pair(key, value) = item else { continue };
            let Some((number, is_command)) = parse_key(key) else {
                continue;
            };
            let script = scripts.entry(number).or_default();
            let part = if is_command { &mut script.0 } else { &mut script.1 };
            part.get_or_insert(value);
        }
        scripts
            .into_iter()
            .map(|(number, (command, parameters))| {
                let command = command
                    .filter(|command| !command.is_empty())
                    .ok_or_else(|| Error::malformed(WHAT, format!("script {number} has no command")))?;
                Ok(Script {
                    command: command.to_owned(),
                    parameters: parameters.unwrap_or_default().to_owned(),
                })
            })
            .collect()
    }

    /// Writes the scripts of an event anew. Other lines stay.
    pub fn set(&mut self, event: ScriptEvent, scripts: &[Script]) -> Result<()> {
        let mut ini = self.ini.clone();
        ini.remove(
            event.name(),
            |item| matches!(item, IniItem::Pair(key, _) if parse_key(key).is_some()),
        );
        for (number, script) in scripts.iter().enumerate() {
            let len = script.command.encode_utf16().count();
            if len == 0 || len >= 260 {
                return Err(Error::not_writable(WHAT, format!("a command of {len} characters")));
            }
            ini.add_line(event.name(), &pair(&format!("{number}CmdLine"), &script.command)?)?;
            ini.add_line(event.name(), &pair(&format!("{number}Parameters"), &script.parameters)?)?;
        }
        self.ini = ini;
        Ok(())
    }

    /// The order for the scripts of an event. It is the same for startup and logon, and for shutdown and logoff.
    pub fn power_shell_order(&self, event: ScriptEvent) -> Result<PowerShellOrder> {
        match self.ini.get(CONFIG, event.config()) {
            None => Ok(PowerShellOrder::NotConfigured),
            Some(value) if value.eq_ignore_ascii_case("true") => Ok(PowerShellOrder::First),
            Some(value) if value.eq_ignore_ascii_case("false") => Ok(PowerShellOrder::Last),
            Some(value) => Err(Error::malformed(WHAT, format!("{} is {value:?}", event.config()))),
        }
    }

    pub fn set_power_shell_order(&mut self, event: ScriptEvent, order: PowerShellOrder) -> Result<()> {
        let value = match order {
            PowerShellOrder::NotConfigured => {
                self.ini.remove_key(CONFIG, event.config());
                return Ok(());
            }
            PowerShellOrder::First => "true",
            PowerShellOrder::Last => "false",
        };
        self.ini.set(CONFIG, event.config(), value)
    }
}

/// A line whose value is read back as it is.
fn pair(key: &str, value: &str) -> Result<String> {
    if value.trim() != value {
        return Err(Error::not_writable(WHAT, format!("{value:?}, with a space at an end")));
    }
    Ok(format!("{key}={value}"))
}
