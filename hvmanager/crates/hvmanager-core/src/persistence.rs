//! Cross-platform persistence for saved Hyper-V servers and user preferences.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::connection::ServerConnectionConfig;
use crate::console::{ConsolePreferences, SessionOptions};
use crate::error::Result;

/// UI color theme preference (`System` follows the OS Light/Dark setting by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    pub const fn cycle(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System (OS Default)",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Where the console sends Windows key combinations such as Alt+Tab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardMode {
    Host,
    Vm,
    #[default]
    FullscreenOnly,
}

impl KeyboardMode {
    pub const ALL: [Self; 3] = [Self::Host, Self::Vm, Self::FullscreenOnly];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Host => "To this computer",
            Self::Vm => "To the virtual machine",
            Self::FullscreenOnly => "To the virtual machine, only in full screen",
        }
    }
}

/// Key combinations that can release a captured mouse. The first is the default.
pub const MOUSE_RELEASE_KEYS: [&str; 4] = ["Ctrl+Alt+Left", "Ctrl+Alt+Right", "Ctrl+Alt+Space", "Ctrl+Alt+Shift"];

/// A question that the user can choose not to be asked again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Question {
    ApplyCheckpoint,
    DeleteCheckpoint,
    DeleteCheckpointSubtree,
    DeleteMachine,
    DeleteSavedState,
    ForceShutDown,
    RemoveReplication,
    Reset,
    ResetReplicationStatistics,
    Revert,
    ShutDown,
    StopService,
    TurnOff,
    Upgrade,
    /// Not a question: tells that a checkpoint is a production one.
    ProductionCheckpoint,
    /// The same, when a standard one was made instead.
    StandardCheckpoint,
    /// The name of a new checkpoint, in a console.
    NameCheckpoint,
    /// Connecting to a console that somebody else looks at.
    TakeConsoleOver,
}

/// Application-level user preferences persisted as JSON (without MMC registry dependency).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPreferences {
    /// UI color theme (`system`, `light`, or `dark`; defaults to `system` to follow the OS).
    #[serde(default)]
    pub theme: ThemePreference,
    /// Auto-refresh interval in seconds (0 disables periodic refresh).
    #[serde(default = "default_refresh_interval")]
    pub refresh_interval_secs: u32,
    /// The questions that are not asked anymore.
    #[serde(default)]
    pub hidden_questions: BTreeSet<Question>,
    /// Whether applying a checkpoint takes another one first, once [`Question::ApplyCheckpoint`] is hidden.
    #[serde(default = "default_true")]
    pub takes_checkpoint_before_apply: bool,
    /// Prefer Enhanced Session Mode when opening VMConnect consoles.
    #[serde(default = "default_true")]
    pub prefer_enhanced_session: bool,
    /// Where the console sends Windows key combinations.
    #[serde(default, rename = "vmconnect_keyboard_mode")]
    pub keyboard_mode: KeyboardMode,
    /// Mouse release key combination label (`Ctrl+Alt+Left`).
    #[serde(default = "default_release_key")]
    pub vmconnect_release_key: String,
    /// The columns of the list of virtual machines, in their order.
    #[serde(default)]
    pub visible_columns: Vec<String>,
    /// The column that the list is sorted by; the name when empty.
    #[serde(default)]
    pub sort_column: String,
    #[serde(default)]
    pub sorts_descending: bool,
    /// The widths of columns that the user changed, in thousandths of the width of an average one.
    #[serde(default)]
    pub column_widths: BTreeMap<String, u32>,
    /// Where virtual machines were exported last.
    #[serde(default)]
    pub export_folder: String,
    /// The enhanced sessions whose settings the user keeps, by identifier of virtual machine.
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionOptions>,
    #[serde(default)]
    pub console: ConsolePreferences,
    /// The servers that consoles were opened on from the connection dialog, from the last one.
    #[serde(default)]
    pub recent_servers: Vec<String>,
    /// Saved Hyper-V server targets.
    #[serde(default)]
    pub servers: Vec<ServerConnectionConfig>,
}

const fn default_refresh_interval() -> u32 {
    15
}

const fn default_true() -> bool {
    true
}

fn default_release_key() -> String {
    MOUSE_RELEASE_KEYS[0].to_owned()
}

impl Default for AppPreferences {
    fn default() -> Self {
        let mut servers = Vec::new();
        if cfg!(windows) {
            servers.push(ServerConnectionConfig::local());
        }
        Self {
            theme: ThemePreference::System,
            refresh_interval_secs: default_refresh_interval(),
            hidden_questions: BTreeSet::new(),
            takes_checkpoint_before_apply: true,
            prefer_enhanced_session: true,
            keyboard_mode: KeyboardMode::default(),
            vmconnect_release_key: default_release_key(),
            visible_columns: vec![
                "Name".to_owned(),
                "State".to_owned(),
                "CpuUsage".to_owned(),
                "AssignedMemory".to_owned(),
                "Uptime".to_owned(),
                "Status".to_owned(),
                "ConfigurationVersion".to_owned(),
            ],
            sort_column: String::new(),
            sorts_descending: false,
            column_widths: BTreeMap::new(),
            export_folder: String::new(),
            sessions: BTreeMap::new(),
            console: ConsolePreferences::default(),
            recent_servers: Vec::new(),
            servers,
        }
    }
}

/// Platform-appropriate config file path (`%APPDATA%\hvmanager\config.json` on Windows,
/// `~/.config/hvmanager/config.json` on Linux, `~/Library/Application Support/hvmanager/config.json` on macOS).
pub fn default_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("hvmanager").join("config.json");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("hvmanager")
                .join("config.json");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("hvmanager").join("config.json");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("hvmanager")
                .join("config.json");
        }
    }
    PathBuf::from("hvmanager-config.json")
}

impl AppPreferences {
    /// Put a server first among the recent ones.
    pub fn remember_server(&mut self, host: &str) {
        const MOST: usize = 10;

        self.recent_servers.retain(|known| !known.eq_ignore_ascii_case(host));
        self.recent_servers.insert(0, host.to_owned());
        self.recent_servers.truncate(MOST);
    }

    /// Load preferences from `path`, returning `Default::default()` if the file does not exist.
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        let prefs: Self = serde_json::from_str(&text)?;
        Ok(prefs)
    }

    /// Save preferences to `path`, creating parent directories as needed.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Load from the platform default config path.
    pub fn load() -> Result<Self> {
        Self::load_from(&default_config_path())
    }

    /// Save to the platform default config path.
    pub fn save(&self) -> Result<()> {
        self.save_to(&default_config_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip_without_persisting_passwords() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.json");

        let mut prefs = AppPreferences {
            theme: ThemePreference::Dark,
            hidden_questions: BTreeSet::from([Question::TurnOff]),
            ..Default::default()
        };
        prefs.servers.push(ServerConnectionConfig::remote(
            "hv01.lab.local",
            "LAB\\admin",
            "SuperSecret!",
        ));
        prefs.save_to(&path).expect("save");

        let raw = std::fs::read_to_string(&path).expect("read");
        assert!(!raw.contains("SuperSecret!"));

        let loaded = AppPreferences::load_from(&path).expect("load");
        assert_eq!(loaded.theme, ThemePreference::Dark);
        assert_eq!(loaded.hidden_questions, prefs.hidden_questions);
        assert!(
            loaded
                .servers
                .iter()
                .any(|s| s.host == "hv01.lab.local" && s.password.is_empty())
        );
    }
}
