//! Loading an OpenSSH client configuration file from disk, `Include` files included.

use std::path::{Path, PathBuf};

use ironssh_connector::{SshConfig, SshConfigWarning};

/// The home directory: `HOME`, or `USERPROFILE` on Windows.
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// The local user name, for `Match localuser`: `USER`, or `USERNAME` on Windows.
pub fn local_user() -> Option<String> {
    ["USER", "USERNAME"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|user| !user.is_empty()))
}

/// Replaces a leading `~` with the home directory (left as is when it is unknown).
pub fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix('~'), home()) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            home.join(rest.trim_start_matches(['/', '\\']))
        }
        _ => PathBuf::from(path),
    }
}

/// `*` and `?` wildcards over a whole file name.
fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|skip| name.get(skip..).is_some_and(|tail| wildcard(rest, tail))),
        Some((&c, rest)) => name
            .split_first()
            .is_some_and(|(&n, tail)| (c == b'?' || c == n) && wildcard(rest, tail)),
    }
}

/// The files an `Include` argument names: `~` expanded, relative paths taken from `~/.ssh` (as OpenSSH does
/// for the user's configuration), and wildcards in the file name matched in sorted order.
fn include_files(pattern: &str) -> Vec<(String, String)> {
    let mut path = expand_home(pattern);
    if path.is_relative()
        && let Some(home) = home()
    {
        path = home.join(".ssh").join(path);
    }
    let file_name = path.file_name().map(|name| name.to_string_lossy().into_owned());
    let paths = match file_name {
        Some(name) if name.contains(['*', '?']) => {
            let directory = path.parent().map(Path::to_path_buf).unwrap_or_default();
            let mut matches: Vec<PathBuf> = std::fs::read_dir(&directory)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| wildcard(name.as_bytes(), entry.file_name().to_string_lossy().as_bytes()))
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect();
            matches.sort();
            matches
        }
        _ => vec![path],
    };
    // A file that cannot be read is skipped, as OpenSSH skips a missing one.
    paths
        .into_iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(&path).ok()?;
            Some((path.display().to_string(), text))
        })
        .collect()
}

/// Reads and parses an OpenSSH client configuration file (such as `~/.ssh/config`), following `Include`.
/// Blocking: call it before connecting, or on `spawn_blocking`.
pub fn load_ssh_config(path: impl AsRef<Path>) -> std::io::Result<(SshConfig, Vec<SshConfigWarning>)> {
    let text = std::fs::read_to_string(path)?;
    Ok(SshConfig::parse_with_includes(&text, |pattern| {
        Some(include_files(pattern))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard(b"*.conf", b"a.conf"));
        assert!(wildcard(b"?b*", b"abc"));
        assert!(!wildcard(b"*.conf", b"a.config"));
        assert!(wildcard(b"*", b""));
    }

    #[test]
    fn loads_includes_from_disk() {
        let directory = std::env::temp_dir().join(format!("ironssh-config-{}", std::process::id()));
        let included = directory.join("conf.d");
        std::fs::create_dir_all(&included).expect("directories");
        std::fs::write(included.join("10-web.conf"), "Host web\n  Port 2200\n").expect("write");
        std::fs::write(included.join("20-db.conf"), "Host db\n  Port 5432\n").expect("write");
        std::fs::write(included.join("skip.txt"), "Host web\n  Port 1\n").expect("write");
        let main = directory.join("config");
        let pattern = included.join("*.conf");
        std::fs::write(
            &main,
            format!(
                "Include \"{}\"\nInclude missing-file-for-ironssh-tests\nUser me\n",
                pattern.display()
            ),
        )
        .expect("write");
        let (config, warnings) = load_ssh_config(&main).expect("load");
        std::fs::remove_dir_all(&directory).expect("cleanup");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.resolve("web").port, Some(2200));
        assert_eq!(config.resolve("db").port, Some(5432));
        assert_eq!(config.resolve("web").user.as_deref(), Some("me"));
    }
}
