//! Loading an OpenSSH client configuration file from disk, `Include` files included.

use std::path::{Component, Path, PathBuf};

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

/// `*`, `?` and `[...]` (with ranges, negated by `!` or `^`) over a whole file name, as `glob(3)`.
fn wildcard(pattern: &[char], name: &[char]) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return name.is_empty();
    };
    if first == '*' {
        return (0..=name.len()).any(|skip| name.get(skip..).is_some_and(|tail| wildcard(rest, tail)));
    }
    let Some((&c, tail)) = name.split_first() else {
        return false;
    };
    match first {
        '?' => wildcard(rest, tail),
        '[' => match bracket(rest, c) {
            Some((matches, rest)) => matches && wildcard(rest, tail),
            // Never closed: the character itself.
            None => c == '[' && wildcard(rest, tail),
        },
        _ => c == first && wildcard(rest, tail),
    }
}

/// Whether `c` is in the set starting `pattern` (after its `[`), and the pattern after its `]`.
fn bracket(pattern: &[char], c: char) -> Option<(bool, &[char])> {
    let (negated, set) = match pattern.split_first() {
        Some(('!' | '^', rest)) => (true, rest),
        _ => (false, pattern),
    };
    // A `]` right at the start is one of the set.
    let end = 1 + set.get(1..)?.iter().position(|&c| c == ']')?;
    let mut members = set.get(..end)?;
    let mut found = false;
    while let Some((&low, rest)) = members.split_first() {
        members = match rest {
            ['-', high, rest @ ..] => {
                found |= (low..=*high).contains(&c);
                rest
            }
            rest => {
                found |= low == c;
                rest
            }
        };
    }
    Some((found != negated, set.get(end + 1..)?))
}

/// The paths matching `pattern`, whose components may hold wildcards, in sorted order. As in a shell, a
/// wildcard does not match a leading dot: `conf.d/*` leaves out an editor's `.10-web.conf.swp`.
fn expand_wildcards(pattern: &Path) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::new()];
    for component in pattern.components() {
        let name = component.as_os_str().to_string_lossy();
        if !matches!(component, Component::Normal(_)) || !name.contains(['*', '?', '[']) {
            for path in &mut paths {
                path.push(component);
            }
            continue;
        }
        let name: Vec<char> = name.chars().collect();
        paths = paths
            .iter()
            .filter_map(|directory| std::fs::read_dir(directory).ok())
            .flatten()
            .flatten()
            .filter(|entry| {
                let entry_name = entry.file_name();
                let entry_name: Vec<char> = entry_name.to_string_lossy().chars().collect();
                (name.starts_with(&['.']) || !entry_name.starts_with(&['.'])) && wildcard(&name, &entry_name)
            })
            .map(|entry| entry.path())
            .collect();
    }
    paths.sort();
    paths
}

/// A configuration file's text. OpenSSH reads bytes: a comment in Latin-1, say, does not matter.
fn read_config(path: &Path) -> std::io::Result<String> {
    Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
}

/// The files an `Include` argument names: `~` expanded, relative paths taken from `~/.ssh` (as OpenSSH does
/// for the user's configuration), and wildcards matched in sorted order.
fn include_files(pattern: &str) -> Vec<(String, String)> {
    let mut path = expand_home(pattern);
    if path.is_relative()
        && let Some(home) = home()
    {
        path = home.join(".ssh").join(path);
    }
    let paths = expand_wildcards(&path);
    // A file that cannot be read is skipped, as OpenSSH skips a missing one.
    paths
        .into_iter()
        .filter_map(|path| {
            let text = read_config(&path).ok()?;
            Some((path.display().to_string(), text))
        })
        .collect()
}

/// Reads and parses an OpenSSH client configuration file (such as `~/.ssh/config`), following `Include`.
/// Blocking: call it before connecting, or on `spawn_blocking`.
pub fn load_ssh_config(path: impl AsRef<Path>) -> std::io::Result<(SshConfig, Vec<SshConfigWarning>)> {
    let text = read_config(path.as_ref())?;
    Ok(SshConfig::parse_with_includes(&text, |pattern| {
        Some(include_files(pattern))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        let wildcard = |pattern: &str, name: &str| {
            let chars = |text: &str| text.chars().collect::<Vec<char>>();
            wildcard(&chars(pattern), &chars(name))
        };
        assert!(wildcard("*.conf", "a.conf"));
        assert!(wildcard("?b*", "abc"));
        assert!(!wildcard("*.conf", "a.config"));
        assert!(wildcard("*", ""));
        // Round 11 bugs: a bracket was itself only, and `?` a byte.
        for (pattern, name, matches) in [
            ("[0-9]*", "10-web", true),
            ("[0-9]*", "web", false),
            ("[!0-9]*", "web", true),
            ("[^a-c]", "b", false),
            ("[abc-]", "-", true),
            ("[]x]", "]", true),
            ("[x", "[x", true),
            ("[x", "x", false),
            ("caf?", "caf\u{e9}", true),
        ] {
            assert_eq!(wildcard(pattern, name), matches, "{pattern} {name}");
        }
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

    /// Round 6 bugs: `Include conf.d/*` read hidden files such as an editor's swap file, wildcards in the
    /// directories of an `Include` matched nothing, and a byte that is not UTF-8 lost the whole file.
    #[test]
    fn includes_as_openssh_reads_them() {
        let directory = std::env::temp_dir().join(format!("ironssh-include-{}", std::process::id()));
        for name in ["one", "two", ".hidden"] {
            std::fs::create_dir_all(directory.join("hosts").join(name)).expect("directories");
        }
        let write = |name: &str, text: &[u8]| std::fs::write(directory.join("hosts").join(name), text).expect("write");
        write("one/config", b"Host one\n  Port 2201\n");
        write("two/config", b"# caf\xe9\nHost two\n  Port 2202\n");
        write("two/.config.swp", b"Host swap\n  Port 1\n");
        write(".hidden/config", b"Host hidden\n  Port 2\n");
        let main = directory.join("config");
        let pattern = directory.join("hosts").join("*").join("*");
        let mut text = b"# caf\xe9\n".to_vec();
        text.extend_from_slice(format!("Include \"{}\"\n", pattern.display()).as_bytes());
        std::fs::write(&main, text).expect("write");
        let loaded = load_ssh_config(&main);
        std::fs::remove_dir_all(&directory).expect("cleanup");
        let (config, warnings) = loaded.expect("load");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.resolve("one").port, Some(2201));
        assert_eq!(config.resolve("two").port, Some(2202));
        assert_eq!(config.resolve("swap").port, None);
        assert_eq!(config.resolve("hidden").port, None);
    }
}
