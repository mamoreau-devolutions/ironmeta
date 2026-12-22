//! Our reading of `ssh_config` files against OpenSSH's own (`ssh -G`), on random files. Skipped unless
//! `IRONSSH_TEST_OPENSSH` names an `ssh` executable. `IRONSSH_SSH_CONFIGS` sets how many files, and
//! `IRONSSH_SSH_CONFIG_SEED` the first one's seed.

#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, reason = "a test")]

use std::process::Command;

use ironssh_connector::{MatchContext, SshConfig};

/// xorshift64*: enough to vary the files.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        usize::try_from(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33).unwrap() % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

const HOSTS: &[&str] = &["web-1", "db", "Web-1", "db.example.com", "10.0.0.7"];
const PATTERNS: &[&str] = &[
    "*",
    "web-*",
    "web-?",
    "db",
    "DB*",
    "!db",
    "!web-1",
    "*.example.com",
    "10.0.0.*",
    "\"db\"",
    "zzz",
    "W*",
];
const LISTS: &[&str] = &[
    "*",
    "web-*,db",
    "!db,*",
    "db*",
    "alice",
    "ali*,!alice",
    "blue",
    "b*,!blue",
    "10.*",
    "WEB-1",
];

fn options(rng: &mut Rng) -> String {
    let (keyword, value) = match rng.below(23) {
        0 => (
            "HostName",
            rng.pick(&[
                "%h.example.com",
                "real.example.com",
                "10.0.0.7",
                "%n-%%x",
                "DB.Example.com",
                "db",
            ]),
        ),
        1 => ("Port", rng.pick(&["22", "2222", "65535", "0022"])),
        2 => ("User", rng.pick(&["alice", "bob", "\"carol d\"", "Alice"])),
        3 => (
            "IdentityFile",
            rng.pick(&[
                "/k/a",
                "/k/b",
                "\"/k/with space\"",
                "/k/\"in the\"/mid",
                "'/k/single q'",
                "/k/esc\\ aped",
                "/k/a#b",
                "none",
                "\"/k/quo\\\"te\"",
                "/k/back\\slash",
                "\"/k/two\\\\back\"",
            ]),
        ),
        4 => ("CertificateFile", rng.pick(&["/c/a", "/c/b", "\"/c/a\""])),
        5 => ("IdentitiesOnly", rng.pick(&["yes", "no", "true", "False", "YES"])),
        6 => (
            "ProxyJump",
            rng.pick(&[
                "none",
                "jump",
                "a@jump:23,b",
                "bob@[::1]:24",
                "ssh://a@b:23",
                "a,ssh://b",
            ]),
        ),
        7 => (
            "UserKnownHostsFile",
            rng.pick(&["/h/a", "/h/a /h/b", "\"/h/a b\" /h/c", "none"]),
        ),
        8 => (
            "StrictHostKeyChecking",
            rng.pick(&["yes", "no", "ask", "accept-new", "off", "true", "YES"]),
        ),
        9 => ("ServerAliveInterval", rng.pick(&["0", "15", "1m", "1h30m", "2M"])),
        10 => ("ServerAliveCountMax", rng.pick(&["0", "3", "7"])),
        11 => (
            "Ciphers",
            rng.pick(&[
                "aes256-ctr",
                "+aes128-ctr",
                "-aes*",
                "^aes256-ctr,aes128-ctr",
                "aes256-ctr,aes128-ctr",
            ]),
        ),
        12 => ("ForwardAgent", rng.pick(&["yes", "no"])),
        13 => (
            "RekeyLimit",
            rng.pick(&["1G", "128K", "500M 1h", "default", "default none", "4096", "20m"]),
        ),
        14 => ("ConnectTimeout", rng.pick(&["10", "1m", "none"])),
        15 => ("GSSAPIAuthentication", rng.pick(&["yes", "no"])),
        16 => ("Compression", rng.pick(&["yes", "no"])),
        17 => (
            "PreferredAuthentications",
            rng.pick(&["publickey", "password,publickey", "keyboard-interactive"]),
        ),
        18 => (
            "KexAlgorithms",
            rng.pick(&[
                "-ecdh*,curve*",
                "^ecdh-sha2-nistp521",
                "+diffie-hellman-group14-sha256",
                "ecdh-sha2-nistp384,ecdh-sha2-nistp256",
                "-*",
            ]),
        ),
        19 => (
            "MACs",
            rng.pick(&[
                "-*etm*",
                "^hmac-sha2-512",
                "hmac-sha2-256,hmac-sha2-512",
                "+hmac-sha2-256",
            ]),
        ),
        20 => (
            "Include",
            rng.pick(&["part-0", "part-1", "part-0 part-1", "missing", "\"part-1\""]),
        ),
        21 => ("ProxyCommand", rng.pick(&["none", "nc %h %p"])),
        _ => ("Tag", rng.pick(&["blue", "red"])),
    };
    let keyword = if rng.below(6) == 0 {
        keyword.to_uppercase()
    } else {
        keyword.to_owned()
    };
    let separator = rng.pick(&[" ", " ", "=", " = ", "\t", "  "]);
    let end = rng.pick(&["", "", "", " ", " # comment"]);
    format!("{}{keyword}{separator}{value}{end}\n", rng.pick(&["", "  ", "\t"]))
}

fn file(rng: &mut Rng) -> String {
    let mut text = String::new();
    for _ in 0..rng.below(5) {
        text.push_str(&options(rng));
    }
    for _ in 0..rng.below(7) {
        if rng.below(2) == 0 {
            let patterns: Vec<_> = (0..=rng.below(3)).map(|_| rng.pick(PATTERNS)).collect();
            text.push_str(&format!("Host {}\n", patterns.join(" ")));
        } else {
            let mut line = "Match".to_owned();
            if rng.below(6) == 0 {
                line.push_str(" all");
            } else {
                for _ in 0..=rng.below(2) {
                    let criterion = rng.pick(&[
                        "host",
                        "originalhost",
                        "user",
                        "localuser",
                        "tagged",
                        "canonical",
                        "final",
                    ]);
                    // `!final` alone brings about a second pass up to OpenSSH 9 and not after.
                    line.push_str(if criterion == "final" {
                        " "
                    } else {
                        rng.pick(&[" ", " ", " !"])
                    });
                    line.push_str(criterion);
                    if !matches!(criterion, "canonical" | "final") {
                        line.push(' ');
                        line.push_str(rng.pick(LISTS));
                    }
                }
            }
            line.push('\n');
            text.push_str(&line);
        }
        for _ in 0..rng.below(5) {
            text.push_str(&options(rng));
        }
    }
    text
}

/// The options both sides give, in `ssh -G`'s words; an option neither the file nor OpenSSH sets is left out.
fn ours(
    config: &SshConfig,
    host: &str,
    context: &MatchContext<'_>,
    supported: &[Vec<String>; 3],
) -> Vec<(String, String)> {
    let resolved = config.resolve_with(host, context);
    let mut lines = Vec::new();
    let mut add = |name: &str, value: Option<String>| {
        if let Some(value) = value {
            lines.push((name.to_owned(), value));
        }
    };
    let flag = |value: Option<bool>| value.map(|value| if value { "yes" } else { "no" }.to_owned());
    add("hostname", Some(resolved.host_name.clone()));
    add("port", Some(resolved.port.unwrap_or(22).to_string()));
    add("user", resolved.user.clone());
    add("identitiesonly", flag(resolved.identities_only));
    add("forwardagent", flag(resolved.forward_agent));
    add("gssapiauthentication", flag(resolved.gssapi_authentication));
    add("compression", flag(resolved.compression));
    add(
        "stricthostkeychecking",
        resolved
            .strict_host_key_checking
            .as_ref()
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "yes" => "true".to_owned(),
                "no" | "off" => "false".to_owned(),
                other => other.to_owned(),
            }),
    );
    add(
        "serveraliveinterval",
        resolved.server_alive_interval.map(|n| n.to_string()),
    );
    add(
        "serveralivecountmax",
        resolved.server_alive_count_max.map(|n| n.to_string()),
    );
    add("connecttimeout", resolved.connect_timeout.map(|n| n.to_string()));
    add("rekeylimit", Some(resolved.rekey_limit.unwrap_or(0).to_string()));
    add(
        "preferredauthentications",
        resolved.preferred_authentications.as_ref().map(|list| list.join(",")),
    );
    add(
        "proxyjump",
        (!resolved.proxy_jump.is_empty()).then(|| resolved.proxy_jump.join(",")),
    );
    // Next to other files, `none` means nothing: compared alone only.
    for path in &resolved.identity_files {
        add("identityfile", Some(path.clone()));
    }
    for path in &resolved.certificate_files {
        add("certificatefile", Some(path.clone()));
    }
    if !resolved.user_known_hosts_files.is_empty() {
        add("userknownhostsfile", Some(resolved.user_known_hosts_files.join(" ")));
    }
    let mut config = ironssh_connector::Config::new(
        ironssh_connector::Credentials::password("u", "p"),
        ironssh_connector::HostKeyPolicy::AcceptAny,
    );
    let [ciphers, kex, macs] = supported;
    config.algorithms.ciphers.clone_from(ciphers);
    config.algorithms.kex.clone_from(kex);
    config.algorithms.macs.clone_from(macs);
    // A list that leaves nothing is an error here; OpenSSH refuses it when it connects.
    if resolved.apply(&mut config).is_ok() {
        add("ciphers", Some(config.algorithms.ciphers.join(",")));
        add("kexalgorithms", Some(config.algorithms.kex.join(",")));
        add("macs", Some(config.algorithms.macs.join(",")));
    }
    lines
}

#[test]
fn random_files_read_as_openssh_does() {
    let Some(ssh) = std::env::var_os("IRONSSH_TEST_OPENSSH") else {
        return;
    };
    let number = |name: &str, default| std::env::var(name).ok().map_or(default, |n| n.parse::<u64>().unwrap());
    let first = number("IRONSSH_SSH_CONFIG_SEED", 1);
    let dir = std::env::temp_dir().join(format!("ironssh-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config");
    let mut failures: Vec<(String, String)> = Vec::new();
    let run = |args: &[&str]| {
        let output = Command::new(&ssh)
            .args(["-G", "-F"])
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        output.status.success().then_some(text)
    };
    std::fs::write(&path, "").unwrap();
    let defaults = run(&["host"]).unwrap();
    let local_user = defaults
        .lines()
        .find_map(|line| line.strip_prefix("user "))
        .unwrap()
        .to_owned();
    // The algorithms both sides have, in OpenSSH's default order.
    let common = |keyword: &str, known: &[&str]| -> Vec<String> {
        let line = defaults.lines().find_map(|line| line.strip_prefix(keyword)).unwrap();
        let names = line.trim_start().split(',').filter(|name| known.contains(name));
        names.map(str::to_owned).collect()
    };
    let supported = [
        common("ciphers ", ironssh_crypto::cipher::CIPHERS),
        common("kexalgorithms ", ironssh_crypto::KexMethod::NAMES),
        common("macs ", ironssh_crypto::cipher::MACS),
    ];
    let mut compared = 0;
    for seed in first..first + number("IRONSSH_SSH_CONFIGS", 60) {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let text = file(&mut rng);
        let host = rng.pick(HOSTS);
        let user = (rng.below(3) == 0).then_some("alice");
        let tag = (rng.below(3) == 0).then_some("blue");
        // The files it includes, by absolute path: a relative one is searched for in `~/.ssh`.
        let path_of = |part: &str| {
            let path = dir.join(part).to_string_lossy().replace('\\', "/");
            // `C:/...` is a relative path to Git for Windows' `ssh`: `/c/...` is absolute.
            match path.split_once(":/") {
                Some((drive, rest)) => format!("/{}/{rest}", drive.to_ascii_lowercase()),
                None => path,
            }
        };
        let mut parts = Vec::new();
        for part in ["part-0", "part-1"] {
            let content = file(&mut rng).replace("part-", "missing-");
            std::fs::write(dir.join(part), &content).unwrap();
            parts.push((part.to_owned(), content));
        }
        // Without a tag, `Match tagged *` holds up to OpenSSH 9 and not after: always set one.
        let text = if tag.is_none() {
            format!("Tag red\n{text}")
        } else {
            text
        };
        let text = text
            .replace("part-", &path_of("part-"))
            .replace("missing", &path_of("missing"));
        std::fs::write(&path, &text).unwrap();
        let mut args = Vec::new();
        if let Some(user) = user {
            args.extend(["-l", user]);
        }
        if let Some(tag) = tag {
            args.extend(["-P", tag]);
        }
        args.push(host);
        // Files OpenSSH refuses are not compared: we warn and go on, by design.
        let Some(theirs) = run(&args) else { continue };
        compared += 1;
        let (config, _warnings) = SshConfig::parse_with_includes(&text, |name| {
            let part = parts.iter().find(|(part, _)| part == name || path_of(part) == name);
            Some(part.cloned().into_iter().collect())
        });
        let context = MatchContext {
            user,
            local_user: Some(&local_user),
            tag,
        };
        let ours = ours(&config, host, &context, &supported);
        let theirs: Vec<(&str, &str)> = theirs.lines().filter_map(|line| line.split_once(' ')).collect();
        let mut names: Vec<&str> = ours.iter().map(|(name, _)| name.as_str()).collect();
        names.dedup();
        for name in names {
            let mine: Vec<&str> = ours
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .collect();
            let other: Vec<String> = theirs
                .iter()
                .filter(|(n, value)| *n == name && (name != "identityfile" || *value != "none" || mine == ["none"]))
                .map(|(_, value)| match name {
                    "rekeylimit" => value.split(' ').next().unwrap_or_default().to_owned(),
                    "ciphers" | "kexalgorithms" | "macs" => {
                        let known = [
                            ironssh_crypto::cipher::CIPHERS,
                            ironssh_crypto::KexMethod::NAMES,
                            ironssh_crypto::cipher::MACS,
                        ];
                        let names = value.split(',').filter(|c| known.iter().any(|names| names.contains(c)));
                        names.collect::<Vec<_>>().join(",")
                    }
                    _ => (*value).to_owned(),
                })
                .collect();
            if mine != other {
                failures.push((
                    name.to_owned(),
                    format!(
                        "seed {seed}, {args:?}, {name}: ours {mine:?}, OpenSSH {other:?}\n{text}--- {}\n--- {}",
                        parts[0].1, parts[1].1
                    ),
                ));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("compared {compared} files, {} differences", failures.len());
    // The shortest file of each option that differs.
    failures.sort_by_key(|(name, text)| (name.clone(), text.len()));
    failures.dedup_by(|(a, _), (b, _)| a == b);
    let shortest: Vec<String> = failures.into_iter().map(|(_, text)| text).collect();
    assert!(shortest.is_empty(), "{}", shortest.join("\n"));
}
