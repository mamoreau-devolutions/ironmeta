//! OpenSSH client configuration files (`~/.ssh/config`, `ssh_config(5)`): the options of a host, and their
//! application to a [`Config`].
//!
//! Supported: `Host` sections with `*` / `?` wildcards and `!` negation (case-sensitive, as in OpenSSH; `Match host` is not), `Keyword value` and
//! `Keyword=value`, double-quoted arguments, comments, and the first-value-wins rule. The `%h`, `%n`, `%p`,
//! `%r` and `%%` tokens are expanded in `HostName`, `IdentityFile`, `CertificateFile` and
//! `UserKnownHostsFile`; a leading `~` is left to the caller, which knows the home directory. `Match` takes
//! `all`, `host`, `originalhost`, `user`, `localuser`, `tagged` (with `Tag`; see [`MatchContext`]), and
//! `final` (a second pass) and `canonical` (which holds in it); a `Match` with another criterion (`exec`) is skipped with a warning, as are keywords this module does not know. `Include` is
//! followed by [`SshConfig::parse_with_includes`].

use crate::known_hosts::wildcard_match;
use crate::{AuthMethodKind, Config};

/// A parsed configuration file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfig {
    sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    /// `None` for the options before the first `Host`, which apply to every host (and for `Match`).
    patterns: Option<Vec<String>>,
    /// The criteria of a `Match` section, all of which must hold.
    criteria: Option<Vec<Criterion>>,
    options: Vec<(Keyword, Vec<String>)>,
    /// The section this one was read within, which must apply too: for the sections of an included file, the
    /// one holding the `Include`, and for the lines after an `Include`, the section it interrupted.
    within: Option<usize>,
}

/// A supported `Match` criterion, `!` negating it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Criterion {
    negated: bool,
    kind: CriterionKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CriterionKind {
    All,
    /// Against the host name (`HostName` from the sections before, or the name as given).
    Host(Vec<String>),
    /// Against the name as given.
    OriginalHost(Vec<String>),
    /// Against the remote user: the one given by the caller, else `User` from the sections before, else the
    /// local user.
    User(Vec<String>),
    /// Against the local user.
    LocalUser(Vec<String>),
    /// Against the tag: the caller's, else `Tag` from the sections before.
    Tagged(Vec<String>),
    /// `canonical`: holds in the second pass only, which it does not bring about (OpenSSH makes one after
    /// canonicalizing the host name, which this module does not do).
    Canonical,
    /// `final`: holds in the second pass only, which its presence brings about, unless negated.
    Final,
}

/// What `Match user`, `Match localuser` and `Match tagged` are checked against. Unknown names match no pattern
/// (and `!` patterns then hold).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchContext<'a> {
    /// The remote user given on the command line (`ssh -l user` or `user@host`), which wins over `User`.
    pub user: Option<&'a str>,
    /// The local user name.
    pub local_user: Option<&'a str>,
    /// The tag given on the command line (`ssh -P tag`), for `Match tagged`, which wins over `Tag`.
    pub tag: Option<&'a str>,
}

/// Parses the arguments of `Match`, or says which criterion is not supported.
fn parse_criteria(args: &[String]) -> Result<Vec<Criterion>, String> {
    let mut criteria = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (negated, name) = match arg.strip_prefix('!') {
            Some(name) => (true, name),
            None => (false, arg.as_str()),
        };
        // The patterns are the next argument, or follow a `=`.
        let (name, inline) = match name.split_once('=') {
            Some((name, patterns)) => (name, Some(patterns)),
            None => (name, None),
        };
        let mut list = |name: &str| {
            inline
                .or_else(|| args.next().map(String::as_str))
                .map(|patterns| patterns.split(',').map(str::to_owned).collect::<Vec<_>>())
                .ok_or_else(|| format!("`Match {name}` without patterns"))
        };
        let kind = match name.to_ascii_lowercase().as_str() {
            "all" => CriterionKind::All,
            "host" => CriterionKind::Host(list(name)?),
            "originalhost" => CriterionKind::OriginalHost(list(name)?),
            "user" => CriterionKind::User(list(name)?),
            "localuser" => CriterionKind::LocalUser(list(name)?),
            "tagged" => CriterionKind::Tagged(list(name)?),
            "canonical" => CriterionKind::Canonical,
            "final" => CriterionKind::Final,
            other => return Err(format!("`Match {other}` is not supported: section skipped")),
        };
        if inline.is_some()
            && matches!(
                kind,
                CriterionKind::All | CriterionKind::Canonical | CriterionKind::Final
            )
        {
            return Err(format!("`Match {name}` takes no argument: section skipped"));
        }
        criteria.push(Criterion { negated, kind });
    }
    if criteria.is_empty() {
        return Err("`Match` without criteria: section skipped".to_owned());
    }
    Ok(criteria)
}

/// The keywords that [`HostConfig`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keyword {
    HostName,
    Port,
    User,
    IdentityFile,
    CertificateFile,
    IdentitiesOnly,
    ProxyJump,
    ProxyCommand,
    UserKnownHostsFile,
    StrictHostKeyChecking,
    ServerAliveInterval,
    ServerAliveCountMax,
    Ciphers,
    Macs,
    KexAlgorithms,
    HostKeyAlgorithms,
    PreferredAuthentications,
    ForwardAgent,
    RekeyLimit,
    ConnectTimeout,
    GssapiAuthentication,
    Compression,
    Tag,
}

impl Keyword {
    fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "hostname" => Self::HostName,
            "port" => Self::Port,
            "user" => Self::User,
            "identityfile" => Self::IdentityFile,
            "certificatefile" => Self::CertificateFile,
            "identitiesonly" => Self::IdentitiesOnly,
            "proxyjump" => Self::ProxyJump,
            "proxycommand" => Self::ProxyCommand,
            "userknownhostsfile" => Self::UserKnownHostsFile,
            "stricthostkeychecking" => Self::StrictHostKeyChecking,
            "serveraliveinterval" => Self::ServerAliveInterval,
            "serveralivecountmax" => Self::ServerAliveCountMax,
            "ciphers" => Self::Ciphers,
            "macs" => Self::Macs,
            "kexalgorithms" => Self::KexAlgorithms,
            "hostkeyalgorithms" => Self::HostKeyAlgorithms,
            "preferredauthentications" => Self::PreferredAuthentications,
            "forwardagent" => Self::ForwardAgent,
            "rekeylimit" => Self::RekeyLimit,
            "connecttimeout" => Self::ConnectTimeout,
            "gssapiauthentication" => Self::GssapiAuthentication,
            "compression" => Self::Compression,
            "tag" => Self::Tag,
            _ => return None,
        })
    }

    /// Keywords that may appear more than once, every value kept in order.
    fn accumulates(self) -> bool {
        matches!(self, Self::IdentityFile | Self::CertificateFile)
    }
}

/// A line the parser did not take into account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfigWarning {
    /// 1-based.
    pub line: usize,
    pub message: String,
}

/// The options of one host, as [`SshConfig::resolve`] gives them. `None` (or empty) means not set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostConfig {
    /// The name to connect to (`HostName`, or the host as given), in lower case.
    pub host_name: String,
    pub port: Option<u16>,
    pub user: Option<String>,
    /// `none` alone stands for no file: not even the default ones, which an empty list leaves to the caller.
    pub identity_files: Vec<String>,
    pub certificate_files: Vec<String>,
    pub identities_only: Option<bool>,
    /// `ProxyJump`: jump hosts in order (`[user@]host[:port]`, without the `ssh://` they may have), or empty (also
    /// for `none`, and when a `ProxyCommand`, `none` or not, comes first).
    pub proxy_jump: Vec<String>,
    /// As written: `none` alone stands for no file.
    pub user_known_hosts_files: Vec<String>,
    /// `yes`, `no`, `ask`, `accept-new` or `off`, as written.
    pub strict_host_key_checking: Option<String>,
    /// Seconds; 0 disables.
    pub server_alive_interval: Option<u64>,
    pub server_alive_count_max: Option<u32>,
    /// Algorithm lists as written, with OpenSSH's `+`, `-` and `^` modifiers.
    pub ciphers: Option<String>,
    pub macs: Option<String>,
    pub kex_algorithms: Option<String>,
    pub host_key_algorithms: Option<String>,
    pub preferred_authentications: Option<Vec<String>>,
    pub forward_agent: Option<bool>,
    pub gssapi_authentication: Option<bool>,
    /// `Compression`: whether to ask for `zlib@openssh.com`.
    pub compression: Option<bool>,
    /// Bytes; `None` for `default` or unset.
    pub rekey_limit: Option<u64>,
    /// Seconds.
    pub connect_timeout: Option<u64>,
}

const MAX_INCLUDE_DEPTH: usize = 16;

type IncludeFn<'a> = dyn FnMut(&str) -> Option<Vec<(String, String)>> + 'a;

struct Parser {
    sections: Vec<Section>,
    warnings: Vec<SshConfigWarning>,
}

impl Parser {
    /// Makes the next lines belong to the section `current`, unless they do already.
    fn continue_section(&mut self, current: usize) {
        if self.sections.len() != current + 1 {
            self.sections.push(Section {
                patterns: None,
                criteria: None,
                options: Vec::new(),
                within: Some(current),
            });
        }
    }

    fn parse(
        &mut self,
        text: &str,
        file: Option<&str>,
        depth: usize,
        within: Option<usize>,
        include: &mut IncludeFn<'_>,
    ) {
        // Inside a `Match` section, whose lines are skipped.
        let mut in_match = false;
        for (index, raw) in crate::known_hosts::without_mark(text).lines().enumerate() {
            let line = index + 1;
            let warnings = &mut self.warnings;
            let mut warn = |message: String| {
                let message = match file {
                    Some(file) => format!("{file}: {message}"),
                    None => message,
                };
                warnings.push(SshConfigWarning { line, message });
            };
            let Some((keyword, args)) = split_line(raw) else {
                continue;
            };
            let args = match args {
                Ok(args) => args,
                Err(message) => {
                    warn(message);
                    continue;
                }
            };
            match keyword.to_ascii_lowercase().as_str() {
                "host" => {
                    in_match = false;
                    if args.is_empty() {
                        warn("`Host` without patterns".to_owned());
                    }
                    self.sections.push(Section {
                        patterns: Some(args),
                        criteria: None,
                        options: Vec::new(),
                        within,
                    });
                }
                "match" => match parse_criteria(&args) {
                    Ok(criteria) => {
                        in_match = false;
                        self.sections.push(Section {
                            patterns: None,
                            criteria: Some(criteria),
                            options: Vec::new(),
                            within,
                        });
                    }
                    Err(message) => {
                        in_match = true;
                        warn(message);
                    }
                },
                _ if in_match => {}
                "include" if args.is_empty() => warn("`Include` without a value".to_owned()),
                "include" if depth >= MAX_INCLUDE_DEPTH => {
                    warn(format!("`Include` nested more than {MAX_INCLUDE_DEPTH} deep: skipped"));
                }
                "include" => {
                    let mut files = Vec::new();
                    for pattern in &args {
                        match include(pattern) {
                            Some(found) => files.extend(found),
                            None => {
                                warn("`Include` is not followed".to_owned());
                                break;
                            }
                        }
                    }
                    // Each file starts in the section of the `Include`, and so do this file's next lines: they
                    // apply where that section did, whatever `Host` lines the files hold.
                    let current = self.sections.len().saturating_sub(1);
                    for (name, text) in files {
                        self.continue_section(current);
                        self.parse(&text, Some(&name), depth + 1, Some(current), include);
                    }
                    self.continue_section(current);
                }
                _ => match Keyword::parse(&keyword) {
                    Some(_) if args.is_empty() => warn(format!("`{keyword}` without a value")),
                    Some(parsed) => {
                        if parsed == Keyword::ProxyCommand
                            && !args.first().is_some_and(|command| command.eq_ignore_ascii_case("none"))
                        {
                            warn("`ProxyCommand` is not supported: no command runs".to_owned());
                        }
                        if let Some(section) = self.sections.last_mut() {
                            section.options.push((parsed, args));
                        }
                    }
                    None => warn(format!("`{keyword}` is not supported: ignored")),
                },
            }
        }
    }
}

impl SshConfig {
    /// Parses a configuration file. Malformed and unsupported lines are skipped, with a warning each; so are
    /// `Include` lines (see [`parse_with_includes`](Self::parse_with_includes)).
    pub fn parse(text: &str) -> (Self, Vec<SshConfigWarning>) {
        Self::parse_with_includes(text, |_| None)
    }

    /// Parses a configuration file, following `Include`: `include` gets each argument as written and returns
    /// the files it names, in order, as `(name, text)` (empty for a pattern that matches nothing), or `None`
    /// when includes are not followed. An included file is read in place, as OpenSSH does: its options join
    /// the current `Host` section until its own `Host` lines, and the including file's next lines belong to
    /// its own section again. Includes nest up to 16 deep. Warnings from an included file carry its name.
    pub fn parse_with_includes(
        text: &str,
        mut include: impl FnMut(&str) -> Option<Vec<(String, String)>>,
    ) -> (Self, Vec<SshConfigWarning>) {
        let mut parser = Parser {
            sections: vec![Section {
                patterns: None,
                criteria: None,
                options: Vec::new(),
                within: None,
            }],
            warnings: Vec::new(),
        };
        parser.parse(text, None, 0, None, &mut include);
        (
            Self {
                sections: parser.sections,
            },
            parser.warnings,
        )
    }

    /// Adds the options of the sections that apply to `values`. `host` is what `Host` patterns and (with no
    /// `HostName` yet) `Match host` see; `original` is the name as given.
    fn pass<'s>(
        &'s self,
        host: &str,
        original: &str,
        context: &MatchContext<'_>,
        final_pass: bool,
        values: &mut Vec<(Keyword, &'s [String])>,
    ) {
        let mut applies = vec![false; self.sections.len()];
        for (index, section) in self.sections.iter().enumerate() {
            if section
                .within
                .is_some_and(|within| !applies.get(within).copied().unwrap_or(false))
            {
                continue;
            }
            if section
                .patterns
                .as_ref()
                .is_some_and(|patterns| !patterns_match_case(patterns, host))
            {
                continue;
            }
            if let Some(criteria) = &section.criteria {
                // `Match host` sees the `HostName` set so far, as OpenSSH's does (after its substitution).
                let host_name = host_name(values, original);
                let set = |keyword: Keyword| {
                    values
                        .iter()
                        .find(|(k, _)| *k == keyword)
                        .and_then(|(_, args)| args.first())
                        .map(String::as_str)
                };
                let remote_user = context.user.or_else(|| set(Keyword::User)).or(context.local_user);
                let tag = context.tag.or_else(|| set(Keyword::Tag));
                let name_matches = |patterns: &[String], name: Option<&str>| {
                    name.is_some_and(|name| patterns_match_case(patterns, name))
                };
                let holds = criteria.iter().all(|criterion| {
                    let matched = match &criterion.kind {
                        CriterionKind::All => true,
                        CriterionKind::Host(patterns) => patterns_match(patterns, &host_name),
                        CriterionKind::OriginalHost(patterns) => patterns_match(patterns, original),
                        CriterionKind::User(patterns) => name_matches(patterns, remote_user),
                        CriterionKind::LocalUser(patterns) => name_matches(patterns, context.local_user),
                        CriterionKind::Tagged(patterns) => match tag {
                            // `Match tagged ""` holds without a tag, and no pattern does (OpenSSH 10).
                            None | Some("") => patterns.iter().all(String::is_empty),
                            Some(tag) => patterns_match_case(patterns, tag),
                        },
                        CriterionKind::Canonical | CriterionKind::Final => final_pass,
                    };
                    matched != criterion.negated
                });
                if !holds {
                    continue;
                }
            }
            if let Some(applies) = applies.get_mut(index) {
                *applies = true;
            }
            for (keyword, args) in &section.options {
                // The first pass settled the host name.
                if final_pass && *keyword == Keyword::HostName {
                    continue;
                }
                if keyword.accumulates() || !values.iter().any(|(k, _)| k == keyword) {
                    values.push((*keyword, args));
                }
            }
        }
    }

    /// The options for `host` (the name given on the command line), from every section that matches it, the
    /// first value of each option winning.
    pub fn resolve(&self, host: &str) -> HostConfig {
        self.resolve_with(host, &MatchContext::default())
    }

    /// [`resolve`](Self::resolve), with the users `Match user` and `Match localuser` are checked against. The
    /// resolved `user` is `context.user` when it is set.
    pub fn resolve_with(&self, host: &str, context: &MatchContext<'_>) -> HostConfig {
        let mut values: Vec<(Keyword, &[String])> = Vec::new();
        self.pass(host, host, context, false, &mut values);
        // `Match final` asks for a second pass over every section, as OpenSSH's does (`Match
        // canonical` holds in it too). It matches `Host` against the host
        // name the first pass found; the values of the first pass stay first.
        let wants_final = self.sections.iter().any(|section| {
            section
                .criteria
                .iter()
                .flatten()
                .any(|criterion| criterion.kind == CriterionKind::Final && !criterion.negated)
        });
        if wants_final {
            let host_name = host_name(&values, host).to_ascii_lowercase();
            self.pass(&host_name, host, context, true, &mut values);
        }
        let first = |keyword: Keyword| values.iter().find(|(k, _)| *k == keyword).map(|(_, args)| *args);
        let word = |keyword| first(keyword).and_then(|args| args.first().cloned());
        let flag = |keyword| word(keyword).and_then(|value| parse_flag(&value));
        let number = |keyword| word(keyword).and_then(|value| value.parse::<u64>().ok());

        // In lower case, as OpenSSH connects to it and expands `%h`; `%n` stays as given.
        let host_name = host_name(&values, host).to_ascii_lowercase();
        let port = word(Keyword::Port).and_then(|port| port.parse().ok());
        let user = context.user.map(str::to_owned).or_else(|| word(Keyword::User));
        let expand_path = |path: &str| expand(path, host, &host_name, port, user.as_deref());
        // Each file once, as OpenSSH: the second pass of `Match final` meets the same lines again, and a server
        // counts a key tried twice as two attempts.
        let all = |keyword: Keyword| {
            let mut paths = Vec::new();
            for path in values
                .iter()
                .filter(|(k, _)| *k == keyword)
                .flat_map(|(_, args)| args.iter())
                .filter(|path| !path.eq_ignore_ascii_case("none"))
                .map(|path| expand_path(path))
            {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            paths
        };
        let mut identity_files = all(Keyword::IdentityFile);
        if identity_files.is_empty() && first(Keyword::IdentityFile).is_some() {
            identity_files.push("none".to_owned());
        }
        HostConfig {
            identity_files,
            certificate_files: all(Keyword::CertificateFile),
            identities_only: flag(Keyword::IdentitiesOnly),
            proxy_jump: word(Keyword::ProxyJump)
                .filter(|jump| !jump.eq_ignore_ascii_case("none"))
                .filter(|_| {
                    // The two exclude each other: the first one set wins.
                    let proxy = |(keyword, _): &&(Keyword, &[String])| {
                        matches!(keyword, Keyword::ProxyJump | Keyword::ProxyCommand)
                    };
                    values
                        .iter()
                        .find(proxy)
                        .is_some_and(|(keyword, _)| *keyword == Keyword::ProxyJump)
                })
                .map(|jump| jump.split(',').map(jump_host).collect())
                .unwrap_or_default(),
            user_known_hosts_files: first(Keyword::UserKnownHostsFile)
                .map(|paths| paths.iter().map(|path| expand_path(path)).collect())
                .unwrap_or_default(),
            strict_host_key_checking: word(Keyword::StrictHostKeyChecking),
            server_alive_interval: word(Keyword::ServerAliveInterval).and_then(|value| parse_time(&value)),
            server_alive_count_max: number(Keyword::ServerAliveCountMax).and_then(|n| u32::try_from(n).ok()),
            ciphers: word(Keyword::Ciphers),
            macs: word(Keyword::Macs),
            kex_algorithms: word(Keyword::KexAlgorithms),
            host_key_algorithms: word(Keyword::HostKeyAlgorithms),
            preferred_authentications: word(Keyword::PreferredAuthentications)
                .map(|list| list.split(',').map(str::to_owned).collect()),
            forward_agent: flag(Keyword::ForwardAgent),
            gssapi_authentication: flag(Keyword::GssapiAuthentication),
            compression: flag(Keyword::Compression),
            rekey_limit: word(Keyword::RekeyLimit).and_then(|limit| parse_size(&limit)),
            connect_timeout: word(Keyword::ConnectTimeout).and_then(|value| parse_time(&value)),
            host_name,
            port,
            user,
        }
    }
}

impl HostConfig {
    /// Applies the options that map onto `config`: the algorithm lists (keeping only the names this crate
    /// supports), `PreferredAuthentications` (with `GSSAPIAuthentication no` dropping `gssapi-with-mic`),
    /// `ServerAliveInterval` / `ServerAliveCountMax`, `RekeyLimit` and `Compression`. Host name, port, user, keys, known hosts
    /// files, jump hosts and agent forwarding are for the caller, which does the I/O.
    ///
    /// Fails if an algorithm list leaves nothing this crate supports.
    pub fn apply(&self, config: &mut Config) -> Result<(), String> {
        let algorithms = &mut config.algorithms;
        let supported_host_keys: Vec<&str> = ironssh_crypto::host_key::HOST_KEY_ALGORITHMS
            .iter()
            .chain(ironssh_crypto::host_key::HOST_CERT_ALGORITHMS)
            .copied()
            .collect();
        for (name, list, value, supported) in [
            (
                "Ciphers",
                &mut algorithms.ciphers,
                &self.ciphers,
                ironssh_crypto::cipher::CIPHERS,
            ),
            ("MACs", &mut algorithms.macs, &self.macs, ironssh_crypto::cipher::MACS),
            (
                "KexAlgorithms",
                &mut algorithms.kex,
                &self.kex_algorithms,
                ironssh_crypto::kex::KexMethod::NAMES,
            ),
            (
                "HostKeyAlgorithms",
                &mut algorithms.host_key,
                &self.host_key_algorithms,
                supported_host_keys.as_slice(),
            ),
        ] {
            if let Some(value) = value {
                let updated = apply_algorithm_list(list, value, supported);
                if updated.is_empty() {
                    return Err(format!("{name} `{value}` leaves no supported algorithm"));
                }
                *list = updated;
            }
        }
        match self.compression {
            Some(true) => algorithms.prefer_compression(),
            Some(false) => algorithms.compression = vec![crate::compression::NONE.to_owned()],
            None => {}
        }
        if let Some(preferred) = &self.preferred_authentications {
            let methods = [
                AuthMethodKind::GssapiWithMic,
                AuthMethodKind::PublicKey,
                AuthMethodKind::KeyboardInteractive,
                AuthMethodKind::Password,
            ];
            config.auth_methods = preferred
                .iter()
                .filter_map(|name| methods.iter().copied().find(|method| method.name() == name))
                .collect();
        }
        match self.gssapi_authentication {
            Some(false) => config
                .auth_methods
                .retain(|&method| method != AuthMethodKind::GssapiWithMic),
            Some(true)
                if !config.auth_methods.contains(&AuthMethodKind::GssapiWithMic)
                    && self.preferred_authentications.is_none() =>
            {
                // OpenSSH tries gssapi-with-mic first when it is enabled.
                config.auth_methods.insert(0, AuthMethodKind::GssapiWithMic);
            }
            _ => {}
        }
        if let Some(interval) = self.server_alive_interval {
            config.keepalive_interval = (interval > 0).then(|| core::time::Duration::from_secs(interval));
        }
        if let Some(count) = self.server_alive_count_max {
            config.keepalive_count_max = count;
        }
        if let Some(limit) = self.rekey_limit {
            config.rekey_after_bytes = Some(limit);
        }
        Ok(())
    }
}

/// OpenSSH's algorithm list syntax: `+a,b` appends to the current list, `-a,b` removes, `^a,b` puts first,
/// anything else replaces. Names may have wildcards, standing for the supported names they match; unsupported
/// names are dropped.
fn apply_algorithm_list(current: &[String], value: &str, supported: &[&str]) -> Vec<String> {
    let (modifier, list) = match value.chars().next() {
        Some(c @ ('+' | '-' | '^')) => (Some(c), value.get(1..).unwrap_or_default()),
        _ => (None, value),
    };
    let names: Vec<&str> = list.split(',').filter(|name| !name.is_empty()).collect();
    let supported_names = |names: &[&str]| -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for pattern in names {
            for name in supported.iter().filter(|name| wildcard_match(pattern, name)) {
                if !found.iter().any(|known| known == name) {
                    found.push((*name).to_owned());
                }
            }
        }
        found
    };
    match modifier {
        Some('+') => {
            let mut updated = current.to_vec();
            for name in supported_names(&names) {
                if !updated.contains(&name) {
                    updated.push(name);
                }
            }
            updated
        }
        Some('-') => current
            .iter()
            .filter(|algorithm| !names.iter().any(|pattern| wildcard_match(pattern, algorithm)))
            .cloned()
            .collect(),
        Some(_) => {
            let first = supported_names(&names);
            let rest = current.iter().filter(|algorithm| !first.contains(algorithm)).cloned();
            let rest: Vec<String> = rest.collect();
            [first, rest].concat()
        }
        None => supported_names(&names),
    }
}

/// Splits a line into its keyword and arguments; `None` for a blank line or a comment.
fn split_line(line: &str) -> Option<(String, Result<Vec<String>, String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
    let (keyword, rest) = line.split_at_checked(end)?;
    let keyword = keyword.to_owned();
    let mut rest = rest.trim_start();
    // One `=` may separate the keyword from its arguments.
    if let Some(after) = rest.strip_prefix('=') {
        rest = after.trim_start();
    }
    Some((keyword, split_args(rest)))
}

/// Whitespace-separated arguments, split as OpenSSH does: single or double quotes anywhere in an argument keep
/// its spaces, `\\` takes a following quote or backslash literally (and a space outside quotes) and stands for itself
/// otherwise, and `#` at the start of an argument begins a comment.
fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Ok(args);
        }
        let mut arg = String::new();
        let mut quote = None;
        while let Some(c) = chars.next_if(|c| quote.is_some() || !c.is_whitespace()) {
            match c {
                '\\' => arg.push(
                    chars
                        .next_if(|&next| matches!(next, '\'' | '"' | '\\') || (quote.is_none() && next == ' '))
                        .unwrap_or(c),
                ),
                '\'' | '"' if quote.is_none() => quote = Some(c),
                _ if quote == Some(c) => quote = None,
                _ => arg.push(c),
            }
        }
        if quote.is_some() {
            return Err("unterminated quote".to_owned());
        }
        args.push(arg);
    }
}

/// Whether `host` matches a `Match host` pattern list, whatever its case: one positive pattern matches and no negated one does.
fn patterns_match(patterns: &[String], host: &str) -> bool {
    let patterns: Vec<String> = patterns.iter().map(|pattern| pattern.to_ascii_lowercase()).collect();
    patterns_match_case(&patterns, &host.to_ascii_lowercase())
}

/// [`patterns_match`], case-sensitive: `Host` patterns, user names and tags (as OpenSSH compares them).
fn patterns_match_case(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(negated, name) {
                return false;
            }
        } else if wildcard_match(pattern, name) {
            matched = true;
        }
    }
    matched
}

/// The `HostName` set in `values` (its tokens expanded), or `host`.
fn host_name(values: &[(Keyword, &[String])], host: &str) -> String {
    values
        .iter()
        .find(|(k, _)| *k == Keyword::HostName)
        .and_then(|(_, args)| args.first())
        .map_or_else(|| host.to_owned(), |name| expand(name, host, host, None, None))
}

/// Expands `%%`, `%n` (the host as given), `%h` (the host name), `%p` (the port, 22 by default) and `%r` (the
/// remote user, when set). Other tokens are kept as written.
fn expand(text: &str, original: &str, host_name: &str, port: Option<u16>, user: Option<&str>) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            expanded.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => expanded.push('%'),
            Some('n') => expanded.push_str(original),
            Some('h') => expanded.push_str(host_name),
            Some('p') => expanded.push_str(&port.unwrap_or(22).to_string()),
            Some('r') if user.is_some() => expanded.push_str(user.unwrap_or_default()),
            Some(other) => {
                expanded.push('%');
                expanded.push(other);
            }
            None => expanded.push('%'),
        }
    }
    expanded
}

/// One host of `ProxyJump`: `[user@]host[:port]`, also as an `ssh://` URI.
fn jump_host(jump: &str) -> String {
    match jump.get(..6) {
        Some(scheme) if scheme.eq_ignore_ascii_case("ssh://") => {
            let rest = jump.get(6..).unwrap_or_default();
            rest.strip_suffix('/').unwrap_or(rest).to_owned()
        }
        _ => jump.to_owned(),
    }
}

fn parse_flag(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// A time in seconds: a number, or numbers with a unit each (`1h30m`), as in the time formats of `sshd_config(5)`.
fn parse_time(value: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut rest = value;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let number: u64 = rest.get(..digits)?.parse().ok()?;
        rest = rest.get(digits..)?;
        let mut chars = rest.chars();
        let unit = match chars.next().map(|c| c.to_ascii_lowercase()) {
            None | Some('s') => 1,
            Some('m') => 60,
            Some('h') => 3600,
            Some('d') => 24 * 3600,
            Some('w') => 7 * 24 * 3600,
            Some(_) => return None,
        };
        rest = chars.as_str();
        total = total.checked_add(number.checked_mul(unit)?)?;
    }
    (!value.is_empty()).then_some(total)
}

/// `RekeyLimit`'s first argument: bytes with an optional `K`, `M` or `G` suffix, and then maybe a fraction
/// (`1.5G`); `default`, and 0 as OpenSSH
/// reads it, are `None`.
fn parse_size(value: &str) -> Option<u64> {
    let multiplier = match value.chars().last()?.to_ascii_uppercase() {
        'K' => 1 << 10,
        'M' => 1 << 20,
        'G' => 1 << 30,
        _ => 1,
    };
    // The suffix is ASCII: one byte.
    let digits = if multiplier == 1 {
        value
    } else {
        value.get(..value.len() - 1)?
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let whole = whole.parse::<u64>().ok()?.checked_mul(multiplier)?;
    // Truncated to whole bytes; digits past the tenth would not change the result.
    let mut numerator = 0u64;
    let mut denominator = 1u64;
    for (index, digit) in fraction.chars().enumerate() {
        let digit = u64::from(digit.to_digit(10)?);
        if index < 10 {
            numerator = numerator * 10 + digit;
            denominator *= 10;
        }
    }
    let part = u128::from(numerator) * u128::from(multiplier) / u128::from(denominator);
    let size = whole.checked_add(u64::try_from(part).ok()?)?;
    (size > 0).then_some(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Credentials, HostKeyPolicy};

    const CONFIG: &str = r#"
# Defaults first? No: OpenSSH takes the first value, so specific hosts come first.
Host web-* !web-test
    HostName %h.example.com
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_%r_%h
    ProxyJump bastion,admin@gateway:2200

Host web-test
    HostName test.example.com
    Ciphers -aes128*,chacha20*
    StrictHostKeyChecking accept-new

Match exec "test -f x"
    User ignored

Host *
    User nobody
    IdentityFile "~/.ssh/my key"
    UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2
    ServerAliveInterval=15
    ServerAliveCountMax 4
    RekeyLimit 512M 1h
    PreferredAuthentications publickey,keyboard-interactive,unknown
    Ciphers aes256-gcm@openssh.com,not-a-cipher
    MACs +hmac-sha2-512
    KexAlgorithms ^diffie-hellman-group14-sha256
    ForwardAgent yes
    Include other.conf
    VisualHostKey yes
"#;

    /// A byte order mark made the first line an unknown one: what is for one host then applied to all.
    #[test]
    fn a_byte_order_mark_hides_no_line() {
        let (config, warnings) = SshConfig::parse("\u{feff}Host one\n  User root\n  StrictHostKeyChecking no\n");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.resolve("one").user.as_deref(), Some("root"));
        assert_eq!(config.resolve("two").user, None);
    }

    #[test]
    fn parses_and_resolves() {
        let (config, warnings) = SshConfig::parse(CONFIG);
        let messages: Vec<_> = warnings.iter().map(|w| (w.line, w.message.as_str())).collect();
        assert_eq!(
            messages,
            [
                (15, "`Match exec` is not supported: section skipped"),
                (30, "`Include` is not followed"),
                (31, "`VisualHostKey` is not supported: ignored"),
            ]
        );

        let web = config.resolve("web-1");
        assert_eq!(web.host_name, "web-1.example.com");
        assert_eq!(web.user.as_deref(), Some("deploy"));
        assert_eq!(web.port, Some(2222));
        // Accumulated in order, with tokens expanded; the quoted path keeps its space.
        assert_eq!(
            web.identity_files,
            ["~/.ssh/id_deploy_web-1.example.com", "~/.ssh/my key"]
        );
        assert_eq!(web.proxy_jump, ["bastion", "admin@gateway:2200"]);
        assert_eq!(
            web.user_known_hosts_files,
            ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"]
        );
        assert_eq!(web.server_alive_interval, Some(15));
        assert_eq!(web.server_alive_count_max, Some(4));
        assert_eq!(web.rekey_limit, Some(512 << 20));
        assert_eq!(web.forward_agent, Some(true));
        assert_eq!(web.strict_host_key_checking, None);

        // Negated out of the first section.
        let test = config.resolve("web-test");
        assert_eq!(test.host_name, "test.example.com");
        assert_eq!(test.user.as_deref(), Some("nobody"));
        assert_eq!(test.port, None);
        assert_eq!(test.ciphers.as_deref(), Some("-aes128*,chacha20*"));
        assert_eq!(test.strict_host_key_checking.as_deref(), Some("accept-new"));
        assert!(test.proxy_jump.is_empty());

        let other = config.resolve("db");
        assert_eq!(other.host_name, "db");
        assert_eq!(other.identity_files, ["~/.ssh/my key"]);
        assert_eq!(
            SshConfig::parse("").0.resolve("x"),
            HostConfig {
                host_name: "x".to_owned(),
                ..HostConfig::default()
            }
        );
    }

    #[test]
    fn applies_to_a_config() {
        let (ssh_config, _) = SshConfig::parse(CONFIG);
        let mut config = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny);
        let defaults = config.algorithms.clone();
        ssh_config.resolve("db").apply(&mut config).unwrap();
        // Unsupported names are dropped.
        assert_eq!(config.algorithms.ciphers, ["aes256-gcm@openssh.com"]);
        // Already in the default list: unchanged.
        assert_eq!(config.algorithms.macs, defaults.macs);
        assert_eq!(config.algorithms.kex[0], "diffie-hellman-group14-sha256");
        assert_eq!(config.algorithms.kex.len(), defaults.kex.len());
        assert_eq!(config.algorithms.host_key, defaults.host_key);
        assert_eq!(
            config.auth_methods,
            [AuthMethodKind::PublicKey, AuthMethodKind::KeyboardInteractive]
        );
        assert_eq!(config.keepalive_interval, Some(core::time::Duration::from_secs(15)));
        assert_eq!(config.keepalive_count_max, 4);
        assert_eq!(config.rekey_after_bytes, Some(512 << 20));

        // `-` with wildcards removes from the current list (`Host web-test` comes before `Host *`).
        let mut config = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny);
        ssh_config.resolve("web-test").apply(&mut config).unwrap();
        assert!(
            config
                .algorithms
                .ciphers
                .iter()
                .all(|c| !c.starts_with("aes128") && !c.starts_with("chacha20"))
        );
        assert!(config.algorithms.ciphers.contains(&"aes256-gcm@openssh.com".to_owned()));

        let none = HostConfig {
            ciphers: Some("3des-cbc".to_owned()),
            ..HostConfig::default()
        };
        assert!(none.apply(&mut config).is_err());

        let gssapi = HostConfig {
            gssapi_authentication: Some(true),
            server_alive_interval: Some(0),
            ..HostConfig::default()
        };
        gssapi.apply(&mut config).unwrap();
        assert_eq!(config.auth_methods[0], AuthMethodKind::GssapiWithMic);
        assert_eq!(config.keepalive_interval, None);
        let no_gssapi = HostConfig {
            gssapi_authentication: Some(false),
            ..HostConfig::default()
        };
        no_gssapi.apply(&mut config).unwrap();
        assert!(!config.auth_methods.contains(&AuthMethodKind::GssapiWithMic));

        let (compressed, _) = SshConfig::parse("Host *\n  Compression yes\n");
        compressed.resolve("any").apply(&mut config).unwrap();
        assert_eq!(config.algorithms.compression, ["zlib@openssh.com", "none"]);
        let (plain, _) = SshConfig::parse("Host *\n  Compression no\n");
        plain.resolve("any").apply(&mut config).unwrap();
        assert_eq!(config.algorithms.compression, ["none"]);
    }

    #[test]
    fn lines_and_tokens() {
        assert_eq!(split_args(r#"a "b c" d # comment"#).unwrap(), ["a", "b c", "d"]);
        assert!(split_args(r#""open"#).is_err());
        let (config, warnings) = SshConfig::parse("Host a\n  IdentityFile \"x\n  Port\nHost\n");
        assert_eq!(warnings.len(), 3);
        assert_eq!(config.resolve("a").port, None);
        assert_eq!(expand("%%h=%h %n:%p %r %x", "n", "h", None, None), "%h=h n:22 %r %x");
        assert_eq!(parse_size("1G"), Some(1 << 30));
        assert_eq!(parse_size("default"), None);
        assert_eq!(parse_size("100"), Some(100));
    }

    #[test]
    fn times_have_units() {
        let text = "ServerAliveInterval 1m\nConnectTimeout 1h30m5\n";
        let host = SshConfig::parse(text).0.resolve("any");
        assert_eq!(
            (host.server_alive_interval, host.connect_timeout),
            (Some(60), Some(5405))
        );
        for bad in ["", "m", "5x", "none", "99999999999999999w"] {
            let text = format!("ConnectTimeout \"{bad}\"\n");
            assert_eq!(SshConfig::parse(&text).0.resolve("any").connect_timeout, None, "{bad}");
        }
    }

    #[test]
    fn algorithm_wildcards_name_supported_algorithms() {
        let mut config = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny);
        let host = HostConfig {
            ciphers: Some("aes*-gcm@openssh.com".to_owned()),
            macs: Some("^hmac-sha2-512*".to_owned()),
            ..HostConfig::default()
        };
        host.apply(&mut config).unwrap();
        assert_eq!(config.algorithms.ciphers.len(), 2);
        assert!(
            config
                .algorithms
                .ciphers
                .iter()
                .all(|name| name.ends_with("-gcm@openssh.com"))
        );
        assert!(config.algorithms.macs[0].starts_with("hmac-sha2-512"));
        assert!(config.algorithms.macs[1].starts_with("hmac-sha2-512"));
    }

    /// The post-quantum methods stay first unless the file names the methods itself.
    #[test]
    fn key_exchange_stays_post_quantum_first() {
        let kex = |line: &str| {
            let mut config = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny);
            let host = SshConfig::parse(line).0.resolve("any");
            host.apply(&mut config).unwrap();
            config.algorithms.kex
        };
        let default = crate::Algorithms::default().kex;
        assert_eq!(kex(""), default);
        assert_eq!(kex("Compression yes\nCiphers aes256-ctr\n"), default);
        assert_eq!(kex("KexAlgorithms +diffie-hellman-group14-sha256\n"), default);
        let without_dh = kex("KexAlgorithms -diffie-hellman-*\n");
        assert_eq!(without_dh, default[..without_dh.len()]);
        assert_eq!(kex("KexAlgorithms *\n"), default);
        assert_eq!(kex("KexAlgorithms ^mlkem1024*\n")[0], "mlkem1024nistp384-sha384");
        assert_eq!(
            kex("KexAlgorithms mlkem768nistp256-sha256,curve25519-sha256\n"),
            ["mlkem768nistp256-sha256", "curve25519-sha256"]
        );
    }

    #[test]
    fn a_rekey_limit_of_zero_is_the_default() {
        let mut config = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny);
        let default = config.rekey_after_bytes;
        let host = SshConfig::parse("RekeyLimit 0\n").0.resolve("any");
        host.apply(&mut config).unwrap();
        assert_eq!(config.rekey_after_bytes, default);
    }

    #[test]
    fn includes_are_read_in_place() {
        let main = "Include base.conf\nHost web\n  Include web.d/*\n  Port 2222\nHost *\n  User fallback\n";
        let files = |pattern: &str| match pattern {
            "base.conf" => Some(vec![("base.conf".to_owned(), "User base\nBogus 1\n".to_owned())]),
            "web.d/*" => Some(vec![
                ("web.d/a".to_owned(), "HostName web.example\n".to_owned()),
                // Its `Host` line opens a section of its own; `Port 2222` still belongs to `web`.
                ("web.d/b".to_owned(), "Host db\n  Port 5432\n".to_owned()),
            ]),
            _ => Some(Vec::new()),
        };
        let (config, warnings) = SshConfig::parse_with_includes(main, files);
        let web = config.resolve("web");
        assert_eq!(web.host_name, "web.example");
        assert_eq!(web.port, Some(2222));
        assert_eq!(web.user.as_deref(), Some("base"));
        // The file is included for `web` only (as `ssh -G` shows).
        assert_eq!(config.resolve("db").port, None);
        assert_eq!(config.resolve("other").port, None);
        assert_eq!(
            warnings,
            [SshConfigWarning {
                line: 2,
                message: "base.conf: `Bogus` is not supported: ignored".to_owned(),
            }]
        );

        // Without a loader, `Include` is a warning; a loop stops at the depth limit.
        let (_, warnings) = SshConfig::parse("Include x\n");
        assert_eq!(warnings[0].message, "`Include` is not followed");
        let (config, warnings) = SshConfig::parse_with_includes("Include self\n", |_| {
            Some(vec![("self".to_owned(), "Include self\nPort 1\n".to_owned())])
        });
        assert_eq!(config.resolve("any").port, Some(1));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].message.contains("nested more than 16"));
    }

    #[test]
    fn match_sections() {
        let text = "Host short\n  HostName short.example.org\n\
                    Match host *.example.org !originalhost bastion*\n  User internal\n\
                    Match originalhost web,db\n  Port 2222\n\
                    Match exec \"true\"\n  Port 1\n\
                    Match all\n  ConnectTimeout 5\n";
        let (config, warnings) = SshConfig::parse(text);
        assert_eq!(
            warnings,
            [SshConfigWarning {
                line: 7,
                message: "`Match exec` is not supported: section skipped".to_owned(),
            }]
        );
        let short = config.resolve("short");
        assert_eq!(short.user.as_deref(), Some("internal"), "matched through HostName");
        assert_eq!((short.port, short.connect_timeout), (None, Some(5)));
        assert_eq!(config.resolve("bastion.example.org").user, None, "negated");
        assert_eq!(config.resolve("db").port, Some(2222));
        assert_eq!(config.resolve("db").user, None);
    }

    #[test]
    fn match_users() {
        let text = "Host jump\n  User admin\n\
                    Match user admin\n  Port 2200\n\
                    Match localuser alice,!bob\n  ConnectTimeout 7\n\
                    Match !user adm*\n  ForwardAgent yes\n";
        let (config, warnings) = SshConfig::parse(text);
        assert!(warnings.is_empty(), "{warnings:?}");

        // The remote user from `User`.
        let jump = config.resolve("jump");
        assert_eq!((jump.port, jump.user.as_deref()), (Some(2200), Some("admin")));
        assert_eq!(jump.forward_agent, None);

        // Unknown users match nothing; negated criteria then hold.
        let other = config.resolve("other");
        assert_eq!(
            (other.port, other.connect_timeout, other.forward_agent),
            (None, None, Some(true))
        );

        // The caller's user wins over `User`; with no remote user, the local user is the remote one.
        let context = MatchContext {
            user: Some("guest"),
            local_user: Some("alice"),
            tag: None,
        };
        let jump = config.resolve_with("jump", &context);
        assert_eq!((jump.port, jump.user.as_deref()), (None, Some("guest")));
        assert_eq!((jump.connect_timeout, jump.forward_agent), (Some(7), Some(true)));
        let admin = MatchContext {
            user: None,
            local_user: Some("admin"),
            tag: None,
        };
        assert_eq!(config.resolve_with("other", &admin).port, Some(2200));
        // `!bob` excludes bob; user names are case-sensitive.
        let bob = MatchContext {
            user: None,
            local_user: Some("bob"),
            tag: None,
        };
        assert_eq!(config.resolve_with("other", &bob).connect_timeout, None);
        let upper = MatchContext {
            user: Some("Admin"),
            local_user: None,
            tag: None,
        };
        assert_eq!(config.resolve_with("other", &upper).port, None);
    }

    #[test]
    fn match_final_and_tagged() {
        let text = "Match final host *.corp\n  User finaluser\n  Port 1\n\
                    Host web\n  HostName web.corp\n  Port 2200\n  Tag prod\n\
                    Match tagged prod\n  ConnectTimeout 3\n\
                    Match !final\n  ForwardAgent yes\n\
                    Match canonical originalhost web\n  IdentitiesOnly yes\n\
                    Match tagged dev\n  ServerAliveInterval 9\n";
        let (config, warnings) = SshConfig::parse(text);
        assert!(warnings.is_empty(), "{warnings:?}");
        let web = config.resolve("web");
        // The first pass set the port; the second pass matched `*.corp` against the host name.
        assert_eq!((web.port, web.user.as_deref()), (Some(2200), Some("finaluser")));
        assert_eq!(web.connect_timeout, Some(3), "tagged by `Tag`");
        assert_eq!((web.forward_agent, web.identities_only), (Some(true), Some(true)));
        assert_eq!(web.server_alive_interval, None);

        let other = config.resolve("db.corp");
        assert_eq!((other.port, other.user.as_deref()), (Some(1), Some("finaluser")));
        assert_eq!((other.connect_timeout, other.identities_only), (None, None));
        let dev = MatchContext {
            tag: Some("dev"),
            ..MatchContext::default()
        };
        assert_eq!(config.resolve_with("db.corp", &dev).server_alive_interval, Some(9));
    }

    /// Round 8 bugs: the `Host` sections of a file included from a `Host` section applied to hosts that section
    /// does not, and the lines after an `Include` were matched again, against a `HostName` set since.
    #[test]
    fn includes_stay_within_their_section() {
        let file = |_: &str| Some(vec![("db".to_owned(), "Host db*\n  Port 5432\n".to_owned())]);
        let text = "Host *.lan\n  Include db\n  User lan\nHost *\n  User other\n";
        let (config, _) = SshConfig::parse_with_includes(text, file);
        assert_eq!(config.resolve("db.lan").port, Some(5432));
        assert_eq!(config.resolve("db.lan").user.as_deref(), Some("lan"));
        assert_eq!(config.resolve("web.lan").port, None);
        assert_eq!(config.resolve("web.lan").user.as_deref(), Some("lan"));
        assert_eq!(config.resolve("db.org").port, None);
        assert_eq!(config.resolve("db.org").user.as_deref(), Some("other"));

        let text = "Match host web\n  HostName 192.0.2.1\n  Include db\n  User www\n";
        let (config, _) = SshConfig::parse_with_includes(text, file);
        assert_eq!(config.resolve("web").user.as_deref(), Some("www"));
    }

    /// Round 8 bug: with a `Match final` anywhere, every identity file was listed (and tried) twice.
    /// Round 14 bug: `IdentityFile none` read as no `IdentityFile` at all, which stands for the default files.
    #[test]
    fn no_identity_file_is_not_the_default_ones() {
        assert!(resolve("Port 22\n", "h").identity_files.is_empty());
        assert_eq!(resolve("IdentityFile None\n", "h").identity_files, ["none"]);
        assert_eq!(
            resolve("IdentityFile none\nIdentityFile /k/a\n", "h").identity_files,
            ["/k/a"]
        );
    }

    #[test]
    fn identity_files_are_listed_once() {
        let text = "IdentityFile ~/.ssh/a\nIdentityFile ~/.ssh/b\nMatch final\n  IdentityFile ~/.ssh/c\n";
        let (config, _) = SshConfig::parse(text);
        assert_eq!(
            config.resolve("web").identity_files,
            ["~/.ssh/a", "~/.ssh/b", "~/.ssh/c"]
        );
    }

    // Round 10 bugs, found by comparing random files with `ssh -G` (tests/ssh_config_openssh.rs).

    fn resolve(text: &str, host: &str) -> HostConfig {
        SshConfig::parse(text).0.resolve(host)
    }

    #[test]
    fn quotes_and_escapes_anywhere_in_an_argument() {
        for (written, path) in [
            (r#"/k/"in the"/middle"#, "/k/in the/middle"),
            ("'/k/single quotes'", "/k/single quotes"),
            (r"/k/escaped\ space", "/k/escaped space"),
            (r#""/k/a \"b\"""#, r#"/k/a "b""#),
            (r"C:\keys\id", r"C:\keys\id"),
            (r#""it's""#, "it's"),
            ("/k/a#b # comment", "/k/a#b"),
        ] {
            assert_eq!(
                resolve(&format!("IdentityFile {written}\n"), "h").identity_files,
                [path]
            );
        }
        let (_, warnings) = SshConfig::parse("IdentityFile /k/\"open\n");
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn the_command_line_tag_wins_and_an_empty_pattern_is_no_tag() {
        let text = "Tag file\nMatch tagged cli\n Port 1\nMatch tagged file\n Port 2\n";
        let context = MatchContext {
            tag: Some("cli"),
            ..MatchContext::default()
        };
        assert_eq!(SshConfig::parse(text).0.resolve_with("h", &context).port, Some(1));
        assert_eq!(resolve(text, "h").port, Some(2));
        assert_eq!(resolve("Match tagged *\n Port 1\n", "h").port, None);
        assert_eq!(resolve("Match !tagged *\n Port 1\n", "h").port, Some(1));
        assert_eq!(resolve("Match tagged \"\"\n Port 1\n", "h").port, Some(1));
        assert_eq!(resolve("Tag x\nMatch tagged \"\"\n Port 1\n", "h").port, None);
    }

    #[test]
    fn host_patterns_are_case_sensitive_and_match_host_is_not() {
        assert_eq!(resolve("Host web-*\n Port 1\n", "Web-1").port, None);
        assert_eq!(resolve("Match host web-*\n Port 1\n", "Web-1").port, Some(1));
        // The name to connect to is in lower case, `%n` as given.
        let resolved = resolve("HostName %h.Example\nIdentityFile /k/%h/%n\n", "Web");
        assert_eq!(resolved.host_name, "web.example");
        assert_eq!(resolved.identity_files, ["/k/web.example/Web"]);
    }

    #[test]
    fn the_final_pass_does_not_change_the_host_name() {
        let resolved = resolve("Match final\n HostName other\n Port 1\n", "h");
        assert_eq!((resolved.host_name.as_str(), resolved.port), ("h", Some(1)));
        // It matches `Host` against the name in lower case.
        let text = "HostName DB\nMatch final\nHost DB\n Port 1\nHost db\n Port 2\n";
        assert_eq!(resolve(text, "h").port, Some(2));
    }

    #[test]
    fn only_final_brings_about_the_second_pass() {
        assert_eq!(resolve("Match canonical\n Port 1\n", "h").port, None);
        assert_eq!(resolve("Match canonical\n Port 1\nMatch final\n", "h").port, Some(1));
        // The second pass would match `Host` against the name in lower case.
        assert_eq!(resolve("Match !final\nHost web\n Port 1\n", "Web").port, None);
    }

    #[test]
    fn match_criteria_with_an_equals_sign() {
        let text = "Match host=web,!db originalhost=*\n Port 1\n";
        assert_eq!(resolve(text, "web").port, Some(1));
        assert_eq!(resolve(text, "db").port, None);
        let (_, warnings) = SshConfig::parse("Match all=x\n Port 1\n");
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn proxy_jump_uris_and_proxy_command() {
        assert_eq!(
            resolve("ProxyJump ssh://a@b:23,c,SSH://d/\n", "h").proxy_jump,
            ["a@b:23", "c", "d"]
        );
        // A jump host reached directly, although the rule for every host comes later.
        let text = "Host jump\n ProxyCommand none\nHost *\n ProxyJump jump\n";
        assert!(resolve(text, "jump").proxy_jump.is_empty());
        assert_eq!(resolve(text, "h").proxy_jump, ["jump"]);
        assert!(SshConfig::parse(text).1.is_empty());
        let (config, warnings) = SshConfig::parse("ProxyJump jump\nProxyCommand nc %h %p\n");
        assert_eq!(config.resolve("h").proxy_jump, ["jump"]);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn fractional_rekey_limits() {
        for (written, bytes) in [("1.5G", 1_610_612_736), ("1.234M", 1_293_942), ("1.05k", 1075)] {
            assert_eq!(
                resolve(&format!("RekeyLimit {written}\n"), "h").rekey_limit,
                Some(bytes)
            );
        }
        for bad in ["1.x", "1.5.2K", ".", "-1"] {
            assert_eq!(resolve(&format!("RekeyLimit {bad}\n"), "h").rekey_limit, None, "{bad}");
        }
    }
}
