//! Keys and certificates made by OpenSSH's `ssh-keygen`: every key type, private key cipher and kind of
//! passphrase, and certificates of both kinds with their options.
//!
//! Runs when `IRONSSH_TEST_SSH_KEYGEN` gives the path of an `ssh-keygen`.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine as _;
use ironssh_crypto::{HostKey, KeyFileFormat, PublicKeyFormat, UserKey, UserKeyKind};

const KEY_TYPES: [(&str, &str); 6] = [
    ("ed25519", ""),
    ("rsa", "2048"),
    ("rsa", "3072"),
    ("ecdsa", "256"),
    ("ecdsa", "384"),
    ("ecdsa", "521"),
];

struct Keygen {
    program: String,
    dir: PathBuf,
    files: u32,
}

impl Keygen {
    fn new(name: &str) -> Option<Self> {
        let program = std::env::var("IRONSSH_TEST_SSH_KEYGEN")
            .ok()
            .filter(|p| !p.is_empty())?;
        let dir = std::env::temp_dir().join(format!("ironssh-keys-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self { program, dir, files: 0 })
    }

    fn run(&self, args: &[&str]) -> Result<(), String> {
        let output = Command::new(&self.program)
            .args(args)
            .current_dir(&self.dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("{args:?}: {}", String::from_utf8_lossy(&output.stderr)))
        }
    }

    /// A new key's file name.
    fn key(&mut self, (kind, bits): (&str, &str), passphrase: &str, comment: &str, more: &[&str]) -> String {
        self.files += 1;
        let name = format!("key{}", self.files);
        let mut args = vec!["-q", "-t", kind, "-N", passphrase, "-C", comment, "-f", &name];
        if !bits.is_empty() {
            args.extend(["-b", bits]);
        }
        args.extend(more);
        self.run(&args).unwrap();
        name
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(Path::new(&self.dir).join(name)).unwrap()
    }
}

impl Drop for Keygen {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn blob(line: &str) -> Vec<u8> {
    let encoded = line.split_whitespace().nth(1).unwrap();
    base64::engine::general_purpose::STANDARD.decode(encoded).unwrap()
}

/// The key signs, and its public key verifies that.
fn signs(key: &UserKey) -> Result<(), String> {
    let algorithms: &[&str] = match key.key_type() {
        "ssh-rsa" => &["rsa-sha2-256", "rsa-sha2-512"],
        other => &[other],
    };
    let public = HostKey::parse(key.public_key_blob()).map_err(|e| e.to_string())?;
    for algorithm in algorithms {
        let signature = key.sign(algorithm, b"data").map_err(|e| e.to_string())?;
        public
            .verify(algorithm, b"data", &signature)
            .map_err(|e| e.to_string())?;
        assert!(public.verify(algorithm, b"other", &signature).is_err());
    }
    Ok(())
}

/// Key type and size, passphrase, comment, and more arguments.
type Case<'a> = ((&'a str, &'a str), &'a str, &'a str, Vec<&'a str>);

#[test]
fn private_keys_of_every_type_and_cipher() {
    let Some(mut keygen) = Keygen::new("private") else {
        return;
    };
    let mut failures = Vec::new();
    let long = "x".repeat(300);
    let mut cases: Vec<Case<'_>> = Vec::new();
    for key_type in KEY_TYPES {
        cases.push((key_type, "", "user@host", Vec::new()));
        cases.push((key_type, "secret", "user@host", Vec::new()));
    }
    for cipher in [
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
        "3des-cbc",
    ] {
        cases.push((KEY_TYPES[0], "secret", "a comment", vec!["-Z", cipher]));
    }
    for (passphrase, comment) in [
        ("pass phrase", ""),
        ("p\u{e4}ssw\u{f6}rd \u{1f511}", "\u{e9}l\u{e9}onore's key"),
        (long.as_str(), long.as_str()),
        ("", ""),
        ("", "two  spaces "),
        ("", "a#b \"c\""),
    ] {
        cases.push((KEY_TYPES[0], passphrase, comment, Vec::new()));
    }
    for (key_type, passphrase, comment, more) in cases {
        let what = format!("{key_type:?} passphrase {passphrase:?} comment {comment:?} {more:?}");
        let name = keygen.key(key_type, passphrase, comment, &more);
        let (private, public) = (keygen.read(&name), keygen.read(&format!("{name}.pub")));
        let given = (!passphrase.is_empty()).then_some(passphrase);
        if let ["-Z", cipher] = more.as_slice()
            && !matches!(*cipher, "aes256-ctr" | "aes256-cbc")
        {
            let error = UserKey::from_openssh(&private, given).unwrap_err().to_string();
            assert!(error.contains(cipher), "{what}: {error}");
            continue;
        }
        match UserKey::from_openssh(&private, given) {
            Ok(key) => {
                if key.public_key_blob() != blob(&public) {
                    failures.push(format!("{what}: another public key"));
                }
                let line = key.authorized_key_line().unwrap();
                if line != public.trim_end() {
                    failures.push(format!("{what}: {line:?}, not {public:?}"));
                }
                if let Err(e) = signs(&key) {
                    failures.push(format!("{what}: {e}"));
                }
            }
            Err(e) => failures.push(format!("{what}: {e}")),
        }
        if given.is_some() {
            assert!(
                UserKey::from_openssh(&private, None).is_err(),
                "{what}: without passphrase"
            );
            assert!(
                UserKey::from_openssh(&private, Some("wrong")).is_err(),
                "{what}: wrong passphrase"
            );
        }
        // Files edited on Windows, or pasted with blank lines around.
        for (how, text) in [
            ("CRLF", private.replace('\n', "\r\n")),
            ("blank lines", format!("\n\n{private}\n\n")),
            ("no final newline", private.trim_end().to_owned()),
        ] {
            if let Err(e) = UserKey::from_openssh(&text, given) {
                failures.push(format!("{what} with {how}: {e}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn certificates_of_every_shape() {
    let Some(mut keygen) = Keygen::new("certificates") else {
        return;
    };
    let mut failures = Vec::new();
    let mut cases: Vec<(usize, usize, bool, Vec<&str>)> = Vec::new();
    for ca in 0..KEY_TYPES.len() {
        for subject in 0..KEY_TYPES.len() {
            cases.push((ca, subject, (ca + subject) % 2 == 0, vec!["-n", "name"]));
        }
    }
    for host in [false, true] {
        for more in [
            vec![],
            vec!["-n", "a,b,*.example.com"],
            vec!["-V", "always:forever"],
            vec!["-V", "20200101:20300101"],
            vec!["-V", "20000101:20010101"],
            vec!["-z", "18446744073709551615"],
        ] {
            cases.push((0, 0, host, more));
        }
    }
    for more in [
        vec!["-O", "clear"],
        vec!["-O", "clear", "-O", "permit-pty"],
        vec!["-O", "force-command=ls -l /", "-O", "source-address=10.0.0.0/8,::1/128"],
        vec!["-O", "verify-required"],
        vec!["-O", "no-touch-required"],
        vec!["-O", "extension:mine@example.com=value"],
        vec!["-O", "extension:mine@example.com"],
        vec!["-O", "critical:mine@example.com=value"],
    ] {
        cases.push((0, 0, false, more));
    }
    for id in ["", "k\u{e9}y id with spaces"] {
        cases.push((0, 0, false, vec!["-I", id]));
    }
    let keys: Vec<String> = KEY_TYPES.iter().map(|t| keygen.key(*t, "", "c", &[])).collect();
    for (ca, subject, host, more) in cases {
        let what = format!(
            "{:?} signed by {:?}, host {host}, {more:?}",
            KEY_TYPES[subject], KEY_TYPES[ca]
        );
        let public = format!("{}.pub", keys[subject]);
        let mut args = vec!["-q", "-s", &keys[ca]];
        if !more.contains(&"-I") {
            args.extend(["-I", "id"]);
        }
        args.extend(&more);
        if host {
            args.push("-h");
        }
        args.push(&public);
        if let Err(e) = keygen.run(&args) {
            failures.push(format!("ssh-keygen {e}"));
            continue;
        }
        let line = keygen.read(&format!("{}-cert.pub", keys[subject]));
        let ca_blob = blob(&keygen.read(&format!("{}.pub", keys[ca])));
        match HostKey::parse(&blob(&line)) {
            Ok(key) => {
                let certificate = key.certificate().unwrap();
                if certificate.ca_key() != ca_blob
                    || certificate.is_host() != host
                    || key.public_key_blob() != blob(&keygen.read(&public))
                {
                    failures.push(format!("{what}: {certificate:?}"));
                }
            }
            Err(e) => failures.push(format!("{what}: {e}")),
        }
        let key = UserKey::from_openssh(&keygen.read(&keys[subject]), None).unwrap();
        match key.with_certificate(&line) {
            Ok(key) => {
                if host {
                    failures.push(format!("{what}: a host certificate taken for a user"));
                } else if key.userauth_public_key() != blob(&line) {
                    failures.push(format!("{what}: another certificate"));
                }
            }
            Err(e) if !host => failures.push(format!("{what}: as a user key: {e}")),
            Err(_) => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// PKCS#1, SEC1 and PKCS#8 as `ssh-keygen` writes them, and as `openssl` encrypts them, if `IRONSSH_TEST_OPENSSL` gives one.
#[test]
fn pem_files() {
    let Some(mut keygen) = Keygen::new("pem") else {
        return;
    };
    let openssl = std::env::var("IRONSSH_TEST_OPENSSL")
        .ok()
        .filter(|path| !path.is_empty());
    for key_type in KEY_TYPES.into_iter().filter(|(kind, _)| *kind != "ed25519") {
        let check = |keygen: &Keygen, name: &str, public: &str, passphrase: &str| {
            let text = keygen.read(name);
            let key = UserKey::parse(&text, Some(passphrase)).unwrap_or_else(|e| panic!("{name} {key_type:?}: {e}"));
            assert_eq!(key.public_key_blob(), blob(&keygen.read(public)));
            signs(&key).unwrap();
            if text.contains("ENCRYPTED") {
                for wrong in [None, Some("wrong")] {
                    let error = UserKey::parse(&text, wrong).unwrap_err().to_string();
                    assert!(error.contains("passphrase"), "{error}");
                }
            }
        };
        for form in ["PEM", "PKCS8"] {
            for passphrase in ["", "a secret"] {
                let name = keygen.key(key_type, passphrase, "", &["-m", form]);
                let public = format!("{name}.pub");
                check(&keygen, &name, &public, passphrase);
                let (Some(openssl), "") = (&openssl, passphrase) else {
                    continue;
                };
                let convert = |args: &[&str]| {
                    let output = Command::new(openssl)
                        .args(args)
                        .args(["-in", &name, "-out", "converted"])
                        .current_dir(&keygen.dir)
                        .output()
                        .unwrap();
                    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                };
                for args in [
                    &["-v2", "aes-128-cbc", "-v2prf", "hmacWithSHA1"][..],
                    &["-v2", "aes-192-cbc", "-v2prf", "hmacWithSHA384", "-iter", "5000"],
                    &["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA512"],
                ] {
                    convert(&[&["pkcs8", "-topk8", "-passout", "pass:a secret"], args].concat());
                    check(&keygen, "converted", &public, "a secret");
                }
                let kind = if key_type.0 == "rsa" { "rsa" } else { "ec" };
                for cipher in ["-aes128", "-aes192", "-aes256"] {
                    let mut args = vec![kind, cipher, "-passout", "pass:a secret"];
                    if kind == "rsa" {
                        args.push("-traditional");
                    }
                    convert(&args);
                    check(&keygen, "converted", &public, "a secret");
                }
            }
        }
    }
}

/// PuTTY's files in the folder `IRONSSH_TEST_PPK`, with the passphrase `test`; those of version 3 with one are refused.
#[test]
fn putty_files() {
    let Some(dir) = std::env::var_os("IRONSSH_TEST_PPK").filter(|dir| !dir.is_empty()) else {
        return;
    };
    let mut count = 0;
    for file in std::fs::read_dir(dir).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "ppk") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        count += 1;
        match UserKey::parse(&text, Some("test")) {
            Ok(key) => {
                signs(&key).unwrap();
                assert!(text.contains(&format!("Comment: {}", key.comment())));
                if text.contains("Encryption: aes") {
                    let error = UserKey::parse(&text, Some("wrong")).unwrap_err().to_string();
                    assert!(error.contains("passphrase"), "{error}");
                }
            }
            Err(e) => assert!(
                text.contains("Argon2") && e.to_string().contains("Argon2"),
                "{}: {e}",
                path.display()
            ),
        }
    }
    assert!(count > 0);
}

/// `ssh-keygen`, and `openssl` for the forms it knows, read the files that we write, and find the same public key.
#[test]
fn written_files() {
    let Some(keygen) = Keygen::new("written") else {
        return;
    };
    let openssl = std::env::var("IRONSSH_TEST_OPENSSL")
        .ok()
        .filter(|path| !path.is_empty());
    let save = |name: &str, text: &str| {
        let path = keygen.dir.join(name);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    };
    let output = |program: &str, args: &[&str]| {
        let output = Command::new(program)
            .args(args)
            .current_dir(&keygen.dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    for kind in [
        UserKeyKind::Ed25519,
        UserKeyKind::EcdsaNistP256,
        UserKeyKind::EcdsaNistP384,
        UserKeyKind::EcdsaNistP521,
        UserKeyKind::Rsa { bits: 2048 },
        UserKeyKind::Rsa { bits: 4096 },
    ] {
        let key = UserKey::generate(kind).unwrap().with_comment("user@host");
        let public = HostKey::parse(key.public_key_blob()).unwrap();
        for (format, name) in [(PublicKeyFormat::Rfc4716, "RFC4716"), (PublicKeyFormat::Pem, "PKCS8")] {
            // As for the private keys.
            if (kind, format) == (UserKeyKind::Ed25519, PublicKeyFormat::Pem) {
                continue;
            }
            save(
                "public",
                &public.to_public_file(format, &"a comment, ".repeat(9)).unwrap(),
            );
            let line = output(&keygen.program, &["-i", "-m", name, "-f", "public"]);
            assert_eq!(blob(&line), key.public_key_blob(), "{kind:?} {name}");
        }
        save("public", &public.to_public_file(PublicKeyFormat::OpenSsh, "").unwrap());
        for (hash, fingerprint) in [
            ("sha256", public.fingerprint()),
            ("sha1", public.fingerprint_sha1()),
            ("md5", public.fingerprint_md5()),
        ] {
            let shown = output(&keygen.program, &["-l", "-E", hash, "-f", "public"]);
            assert_eq!(shown.split(' ').nth(1).unwrap(), fingerprint);
        }
        if let (Some(openssl), UserKeyKind::Ed25519) = (&openssl, kind) {
            save("public", &public.to_public_file(PublicKeyFormat::Pem, "").unwrap());
            output(openssl, &["pkey", "-pubin", "-in", "public", "-noout"]);
        }
        for format in [KeyFileFormat::OpenSsh, KeyFileFormat::Pkcs8, KeyFileFormat::Pem] {
            if (kind, format) == (UserKeyKind::Ed25519, KeyFileFormat::Pem) {
                continue;
            }
            for (passphrase, rounds) in [("", None), ("a secret", None), ("a secret", Some(40))] {
                let name =
                    format!("{kind:?}-{format:?}-{}", rounds.unwrap_or_default()).replace([' ', ':', '{', '}'], "");
                save(&name, &key.to_file(format, Some(passphrase), rounds).unwrap());
                // OpenSSH's portable builds only read Ed25519 in PKCS#8 with OpenSSL's help.
                if (kind, format) != (UserKeyKind::Ed25519, KeyFileFormat::Pkcs8) {
                    let public = output(&keygen.program, &["-y", "-P", passphrase, "-f", &name]);
                    assert_eq!(blob(&public), key.public_key_blob(), "{name}");
                }
                if let (Some(openssl), true) = (&openssl, format != KeyFileFormat::OpenSsh) {
                    let pass = format!("pass:{passphrase}");
                    output(
                        openssl,
                        &["pkey", "-in", &name, "-passin", &pass, "-check", "-out", "plain"],
                    );
                    let read = UserKey::parse(&keygen.read("plain"), None).unwrap();
                    assert_eq!(read.public_key_blob(), key.public_key_blob(), "{name}");
                }
            }
        }
    }
}
