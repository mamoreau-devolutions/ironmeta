//! Build script embedding the original `hvmanager.ico` into the Windows PE executable resource table.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/hvmanager.ico");
    println!("cargo:rerun-if-changed=assets/hvmanager.rc");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let rc_file = manifest_dir.join("assets").join("hvmanager.rc");
    let res_file = out_dir.join("hvmanager.res");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        if let Some(windres) = find_on_path(&["windres", "x86_64-w64-mingw32-windres", "llvm-windres"]) {
            let status = Command::new(windres)
                .arg(&rc_file)
                .arg("-O")
                .arg("coff")
                .arg("-o")
                .arg(&res_file)
                .status();
            if status.is_ok_and(|s| s.success()) {
                println!("cargo:rustc-link-arg-bin=hvmanager={}", res_file.display());
            }
        }
        return;
    }

    if let Some(rc) = find_windows_rc() {
        let status = Command::new(rc)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_file)
            .arg(&rc_file)
            .status();
        if status.is_ok_and(|s| s.success()) {
            println!("cargo:rustc-link-arg-bin=hvmanager={}", res_file.display());
        } else {
            println!("cargo:warning=Failed to compile Windows icon resource via rc.exe");
        }
    } else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping PE icon embedding");
    }
}

fn find_windows_rc() -> Option<PathBuf> {
    if let Some(found) = find_on_path(&["rc.exe", "llvm-rc.exe"]) {
        return Some(found);
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(kits_bin)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for ver in versions.into_iter().rev() {
        let candidate = ver.join(arch).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_on_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
