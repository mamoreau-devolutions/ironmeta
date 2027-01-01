//! Virtual machines in one file (`.vmcz`), to give to somebody else: an export, in a ZIP archive.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::client::HyperVClient;
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::model::{ExportContent, ExportSpec};

pub const SHARE_EXTENSION: &str = "vmcz";

const PIECE: usize = 1024 * 1024;

impl HyperVClient {
    /// Write a virtual machine of this computer, without its checkpoints, to one file.
    pub async fn share_vm(&mut self, vm_id: &str, file: &Path, follower: &Follower) -> Result<()> {
        if !self.config().is_local() {
            return Err(HvError::InvalidInput(
                "Only a virtual machine of this computer can be shared: the file is made here.".to_owned(),
            ));
        }
        // On the same disk as the file, which needs about as much space.
        let folder = Scratch(file.with_extension("export"));
        fs::create_dir(&folder.0)?;
        #[cfg(windows)]
        open_to_host(&folder.0, vm_id)?;
        let spec = ExportSpec {
            vm_id: vm_id.to_owned(),
            folder: folder.0.display().to_string(),
            content: ExportContent::MachineOnly,
        };
        self.export_vm(&spec, follower).await?;

        let (file, follower) = (file.to_owned(), follower.clone());
        let packing = tokio::task::spawn_blocking(move || {
            let result = pack(&folder.0, &file, &follower);
            if result.is_err() {
                // What is there is of no use. The error matters more than what is left.
                let _ = fs::remove_file(&file);
            }
            result
        });
        packing.await.map_err(io::Error::other)?
    }
}

/// A folder that is deleted at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.0) {
            tracing::warn!(%err, folder = %self.0.display(), "Cannot delete a temporary folder");
        }
    }
}

/// Let the virtual machine write to a new folder, and this user read what it and the host write there.
#[cfg(windows)]
fn open_to_host(folder: &Path, vm_id: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let run = |command: &mut Command| -> Result<String> {
        let output = command.creation_flags(CREATE_NO_WINDOW).output()?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!("Cannot prepare the temporary folder: {}", reason.trim())).into())
    };
    // As a quoted name and a quoted identifier.
    let user = run(Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]))?;
    let sid = user.trim().rsplit(',').next().unwrap_or_default().trim_matches('"');
    let (reads, writes) = (
        format!("*{sid}:(OI)(CI)F"),
        format!(r"NT VIRTUAL MACHINE\{vm_id}:(OI)(CI)M"),
    );
    run(Command::new("icacls")
        .arg(folder)
        .args(["/grant", reads.as_str(), "/grant", writes.as_str()]))?;
    Ok(())
}

/// Write the files of a folder to an archive.
fn pack(folder: &Path, archive: &Path, follower: &Follower) -> Result<()> {
    let mut files = Vec::new();
    list_files(folder, &mut files)?;
    let mut total = 0;
    for file in &files {
        total += fs::metadata(file)?.len();
    }
    let options = SimpleFileOptions::default().large_file(true);
    let mut writer = ZipWriter::new(File::create(archive)?);
    let mut piece = vec![0; PIECE];
    let (mut done, mut shown) = (0_u64, None);
    for file in &files {
        let name = file.strip_prefix(folder).unwrap_or(file);
        let parts: Vec<_> = name.iter().map(|part| part.to_string_lossy()).collect();
        writer.start_file(parts.join("/"), options).map_err(io::Error::from)?;
        let mut reader = BufReader::new(File::open(file)?);
        loop {
            if follower.is_cancelled() {
                return Err(HvError::Cancelled);
            }
            let read = reader.read(&mut piece)?;
            if read == 0 {
                break;
            }
            writer.write_all(&piece[..read])?;
            done += u64::try_from(read).unwrap_or(0);
            let percent = done * 100 / total.max(1);
            if shown != Some(percent) {
                shown = Some(percent);
                follower.report(format!("Compressing ({percent}%)"));
            }
        }
    }
    writer.finish().map_err(io::Error::from)?;
    Ok(())
}

fn list_files(folder: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            list_files(&entry.path(), files)?;
        } else {
            files.push(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zip::ZipArchive;

    use super::*;

    #[test]
    fn an_archive_has_the_files_of_the_folder() {
        let folder = tempfile::tempdir().expect("folder");
        let export = folder.path().join("export");
        fs::create_dir_all(export.join("Virtual Machines")).expect("folders");
        fs::write(export.join("Virtual Machines").join("a.vmcx"), "settings").expect("file");
        fs::write(export.join("disk.vhdx"), vec![0; 3 * PIECE]).expect("file");
        let file = folder.path().join("vm.vmcz");
        pack(&export, &file, &Follower::default()).expect("pack");

        assert!(fs::metadata(&file).expect("metadata").len() < 100_000);
        let mut archive = ZipArchive::new(File::open(&file).expect("open")).expect("archive");
        let mut text = String::new();
        let mut settings = archive.by_name("Virtual Machines/a.vmcx").expect("entry");
        settings.read_to_string(&mut text).expect("read");
        assert_eq!(text, "settings");
        drop(settings);
        assert_eq!(archive.by_name("disk.vhdx").expect("entry").size(), 3 * 1024 * 1024);
    }

    #[test]
    fn packing_can_be_cancelled() {
        let folder = tempfile::tempdir().expect("folder");
        fs::write(folder.path().join("disk.vhdx"), "disk").expect("file");
        let follower = Follower::default();
        follower.cancel();
        let file = folder.path().join("vm.vmcz");
        assert!(matches!(pack(folder.path(), &file, &follower), Err(HvError::Cancelled)));
    }
}
