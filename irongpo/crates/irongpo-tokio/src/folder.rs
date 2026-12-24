//! Backups in a folder.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use irongpo_core::{Backup, MAX_FILE, PolicyFile};

use crate::{Error, Result};

const MAX_FILES: usize = 50_000;

/// Writes a backup into a new folder, whose parent must exist. When it fails, the folder may have a part of the files, and no
/// index: [`read_backup`] does not take it for a backup.
pub async fn write_backup(backup: &Backup, folder: impl Into<PathBuf>) -> Result<()> {
    let files = backup.to_files()?;
    let folder = folder.into();
    blocking(move || {
        fs::create_dir(&folder)?;
        for file in files {
            let path = file.path.split('\\').fold(folder.clone(), |path, name| path.join(name));
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut target = fs::File::create_new(path)?;
            target.write_all(&file.data)?;
            target.sync_all()?;
        }
        Ok(())
    })
    .await
}

/// Reads what [`write_backup`] wrote.
pub async fn read_backup(folder: impl Into<PathBuf>) -> Result<Backup> {
    let folder = folder.into();
    let files = blocking(move || {
        let mut files = Vec::new();
        read_files(&folder, "", &mut files)?;
        Ok(files)
    })
    .await?;
    Ok(Backup::from_files(files)?)
}

fn read_files(folder: &Path, within: &str, files: &mut Vec<PolicyFile>) -> Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a file name that is not Unicode"))?;
        let path = format!("{within}{name}");
        let kind = entry.file_type()?;
        if kind.is_dir() {
            read_files(&entry.path(), &format!("{path}\\"), files)?;
        } else if kind.is_file() {
            if files.len() >= MAX_FILES {
                return Err(Error::TooLarge(String::from("the number of files of the backup")));
            }
            let mut data = Vec::new();
            let limit = u64::try_from(MAX_FILE).unwrap_or(u64::MAX);
            fs::File::open(entry.path())?.take(limit + 1).read_to_end(&mut data)?;
            if data.len() > MAX_FILE {
                return Err(Error::TooLarge(path));
            }
            files.push(PolicyFile { path, data });
        } else {
            // A link may lead out of the folder.
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{path} is not a file")).into());
        }
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(io::Error::other(error).into()))
}
