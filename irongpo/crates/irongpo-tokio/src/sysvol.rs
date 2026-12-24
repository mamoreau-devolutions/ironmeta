//! What is read from SYSVOL and written there.

use irongpo_core::{MAX_FILE, PolicyFile, PolicyFiles};
use ironsmb_tokio::pdu::fscc::{AccessMask, FileAttributes, SecurityInformation};
use ironsmb_tokio::{DirectoryEntry, OpenOptions, Session, Tree};

use crate::{Error, Result};

/// A policy has some dozens of files. These limits are for a server, or an editor of policies, that means harm.
const MAX_FILES: usize = 20_000;
const MAX_TOTAL: usize = 256 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const CHUNK: u32 = 1024 * 1024;

/// Finds SYSVOL of a domain through DFS, and connects to it if this domain controller is one of those that have it.
pub(crate) async fn connect(session: &Session, controller: &str, domain: &str) -> Result<Tree> {
    let referral = session.dfs_referral(&format!(r"\{domain}\SYSVOL")).await?;
    let targets: Vec<&str> = referral
        .referrals
        .iter()
        .map(|referral| referral.network_address.trim_start_matches('\\'))
        .collect();
    let share = targets.iter().find_map(|target| {
        let (server, share) = target.split_once('\\')?;
        let is_here = server.eq_ignore_ascii_case(controller)
            || controller
                .split_once('.')
                .is_some_and(|(name, _)| server.eq_ignore_ascii_case(name));
        is_here.then_some(share)
    });
    match share {
        Some(share) if !share.is_empty() && !share.contains('\\') => Ok(session.tree_connect(share).await?),
        _ => Err(Error::Controller(format!(
            "{controller} is not among those that DFS names for SYSVOL: {}",
            targets.join(", ")
        ))),
    }
}

/// Reads a file whose size the server does not decide.
pub(crate) async fn read_file(tree: &Tree, path: &str, limit: usize) -> Result<Vec<u8>> {
    let file = tree.open(path, &OpenOptions::new().read(true).directory(false)).await?;
    let mut data = Vec::new();
    let result = loop {
        // One byte more than the limit shows that there is more.
        let left = limit.saturating_add(1) - data.len();
        let len = u32::try_from(left).unwrap_or(CHUNK).min(CHUNK);
        match file.read_at(u64::try_from(data.len()).unwrap_or(u64::MAX), len).await {
            Ok(chunk) if chunk.is_empty() => break Ok(()),
            Ok(chunk) => data.extend(chunk),
            Err(error) => break Err(Error::from(error)),
        }
        if data.len() > limit {
            break Err(Error::TooLarge(path.to_owned()));
        }
    };
    let closed = file.close().await;
    result?;
    closed?;
    Ok(data)
}

/// Whether to go into this. A linked folder is refused: what is in it is elsewhere, and not of the policy.
fn is_folder(path: &str, entry: &DirectoryEntry) -> Result<bool> {
    let is_folder = entry.is_directory();
    if is_folder && entry.file_attributes.contains(FileAttributes::REPARSE_POINT) {
        return Err(Error::Refused(format!("the folder {path} is a link to another place")));
    }
    Ok(is_folder)
}

/// Reads everything in a folder.
pub(crate) async fn read_folder(tree: &Tree, folder: &str) -> Result<PolicyFiles> {
    let mut files = Vec::new();
    let mut folders = Vec::new();
    let mut total = 0;
    let mut waiting = vec![String::new()];
    while let Some(place) = waiting.pop() {
        if place.split('\\').count() > MAX_DEPTH {
            return Err(Error::TooLarge(format!("the folders of {folder}")));
        }
        let within = |name: &str| {
            if place.is_empty() {
                name.to_owned()
            } else {
                format!(r"{place}\{name}")
            }
        };
        let mut entries = tree.list_directory(&format!(r"{folder}\{place}")).await?;
        entries.sort_by_cached_key(|entry| entry.file_name.to_lowercase());
        let mut below = Vec::new();
        for entry in entries {
            if files.len() + folders.len() >= MAX_FILES {
                return Err(Error::TooLarge(format!("the number of files of {folder}")));
            }
            let path = within(&entry.file_name);
            if is_folder(&path, &entry)? {
                folders.push(path.clone());
                below.push(path);
            } else {
                let limit = MAX_FILE.min(MAX_TOTAL - total);
                let data = read_file(tree, &format!(r"{folder}\{path}"), limit).await?;
                total += data.len();
                files.push(PolicyFile { path, data });
            }
        }
        waiting.extend(below.into_iter().rev());
    }
    Ok(PolicyFiles::new(files, folders)?)
}

/// Writes a file, and has the server put it on its disk: the next step counts on it.
pub(crate) async fn write_file(tree: &Tree, path: &str, data: &[u8]) -> Result<()> {
    let options = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .directory(false);
    let file = tree.open(path, &options).await?;
    let mut result = file.write_all_at(0, data).await;
    if result.is_ok() {
        result = file.flush().await;
    }
    let closed = file.close().await;
    Ok(result.and(closed)?)
}

/// The access list of a folder.
pub(crate) async fn security(tree: &Tree, path: &str) -> Result<Vec<u8>> {
    let options = OpenOptions::new().access(AccessMask::READ_CONTROL).directory(true);
    let file = tree.open(path, &options).await?;
    let result = file.security(SecurityInformation::DACL).await;
    let closed = file.close().await;
    let descriptor = result?;
    closed?;
    Ok(descriptor)
}

/// Replaces the access list. A link is not followed.
pub(crate) async fn set_security(tree: &Tree, path: &str, is_folder: bool, descriptor: Vec<u8>) -> Result<()> {
    let options = OpenOptions::new()
        .access(AccessMask::READ_CONTROL | AccessMask::WRITE_DAC)
        .directory(is_folder)
        .link(true);
    let file = tree.open(path, &options).await?;
    let result = file.set_security(SecurityInformation::DACL, descriptor).await;
    let closed = file.close().await;
    Ok(result.and(closed)?)
}

/// What is already so.
pub(crate) fn unless_missing(result: ironsmb_tokio::Result<()>) -> Result<()> {
    match result {
        Err(error) if !error.is_not_found() => Err(error.into()),
        _ => Ok(()),
    }
}

pub(crate) struct Item {
    /// Below the share.
    pub(crate) path: String,
    pub(crate) is_folder: bool,
}

/// All that is in a folder, each folder before what is in it. It does not go into links, which lead elsewhere. A folder that is
/// not there is empty.
pub(crate) async fn list(tree: &Tree, folder: &str) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut waiting = vec![(folder.to_owned(), 0)];
    while let Some((place, depth)) = waiting.pop() {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge(format!("the folders of {folder}")));
        }
        let entries = match tree.list_directory(&place).await {
            Err(error) if error.is_not_found() => continue,
            entries => entries?,
        };
        for entry in entries {
            if items.len() >= MAX_FILES {
                return Err(Error::TooLarge(format!("the number of files of {folder}")));
            }
            let path = format!(r"{place}\{}", entry.file_name);
            let is_folder = entry.is_directory();
            if is_folder && !entry.file_attributes.contains(FileAttributes::REPARSE_POINT) {
                waiting.push((path.clone(), depth + 1));
            }
            items.push(Item { path, is_folder });
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test server shows links as what they lead to.
    #[test]
    fn linked_folders_are_not_read() {
        let entry = |file_attributes| DirectoryEntry {
            file_attributes,
            ..DirectoryEntry::default()
        };
        let folder = FileAttributes::DIRECTORY;
        assert!(is_folder("a", &entry(folder)).is_ok_and(|is_folder| is_folder));
        let link = is_folder("a", &entry(folder | FileAttributes::REPARSE_POINT));
        assert!(matches!(link, Err(Error::Refused(_))));
        // Such as one whose contents the server stores in parts.
        let file = is_folder("a", &entry(FileAttributes::REPARSE_POINT));
        assert!(file.is_ok_and(|is_folder| !is_folder));
    }
}
