//! What is read from SYSVOL.

use irongpo_core::{MAX_FILE, PolicyFile, PolicyFiles};
use ironsmb_tokio::{OpenOptions, Session, Tree};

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
            if entry.is_directory() {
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
