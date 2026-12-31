//! Files of the host over `root\cimv2`: what the "Browse" dialogs show, and the copies that an import needs.

use ironwmi::Row;
use ironwmi::wmio::CimValue;

use super::{CIMV2_NS, HyperVClient, row_path};
use crate::error::{HvError, Result};
use crate::format::format_optional_datetime;
use crate::model::{HostDrive, HostFile};

impl HyperVClient {
    /// The drives of the host.
    pub async fn list_drives(&mut self) -> Result<Vec<HostDrive>> {
        let rows = self
            .wmi
            .query_in(
                CIMV2_NS,
                "SELECT DeviceID, VolumeName, FreeSpace, Size FROM Win32_LogicalDisk",
            )
            .await?;
        let mut drives: Vec<HostDrive> = rows
            .iter()
            .map(|row| HostDrive {
                name: row.text("DeviceID").to_owned(),
                label: row.text("VolumeName").to_owned(),
                free_bytes: row.number("FreeSpace"),
                size_bytes: row.number("Size"),
            })
            .collect();
        drives.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(drives)
    }

    /// The folders of `folder`, then its files that have one of the `extensions` (without dot), or all of them when
    /// none is given. Hidden system entries are left out.
    pub async fn list_folder(&mut self, folder: &str, extensions: &[&str]) -> Result<Vec<HostFile>> {
        let (drive, path) = split_drive(folder)?;
        let place = format!("Drive='{drive}' AND Path='{}'", escape_wql(&path));
        let folders = self
            .wmi
            .query_in(
                CIMV2_NS,
                &format!("SELECT Name, Hidden, System, LastModified FROM Win32_Directory WHERE {place}"),
            )
            .await?;
        let mut entries = visible_entries(&folders, true);

        let filter = if extensions.is_empty() {
            String::new()
        } else {
            let any: Vec<String> = extensions
                .iter()
                .map(|extension| format!("Extension='{}'", escape_wql(extension)))
                .collect();
            format!(" AND ({})", any.join(" OR "))
        };
        let files = self
            .wmi
            .query_in(
                CIMV2_NS,
                &format!("SELECT Name, FileSize, Hidden, System, LastModified FROM CIM_DataFile WHERE {place}{filter}"),
            )
            .await?;
        entries.extend(visible_entries(&files, false));
        Ok(entries)
    }

    /// Whether a file exists on the host.
    pub async fn file_exists(&mut self, path: &str) -> Result<bool> {
        Ok(self.data_file(path).await?.is_some())
    }

    /// Copy a file on the host. An existing destination is an error.
    pub async fn copy_host_file(&mut self, source: &str, destination: &str) -> Result<()> {
        let arguments = [("FileName", CimValue::String(destination.to_owned()))];
        self.file_call(source, "Copy", &arguments).await
    }

    /// Delete a file of the host.
    pub async fn delete_host_file(&mut self, path: &str) -> Result<()> {
        self.file_call(path, "Delete", &[]).await
    }

    async fn data_file(&mut self, path: &str) -> Result<Option<Row>> {
        let rows = self
            .wmi
            .query_in(
                CIMV2_NS,
                &format!("SELECT * FROM CIM_DataFile WHERE Name='{}'", escape_wql(path.trim())),
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    async fn file_call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<()> {
        let file = self.data_file(path).await?.ok_or_else(|| HvError::NotFound {
            kind: "File",
            id: path.to_owned(),
        })?;
        let output = self.wmi.invoke(&row_path(&file)?, method, arguments).await?;
        match u32::try_from(output.return_value().unwrap_or(0)).unwrap_or(u32::MAX) {
            0 => Ok(()),
            code => Err(HvError::OperationFailed {
                operation: format!("{method} of '{path}'"),
                code,
                message: file_error(code).to_owned(),
            }),
        }
    }
}

fn visible_entries(rows: &[Row], is_folder: bool) -> Vec<HostFile> {
    let mut entries: Vec<HostFile> = rows
        .iter()
        .filter(|row| {
            let flag = |name: &str| matches!(row.get(name), Some(CimValue::Boolean(true)));
            !(flag("Hidden") && flag("System"))
        })
        .map(|row| HostFile {
            path: row.text("Name").to_owned(),
            is_folder,
            size_bytes: row.number("FileSize"),
            modified: format_optional_datetime(row.text("LastModified")),
        })
        .collect();
    entries.sort_by_key(|entry| entry.path.to_lowercase());
    entries
}

/// Split `C:\a\b` into `C:` and `\a\b\`, as `CIM_LogicalFile` wants them.
fn split_drive(folder: &str) -> Result<(String, String)> {
    let folder = folder.trim().replace('/', "\\");
    let mut chars = folder.chars();
    match (chars.next(), chars.next()) {
        (Some(letter), Some(':')) if letter.is_ascii_alphabetic() => {
            let rest = chars.as_str().trim_matches('\\');
            let path = if rest.is_empty() {
                "\\".to_owned()
            } else {
                format!("\\{rest}\\")
            };
            Ok((format!("{letter}:"), path))
        }
        _ => Err(HvError::InvalidInput(format!(
            "'{folder}' is not a folder on a drive of the host. A network path can only be typed."
        ))),
    }
}

fn escape_wql(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Meaning of the return values of the `CIM_LogicalFile` methods.
const fn file_error(code: u32) -> &'static str {
    match code {
        2 => "access denied",
        9 => "the name is not valid",
        10 => "the destination already exists",
        11 => "the file system does not support it",
        12 => "the platform does not support it",
        13 => "the drives are different",
        14 => "the folder is not empty",
        15 => "the file is in use",
        16 => "the file does not exist",
        17 => "a privilege is missing",
        21 => "a parameter is not valid",
        _ => "unspecified failure",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_become_a_drive_and_a_path_between_separators() {
        let split = |folder: &str| split_drive(folder).ok();
        assert_eq!(split("C:"), Some(("C:".to_owned(), "\\".to_owned())));
        assert_eq!(split("C:\\"), Some(("C:".to_owned(), "\\".to_owned())));
        assert_eq!(split("d:/VMs/web"), Some(("d:".to_owned(), "\\VMs\\web\\".to_owned())));
        assert_eq!(split(r"\\nas\share"), None);
        assert_eq!(split(""), None);
    }

    #[test]
    fn quotes_cannot_end_a_wql_string() {
        assert_eq!(escape_wql(r"\it's\"), r"\\it\'s\\");
    }
}
