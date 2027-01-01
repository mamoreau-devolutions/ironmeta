//! The gallery of Quick Create: lists of virtual machines to download, that their publishers keep on the web.

use serde_json::Value;

use crate::error::{HvError, Result};

/// What the gallery offers to this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gallery {
    pub images: Vec<GalleryImage>,
    /// Why something is missing.
    pub problems: Vec<String>,
    /// What is free where the host keeps its virtual hard disks; `None` when it does not tell.
    pub free_bytes: Option<u64>,
}

/// A system that is ready to use, on a virtual hard disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GalleryImage {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub locale: String,
    /// The date of the last change, as the list has it.
    pub updated: String,
    pub description: String,
    /// More facts, each with its name.
    pub details: Vec<(String, String)>,
    pub disk: GalleryFile,
    /// The disk in `disk`, when that is a ZIP archive.
    pub archive_entry: Option<String>,
    /// What the disk needs on top of the download.
    pub disk_space: u64,
    pub has_secure_boot: bool,
    /// Whether enhanced sessions go through a Hyper-V socket.
    pub uses_hyperv_socket: bool,
    pub boot_source: Option<BootSource>,
    pub picture: Option<GalleryFile>,
    /// The first and the last version of Windows that it is for.
    pub hosts: (Option<Version>, Option<Version>),
}

/// A file on the web.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GalleryFile {
    pub uri: String,
    /// In small hexadecimal digits.
    pub sha256: String,
    /// 0 until it is known.
    pub size_bytes: u64,
}

/// What the firmware starts from, when it is not a device of the virtual machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootSource {
    /// `BootSourceType` of `Msvm_BootSourceSettingData`.
    pub kind: u32,
    pub location: String,
    pub device_path: String,
    pub description: String,
}

/// The numbers of a version, such as 10, 0 and 26100.
pub type Version = Vec<u32>;

pub fn parse_version(text: &str) -> Option<Version> {
    text.trim().split('.').map(|part| part.parse().ok()).collect()
}

impl GalleryImage {
    /// Whether it is for a host of this version.
    pub fn suits(&self, host: &Version) -> bool {
        let (first, last) = &self.hosts;
        first.as_ref().is_none_or(|first| first <= host) && last.as_ref().is_none_or(|last| last >= host)
    }

    /// What should be free before it is downloaded.
    pub fn needed_bytes(&self) -> u64 {
        self.disk.size_bytes.saturating_add(self.disk_space)
    }

    fn from_json(image: &Value) -> Result<Self> {
        let missing = |name: &str| HvError::InvalidInput(format!("An image of the gallery has no {name}."));
        let required = |name: &str| {
            let text = text_of(image, name);
            if text.is_empty() { Err(missing(name)) } else { Ok(text) }
        };
        let disk = member(image, "disk").ok_or_else(|| missing("disk"))?;
        let config = member(image, "config").unwrap_or(&Value::Null);
        let picture = ["symbol", "thumbnail", "logo"]
            .iter()
            .filter_map(|name| member(image, name))
            .find_map(|file| GalleryFile::from_json(file).ok());
        let details = member(image, "details").and_then(Value::as_array);
        let transport = text_of(config, "enhancedSessionTransportType");
        Ok(Self {
            name: required("name")?,
            publisher: required("publisher")?,
            version: text_of(image, "version"),
            locale: text_of(image, "locale"),
            updated: text_of(image, "lastUpdated"),
            description: match member(image, "description") {
                Some(Value::Array(parts)) => parts.iter().map(text).collect(),
                Some(other) => text(other),
                None => String::new(),
            },
            details: details
                .into_iter()
                .flatten()
                .map(|detail| (text_of(detail, "name"), text_of(detail, "value")))
                .collect(),
            disk: GalleryFile::from_json(disk)?,
            archive_entry: Some(text_of(disk, "archiveRelativePath")).filter(|entry| !entry.is_empty()),
            disk_space: member(image, "requirements")
                .and_then(|needs| text_of(needs, "diskSpace").parse().ok())
                .unwrap_or(0),
            has_secure_boot: text_of(config, "secureBoot").eq_ignore_ascii_case("true"),
            uses_hyperv_socket: transport.eq_ignore_ascii_case("HvSocket") || transport == "1",
            boot_source: member(config, "boot").map(BootSource::from_json),
            picture,
            hosts: (
                parse_version(&text_of(image, "minHostVersion")),
                parse_version(&text_of(image, "maxHostVersion")),
            ),
        })
    }
}

impl GalleryFile {
    fn from_json(file: &Value) -> Result<Self> {
        let uri = text_of(file, "uri");
        let hash = text_of(file, "hash");
        let sha256 = match hash.split_once(':') {
            Some((kind, sha256)) if kind.eq_ignore_ascii_case("sha256") => sha256.to_ascii_lowercase(),
            _ => String::new(),
        };
        // It becomes a part of the name of a file.
        let is_hash = sha256.len() == 64 && sha256.bytes().all(|digit| digit.is_ascii_hexdigit());
        if uri.is_empty() || !is_hash {
            return Err(HvError::InvalidInput(format!(
                "A file of the gallery has no address or no SHA-256 hash: '{uri}'."
            )));
        }
        Ok(Self {
            uri,
            sha256,
            size_bytes: 0,
        })
    }
}

impl BootSource {
    fn from_json(boot: &Value) -> Self {
        let kind = text_of(boot, "bootSourceType");
        let device_path = text_of(boot, "firmwareDevicePath");
        let location = text_of(boot, "otherLocation");
        Self {
            kind: match kind.to_ascii_lowercase().as_str() {
                "drive" => 1,
                "network" => 2,
                "file" => 3,
                other => other.parse().unwrap_or(0),
            },
            location: if location.is_empty() {
                device_path.clone()
            } else {
                location
            },
            device_path,
            description: text_of(boot, "bootSourceDescription"),
        }
    }
}

/// Read a list of images. Those that are not valid are left out, with the reasons.
pub fn parse_gallery(bytes: &[u8]) -> Result<(Vec<GalleryImage>, Vec<String>)> {
    let list: Value = serde_json::from_str(&without_trailing_commas(&decode(bytes)))?;
    let Some(images) = member(&list, "images").and_then(Value::as_array) else {
        return Err(HvError::InvalidInput("The gallery has no list of images.".to_owned()));
    };
    let (mut valid, mut problems) = (Vec::new(), Vec::new());
    for image in images {
        match GalleryImage::from_json(image) {
            Ok(image) => valid.push(image),
            Err(err) => problems.push(err.to_string()),
        }
    }
    Ok((valid, problems))
}

/// Text in UTF-8, or in UTF-16 with a mark at its start.
fn decode(bytes: &[u8]) -> String {
    let units = |from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|unit| from(*unit)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, ..] => units(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => units(u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The list of Microsoft has commas before the end of its arrays, which JSON does not allow.
fn without_trailing_commas(json: &str) -> String {
    let mut result = String::with_capacity(json.len());
    let (mut is_in_text, mut is_escaped) = (false, false);
    for (index, character) in json.char_indices() {
        if is_in_text {
            is_in_text = is_escaped || character != '"';
            is_escaped = !is_escaped && character == '\\';
        } else if character == '"' {
            is_in_text = true;
        } else if character == ',' && json[index + 1..].trim_start().starts_with([']', '}']) {
            continue;
        }
        result.push(character);
    }
    result
}

/// A member of an object, whatever the case of its name.
fn member<'a>(object: &'a Value, name: &str) -> Option<&'a Value> {
    let mut members = object.as_object()?.iter();
    let (_, value) = members.find(|(other, _)| other.eq_ignore_ascii_case(name))?;
    (!value.is_null()).then_some(value)
}

fn text_of(object: &Value, name: &str) -> String {
    member(object, name).map(text).unwrap_or_default()
}

/// The lists have numbers and booleans as such, or as texts.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";

    fn list() -> String {
        let list = r#"{ "images": [
            {
                "name": "A \"system\", ]", "publisher": "Somebody", "version": "1.2",
                "description": ["One. ", "Two.",],
                "minHostVersion": "10.0.17000",
                "config": { "secureBoot": "false", "enhancedSessionTransportType": "HvSocket" },
                "requirements": { "diskSpace": "1000" },
                "disk": { "uri": "https://example.com/a.zip", "hash": "sha256:HASH", "archiveRelativePath": "a.vhdx" },
                "Details": [ { "name": "License", "value": "Free" } ],
            },
            { "name": "No disk", "publisher": "Somebody" },
        ], }"#;
        list.replace("HASH", HASH)
    }

    #[test]
    fn reads_what_is_valid_in_a_list() {
        let (images, problems) = parse_gallery(list().as_bytes()).expect("list");
        assert_eq!(problems.len(), 1);
        let image = &images[0];
        assert_eq!(image.name, "A \"system\", ]");
        assert_eq!(image.description, "One. Two.");
        assert_eq!(image.disk.sha256, HASH.to_ascii_lowercase());
        assert_eq!(image.archive_entry.as_deref(), Some("a.vhdx"));
        assert_eq!(image.disk_space, 1000);
        assert_eq!(image.details, [("License".to_owned(), "Free".to_owned())]);
        assert!(!image.has_secure_boot && image.uses_hyperv_socket);
        assert!(image.boot_source.is_none() && image.picture.is_none());
    }

    #[test]
    fn reads_a_list_in_utf_16() {
        let units: Vec<u8> = list().encode_utf16().flat_map(u16::to_le_bytes).collect();
        let (images, _) = parse_gallery(&[vec![0xFF, 0xFE], units].concat()).expect("list");
        assert_eq!(images.len(), 1);
    }

    #[test]
    fn an_image_can_be_for_some_hosts_only() {
        let (images, _) = parse_gallery(list().as_bytes()).expect("list");
        let suits = |host: &str| images[0].suits(&parse_version(host).expect("version"));
        assert!(suits("10.0.26100") && suits("10.0.17000"));
        assert!(!suits("10.0.9000") && !suits("6.3.20000"));
    }

    #[test]
    fn a_hash_is_part_of_a_file_name_so_it_has_only_digits() {
        let file = |hash: &str| GalleryFile::from_json(&serde_json::json!({ "uri": "https://a/b", "hash": hash }));
        assert!(file(&format!("sha256:{HASH}")).is_ok());
        assert!(file(&format!("sha256:../{}", &HASH[3..])).is_err());
        assert!(file("sha256:12").is_err());
        assert!(file(HASH).is_err());
    }
}
