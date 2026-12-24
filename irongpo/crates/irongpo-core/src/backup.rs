use crate::{
    Encoding, Error, GpoLink, GroupPolicyContainer, IniFile, IniItem, PolicyFile, PolicyFiles, Result, Versions,
};

const WHAT: &str = "backup";
const INDEX: &str = "backup.ini";
const FOLDER: &str = "Files\\";
const BASE64: &str = "base64:";

/// A link to the policy, for whoever restores it: links are not part of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupLink {
    /// The distinguished name of the site, domain or organizational unit.
    pub container: String,
    /// From 1, the strongest.
    pub order: usize,
    pub options: u32,
}

/// One policy, complete: its attributes, its files, and where it was linked.
///
/// In a folder it is `backup.ini`, which has the attributes, the links and the list of files, and below `Files` the files of
/// SYSVOL as they were. This is a format of our own, and not that of the Group Policy Management Console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// The distinguished name of the policy.
    pub dn: String,
    /// The DNS name of its domain.
    pub domain: String,
    /// The domain controller that both halves were read from.
    pub controller: String,
    /// In seconds since 1970.
    pub created: u64,
    /// The attributes, one item for each value.
    pub attributes: Vec<(String, Vec<u8>)>,
    pub links: Vec<BackupLink>,
    pub files: PolicyFiles,
}

impl Backup {
    /// The files of the backup, with their paths in its folder. Write them in this order, into a new folder: the last one is
    /// the index, without which a folder is no backup.
    pub fn to_files(&self) -> Result<Vec<PolicyFile>> {
        let mut index = IniFile::new(Encoding::Utf8);
        for (key, value) in [
            ("Format", "1"),
            ("DistinguishedName", &encode(self.dn.as_bytes())),
            ("Domain", &encode(self.domain.as_bytes())),
            ("Controller", &encode(self.controller.as_bytes())),
            ("Created", &self.created.to_string()),
        ] {
            index.set("Backup", key, value)?;
        }
        for (name, value) in &self.attributes {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b';' | b'.'))
            {
                return Err(Error::not_writable(WHAT, format!("the attribute {name:?}")));
            }
            index.add_line("Attributes", &format!("{name}={}", encode(value)))?;
        }
        for link in &self.links {
            let container = encode(link.container.as_bytes());
            index.add_line("Links", &format!("{},{}={container}", link.order, link.options))?;
        }
        for folder in self.files.folders() {
            index.add_line("Folders", &format!("Folder={}", encode(folder.as_bytes())))?;
        }
        let mut files = Vec::new();
        for file in self.files.files() {
            index.add_line(
                "Files",
                &format!("{}={}", file.data.len(), encode(file.path.as_bytes())),
            )?;
            files.push(PolicyFile {
                path: format!("{FOLDER}{}", file.path),
                data: file.data.clone(),
            });
        }
        files.push(PolicyFile {
            path: INDEX.to_owned(),
            data: index.to_bytes(),
        });
        Ok(files)
    }

    /// Reads what [`to_files`](Self::to_files) wrote. A file that is missing, new, or of another size is an error.
    pub fn from_files(files: Vec<PolicyFile>) -> Result<Self> {
        let error = |reason: &str| Error::malformed(WHAT, reason);
        let (index, files): (Vec<_>, Vec<_>) = files.into_iter().partition(|file| file.path == INDEX);
        let index = IniFile::parse(&index.first().ok_or_else(|| error("it has no index"))?.data)?;
        if index.get("Backup", "Format") != Some("1") {
            return Err(error("another format"));
        }
        let field = |key: &str| {
            let value = index
                .get("Backup", key)
                .ok_or_else(|| error("a line of the index is missing"))?;
            decode_text(value)
        };
        let pairs = |section| {
            index.items(section).map(|item| match item {
                IniItem::Pair(key, value) => Ok((key, value)),
                IniItem::Line(_) => Err(error("a line of the index that is not known")),
            })
        };

        let mut wanted = Vec::new();
        for pair in pairs("Files") {
            let (size, path) = pair?;
            let size: usize = size.parse().map_err(|_| error("a size that is not a number"))?;
            wanted.push((size, decode_text(path)?));
        }
        if wanted.len() != files.len() {
            return Err(error("it has more or fewer files than its index"));
        }
        let mut found: std::collections::HashMap<_, _> = files.into_iter().map(|file| (file.path, file.data)).collect();
        let files = wanted
            .into_iter()
            .map(|(size, path)| {
                let data = found
                    .remove(&format!("{FOLDER}{path}"))
                    .filter(|data| data.len() == size);
                let data = data.ok_or_else(|| Error::malformed(WHAT, format!("the file {path:?} has changed")))?;
                Ok(PolicyFile { path, data })
            })
            .collect::<Result<_>>()?;
        let folders = pairs("Folders")
            .map(|pair| decode_text(pair?.1))
            .collect::<Result<_>>()?;
        let links = pairs("Links")
            .map(|pair| {
                let (link, container) = pair?;
                let (order, options) = link.split_once(',').ok_or_else(|| error("a link"))?;
                Ok(BackupLink {
                    container: decode_text(container)?,
                    order: order.parse().map_err(|_| error("the order of a link"))?,
                    options: options.parse().map_err(|_| error("the options of a link"))?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            dn: field("DistinguishedName")?,
            domain: field("Domain")?,
            controller: field("Controller")?,
            created: field("Created")?.parse().map_err(|_| error("its time"))?,
            attributes: pairs("Attributes")
                .map(|pair| {
                    let (name, value) = pair?;
                    Ok((name.to_owned(), decode(value)?))
                })
                .collect::<Result<_>>()?,
            links,
            files: PolicyFiles::new(files, folders)?,
        })
    }

    /// The versions in the directory and in SYSVOL. `None` without a `gpt.ini`. When they are not the same, the domain
    /// controller had only one half of a change.
    pub fn versions(&self) -> Result<Option<Versions>> {
        let directory = self.container()?.version;
        let sysvol = self.files.gpt_ini()?.map(|ini| ini.version());
        Ok(sysvol.map(|sysvol| Versions { directory, sysvol }))
    }

    /// The object of the policy, from its attributes.
    pub fn container(&self) -> Result<GroupPolicyContainer> {
        let attributes = self
            .attributes
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()));
        GroupPolicyContainer::from_attributes(self.dn.as_str(), attributes)
    }
}

impl BackupLink {
    /// The link as the container `container` has it.
    pub fn new(container: impl Into<String>, order: usize, link: &GpoLink) -> Self {
        Self {
            container: container.into(),
            order,
            options: link.options,
        }
    }
}

/// Text that a line of the index can have as it is, or Base64.
fn encode(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text) if text.trim() == text && !text.contains(char::is_control) && !text.starts_with(BASE64) => {
            text.to_owned()
        }
        _ => format!("{BASE64}{}", to_base64(value)),
    }
}

fn decode(value: &str) -> Result<Vec<u8>> {
    match value.strip_prefix(BASE64) {
        Some(text) => from_base64(text).ok_or_else(|| Error::malformed(WHAT, "a value that is not Base64")),
        None => Ok(value.as_bytes().to_vec()),
    }
}

fn decode_text(value: &str) -> Result<String> {
    String::from_utf8(decode(value)?).map_err(|e| Error::malformed(WHAT, e.to_string()))
}

const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn to_base64(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let at = |index| chunk.get(index).copied().map_or(0, u32::from);
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for index in 0..4 {
            let digit = usize::try_from(bits >> (18 - 6 * index) & 63).unwrap_or_default();
            let has_digit = index <= chunk.len();
            let digit = DIGITS.get(digit).copied().map_or('=', char::from);
            text.push(if has_digit { digit } else { '=' });
        }
    }
    text
}

fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut bits = 0_u32;
    for (index, digit) in text.trim_end_matches('=').bytes().enumerate() {
        let value = DIGITS.iter().position(|known| *known == digit)?;
        bits = bits << 6 | u32::try_from(value).ok()?;
        if index % 4 != 0 {
            let [.., byte] = (bits >> (6 - 2 * (index % 4))).to_be_bytes();
            bytes.push(byte);
        }
    }
    // Only one form of a value: with its padding, and without bits that are lost.
    (to_base64(&bytes) == text).then_some(bytes)
}
