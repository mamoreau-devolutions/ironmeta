use crate::{Error, MAX_FILE, Result, text};

const WHAT: &str = "registry.pol";
const SIGNATURE: &[u8] = b"PReg";
const VERSION: u32 = 1;

const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_DWORD_BIG_ENDIAN: u32 = 5;
const REG_MULTI_SZ: u32 = 7;
const REG_QWORD: u32 = 11;

/// `registry.pol`: what a policy does to the registry of a computer or a user, in this order (MS-GPREG).
///
/// Every entry is kept as it was read, also when its type or its special name is not known.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistryPolicy {
    pub entries: Vec<RegistryEntry>,
}

/// One instruction, as it is in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    /// The key, without its root: `HKLM` for a computer and `HKCU` for a user.
    pub key: String,
    /// The name of the value, or a special name that starts with `**`.
    pub name: String,
    /// The type of the value, such as 4 for `REG_DWORD`.
    pub kind: u32,
    pub data: Vec<u8>,
}

/// The data of a value, by its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryValue {
    String(String),
    ExpandString(String),
    Binary(Vec<u8>),
    DWord(u32),
    DWordBigEndian(u32),
    MultiString(Vec<String>),
    QWord(u64),
    /// Another type, or data that its type cannot have.
    Other {
        kind: u32,
        data: Vec<u8>,
    },
}

/// What an entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction {
    /// Makes the key, and nothing in it.
    CreateKey,
    Set(RegistryValue),
    /// `**soft.`: sets this value unless it exists.
    SetIfAbsent(String, RegistryValue),
    /// `**del.`
    DeleteValue(String),
    /// `**DeleteValues`
    DeleteValues(Vec<String>),
    /// `**delvals.`: deletes all values of the key.
    DeleteAllValues,
    /// `**DeleteKeys`: deletes these keys right below the key.
    DeleteKeys(Vec<String>),
    /// `**SecureKey`: whether only administrators and the system may change the key.
    SecureKey(bool),
    /// Another special name, or one with the wrong type. Nobody can tell what a computer does with it.
    Unknown,
}

fn text_of(data: &[u8]) -> Option<String> {
    let text = text::utf16(WHAT, data).ok()?;
    match text.split_once('\0') {
        Some((text, "")) => Some(text.to_owned()),
        // What follows would not be seen.
        Some(_) => None,
        None => Some(text),
    }
}

fn texts_of(data: &[u8]) -> Option<Vec<String>> {
    let text = text::utf16(WHAT, data).ok()?;
    if text.is_empty() || text == "\0" {
        return Some(Vec::new());
    }
    let texts = text.strip_suffix("\0\0")?;
    if texts.is_empty() {
        return Some(Vec::new());
    }
    let texts: Vec<_> = texts.split('\0').map(str::to_owned).collect();
    (!texts.iter().any(String::is_empty)).then_some(texts)
}

fn with_nul(text: &str) -> Result<Vec<u8>> {
    if text.contains('\0') {
        return Err(Error::not_writable(WHAT, "a text with a NUL"));
    }
    Ok(text::to_utf16(text).chain([0, 0]).collect())
}

impl RegistryValue {
    pub fn decode(kind: u32, data: &[u8]) -> Self {
        let value = match kind {
            REG_SZ => text_of(data).map(Self::String),
            REG_EXPAND_SZ => text_of(data).map(Self::ExpandString),
            REG_BINARY => Some(Self::Binary(data.to_vec())),
            REG_DWORD => data.try_into().ok().map(u32::from_le_bytes).map(Self::DWord),
            REG_DWORD_BIG_ENDIAN => data.try_into().ok().map(u32::from_be_bytes).map(Self::DWordBigEndian),
            REG_MULTI_SZ => texts_of(data).map(Self::MultiString),
            REG_QWORD => data.try_into().ok().map(u64::from_le_bytes).map(Self::QWord),
            _ => None,
        };
        value.unwrap_or_else(|| Self::Other {
            kind,
            data: data.to_vec(),
        })
    }

    /// The type and the data.
    pub fn encode(&self) -> Result<(u32, Vec<u8>)> {
        Ok(match self {
            Self::String(text) => (REG_SZ, with_nul(text)?),
            Self::ExpandString(text) => (REG_EXPAND_SZ, with_nul(text)?),
            Self::Binary(data) => (REG_BINARY, data.clone()),
            Self::DWord(number) => (REG_DWORD, number.to_le_bytes().to_vec()),
            Self::DWordBigEndian(number) => (REG_DWORD_BIG_ENDIAN, number.to_be_bytes().to_vec()),
            Self::MultiString(texts) => {
                let mut data = Vec::new();
                for text in texts {
                    if text.is_empty() {
                        return Err(Error::not_writable(WHAT, "an empty text in a list of texts"));
                    }
                    data.extend(with_nul(text)?);
                }
                if texts.is_empty() {
                    data.extend([0, 0]);
                }
                data.extend([0, 0]);
                (REG_MULTI_SZ, data)
            }
            Self::QWord(number) => (REG_QWORD, number.to_le_bytes().to_vec()),
            Self::Other { kind, data } => (*kind, data.clone()),
        })
    }
}

/// What follows a prefix, whatever the case of the prefix.
fn strip<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = name.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn list(text: &str) -> Vec<String> {
    text.split(';')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

impl RegistryEntry {
    fn new(key: &str, name: String, value: &RegistryValue) -> Result<Self> {
        let (kind, data) = value.encode()?;
        let entry = Self {
            key: key.to_owned(),
            name,
            kind,
            data,
        };
        entry.check()?;
        Ok(entry)
    }

    /// Sets a value. The name of the default value of a key is empty.
    pub fn set(key: &str, name: &str, value: &RegistryValue) -> Result<Self> {
        if name.starts_with("**") {
            return Err(Error::not_writable(
                WHAT,
                format!("{name:?} is not the name of a value"),
            ));
        }
        Self::new(key, name.to_owned(), value)
    }

    /// Deletes a value.
    pub fn delete_value(key: &str, name: &str) -> Result<Self> {
        Self::new(key, format!("**del.{name}"), &RegistryValue::String(" ".to_owned()))
    }

    /// Deletes all values of a key.
    pub fn delete_all_values(key: &str) -> Result<Self> {
        Self::new(key, "**delvals.".to_owned(), &RegistryValue::String(" ".to_owned()))
    }

    /// Deletes keys right below a key.
    pub fn delete_keys(key: &str, names: &[&str]) -> Result<Self> {
        if names.iter().any(|name| name.is_empty() || name.contains([';', '\\'])) {
            return Err(Error::not_writable(WHAT, format!("the names of keys {names:?}")));
        }
        Self::new(key, "**DeleteKeys".to_owned(), &RegistryValue::String(names.join(";")))
    }

    pub fn value(&self) -> RegistryValue {
        RegistryValue::decode(self.kind, &self.data)
    }

    pub fn instruction(&self) -> Instruction {
        let name = self.name.as_str();
        if !name.starts_with("**") {
            return if name.is_empty() && self.kind == REG_NONE && self.data.is_empty() {
                Instruction::CreateKey
            } else {
                Instruction::Set(self.value())
            };
        }
        if let Some(name) = strip(name, "**soft.") {
            return Instruction::SetIfAbsent(name.to_owned(), self.value());
        }
        match self.value() {
            RegistryValue::String(text) => {
                if name.eq_ignore_ascii_case("**DeleteValues") {
                    Instruction::DeleteValues(list(&text))
                } else if name.eq_ignore_ascii_case("**DeleteKeys") {
                    Instruction::DeleteKeys(list(&text))
                } else if name.eq_ignore_ascii_case("**delvals.") || name.eq_ignore_ascii_case("**delvals") {
                    Instruction::DeleteAllValues
                } else if let Some(name) = strip(name, "**del.") {
                    Instruction::DeleteValue(name.to_owned())
                } else {
                    Instruction::Unknown
                }
            }
            RegistryValue::DWord(number) if name.eq_ignore_ascii_case("**SecureKey") => {
                Instruction::SecureKey(number == 1)
            }
            _ => Instruction::Unknown,
        }
    }

    /// The one value that the entry is about.
    fn target(&self) -> Option<String> {
        match self.instruction() {
            Instruction::Set(_) => Some(self.name.clone()),
            Instruction::SetIfAbsent(name, _) | Instruction::DeleteValue(name) => Some(name),
            _ => None,
        }
    }

    fn check(&self) -> Result<()> {
        if self.key.is_empty() || self.key.contains('\0') || self.name.contains('\0') {
            return Err(Error::not_writable(WHAT, "a key without a name, or a name with a NUL"));
        }
        if self.key.starts_with('\\') || self.key.ends_with('\\') || self.key.contains("\\\\") {
            return Err(Error::not_writable(WHAT, format!("the key {:?}", self.key)));
        }
        if self.name.encode_utf16().count() > 259 {
            return Err(Error::not_writable(WHAT, "a name of more than 259 characters"));
        }
        Ok(())
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| Error::malformed(WHAT, "it ends in an entry"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        if self.take(2)? == [c, 0] {
            Ok(())
        } else {
            Err(Error::malformed(
                WHAT,
                format!("no {:?} where it must be", char::from(c)),
            ))
        }
    }

    /// A text up to its NUL.
    fn text(&mut self) -> Result<String> {
        let (units, _) = self.0.as_chunks::<2>();
        let len = units
            .iter()
            .position(|unit| *unit == [0, 0])
            .ok_or_else(|| Error::malformed(WHAT, "a text without an end"))?;
        let text = text::utf16(WHAT, self.take(2 * len)?)?;
        self.take(2)?;
        Ok(text)
    }
}

impl RegistryPolicy {
    /// Reads the whole file. A computer skips a file without the signature, and so an error is all that there is to say.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FILE {
            return Err(Error::malformed(WHAT, format!("{} bytes", bytes.len())));
        }
        let mut reader = Reader(bytes);
        if reader.take(4)? != SIGNATURE {
            return Err(Error::malformed(WHAT, "it does not start with PReg"));
        }
        let version = reader.number()?;
        if version != VERSION {
            return Err(Error::malformed(WHAT, format!("version {version}")));
        }
        let mut entries = Vec::new();
        while !reader.0.is_empty() {
            reader.expect(b'[')?;
            let key = reader.text()?;
            reader.expect(b';')?;
            let name = reader.text()?;
            reader.expect(b';')?;
            let kind = reader.number()?;
            reader.expect(b';')?;
            let size = reader.number()?;
            reader.expect(b';')?;
            let size = usize::try_from(size).map_err(|e| Error::malformed(WHAT, e.to_string()))?;
            let data = reader.take(size)?.to_vec();
            reader.expect(b']')?;
            entries.push(RegistryEntry { key, name, kind, data });
        }
        Ok(Self { entries })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend(VERSION.to_le_bytes());
        for entry in &self.entries {
            if entry.key.contains('\0') || entry.name.contains('\0') {
                return Err(Error::not_writable(WHAT, "a name with a NUL"));
            }
            let size = u32::try_from(entry.data.len()).map_err(|e| Error::not_writable(WHAT, e.to_string()))?;
            bytes.extend([b'[', 0]);
            for name in [&entry.key, &entry.name] {
                bytes.extend(text::to_utf16(name));
                bytes.extend([0, 0, b';', 0]);
            }
            bytes.extend(entry.kind.to_le_bytes());
            bytes.extend([b';', 0]);
            bytes.extend(size.to_le_bytes());
            bytes.extend([b';', 0]);
            bytes.extend(&entry.data);
            bytes.extend([b']', 0]);
        }
        Ok(bytes)
    }

    /// The entries for one value: those that set or delete it by its name. The last one counts.
    pub fn find(&self, key: &str, name: &str) -> impl Iterator<Item = &RegistryEntry> {
        self.entries.iter().filter(move |entry| is_for(entry, key, name))
    }

    /// Puts an entry at the end, where nothing undoes it, in the place of those for the same value.
    pub fn put(&mut self, entry: RegistryEntry) {
        if let Some(name) = entry.target() {
            self.remove(&entry.key, &name);
        } else {
            self.entries.retain(|old| *old != entry);
        }
        self.entries.push(entry);
    }

    /// Takes out the entries for one value, so that the policy says nothing about it: "not configured". Gives how many.
    pub fn remove(&mut self, key: &str, name: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|entry| !is_for(entry, key, name));
        before - self.entries.len()
    }
}

fn is_for(entry: &RegistryEntry, key: &str, name: &str) -> bool {
    same(&entry.key, key) && entry.target().is_some_and(|target| same(&target, name))
}

/// The registry does not care about case.
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}
