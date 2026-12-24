use crate::{Encoding, Error, Result, text};

/// A file with sections and lines, such as `gpt.ini`, `scripts.ini` and `GptTmpl.inf`.
///
/// It keeps every line, also those that are not understood: a file that is read and written is the same to the byte, and a
/// change touches only its own line. As Windows does, it takes the first of two sections, or of two keys, with the same
/// name, whatever their case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IniFile {
    encoding: Encoding,
    lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    text: String,
    /// `"\r\n"`, `"\n"`, `"\r"`, or nothing at the end of the file.
    ending: &'static str,
}

/// A line of a section that is neither empty nor a comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IniItem<'a> {
    /// `key = value`, without the spaces around them. Quotes are part of the value.
    Pair(&'a str, &'a str),
    /// A line without `=`.
    Line(&'a str),
}

const CRLF: &str = "\r\n";
const WHAT: &str = "INI file";

/// The name of the section that starts in this line.
fn section_name(line: &str) -> Option<&str> {
    let (name, _) = line.trim().strip_prefix('[')?.split_once(']')?;
    Some(name.trim())
}

/// Where the `=` between key and value is. One in a name in quotes, as the names of files and registry keys are, is not it.
fn separator(line: &str) -> Option<usize> {
    let start = line.len() - line.trim_start().len();
    let name = match line.get(start + 1..) {
        Some(rest) if line.get(start..)?.starts_with('"') => start + 1 + rest.find('"')?,
        _ => 0,
    };
    Some(name + line.get(name..)?.find('=')?)
}

fn item(line: &str) -> Option<IniItem<'_>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return None;
    }
    Some(match separator(trimmed).and_then(|at| trimmed.split_at_checked(at)) {
        Some((key, value)) => IniItem::Pair(key.trim_end(), value.strip_prefix('=').unwrap_or(value).trim_start()),
        None => IniItem::Line(trimmed),
    })
}

impl IniFile {
    pub fn new(encoding: Encoding) -> Self {
        Self {
            encoding,
            lines: Vec::new(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (encoding, text) = text::decode(WHAT, bytes)?;
        let mut lines = Vec::new();
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
            let (line, after) = rest.split_at(end);
            let ending = [CRLF, "\n", "\r"]
                .into_iter()
                .find(|ending| after.starts_with(ending))
                .unwrap_or("");
            lines.push(Line {
                text: line.to_owned(),
                ending,
            });
            rest = after.strip_prefix(ending).unwrap_or("");
        }
        Ok(Self { encoding, lines })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.encoding.mark().to_vec();
        for line in &self.lines {
            self.encoding.write(&line.text, &mut bytes);
            self.encoding.write(line.ending, &mut bytes);
        }
        bytes
    }

    pub const fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// The names of the sections, in the order of the file.
    pub fn sections(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().filter_map(|line| section_name(&line.text))
    }

    /// The first line after the header of a section, and the line after its last one.
    fn range(&self, section: &str) -> Option<(usize, usize)> {
        let is_header = |line: &Line| section_name(&line.text).is_some_and(|name| name.eq_ignore_ascii_case(section));
        let start = self.lines.iter().position(is_header)? + 1;
        let len = self
            .lines
            .iter()
            .skip(start)
            .position(|line| section_name(&line.text).is_some());
        Some((start, len.map_or(self.lines.len(), |len| start + len)))
    }

    pub fn has_section(&self, section: &str) -> bool {
        self.range(section).is_some()
    }

    /// What is in a section, without comments and empty lines.
    pub fn items(&self, section: &str) -> impl Iterator<Item = IniItem<'_>> {
        let (start, end) = self.range(section).unwrap_or_default();
        self.lines
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .filter_map(|line| item(&line.text))
    }

    /// The value of a key.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.items(section).find_map(|item| match item {
            IniItem::Pair(name, value) if name.eq_ignore_ascii_case(key) => Some(value),
            _ => None,
        })
    }

    /// Writes the value of a key: in its line, or in a new one at the end of the section, which is made when there is none.
    pub fn set(&mut self, section: &str, key: &str, value: &str) -> Result<()> {
        let line = format!("{key}={value}");
        if key.is_empty() || item(&line) != Some(IniItem::Pair(key, value)) || section_name(&line).is_some() {
            return Err(Error::not_writable(WHAT, format!("the key {key:?} with this value")));
        }
        self.check(section, &line)?;
        let (start, end) = self.range(section).unwrap_or_default();
        let mut style = "=";
        for line in self.lines.get_mut(start..end).unwrap_or_default() {
            let Some(IniItem::Pair(name, old)) = item(&line.text) else {
                continue;
            };
            let head = line.text.trim_end().len() - old.len();
            if name.eq_ignore_ascii_case(key) {
                line.text.truncate(head);
                line.text.push_str(value);
                return Ok(());
            }
            if line.text.get(..head).is_some_and(|head| head.ends_with(" = ")) {
                style = " = ";
            }
        }
        self.append(section, format!("{key}{style}{value}"));
        Ok(())
    }

    /// Adds a line at the end of a section, which is made when there is none.
    pub fn add_line(&mut self, section: &str, line: &str) -> Result<()> {
        if item(line).is_none() || section_name(line).is_some() || line.trim() != line {
            return Err(Error::not_writable(WHAT, format!("the line {line:?}")));
        }
        self.check(section, line)?;
        self.append(section, line.to_owned());
        Ok(())
    }

    /// Takes out what `filter` finds in a section, and says how much that was.
    pub fn remove(&mut self, section: &str, mut filter: impl FnMut(IniItem<'_>) -> bool) -> usize {
        let (start, end) = self.range(section).unwrap_or_default();
        let before = self.lines.len();
        let mut index = 0;
        self.lines.retain(|line| {
            let is_here = (start..end).contains(&index);
            index += 1;
            !(is_here && item(&line.text).is_some_and(&mut filter))
        });
        before - self.lines.len()
    }

    /// Writes each line of a section that is neither empty nor a comment in another way. `map` gets the name of the section.
    pub(crate) fn map_lines(&mut self, mut map: impl FnMut(&str, &str) -> String) -> Result<()> {
        let mut section = String::new();
        let mut lines = self.lines.clone();
        for line in &mut lines {
            if let Some(name) = section_name(&line.text) {
                name.clone_into(&mut section);
            } else if item(&line.text).is_some() {
                let new = map(&section, &line.text);
                if new != line.text {
                    self.check(&section, &new)?;
                    line.text = new;
                }
            }
        }
        self.lines = lines;
        Ok(())
    }

    /// Takes a key out of a section.
    pub fn remove_key(&mut self, section: &str, key: &str) -> bool {
        self.remove(
            section,
            |item| matches!(item, IniItem::Pair(name, _) if name.eq_ignore_ascii_case(key)),
        ) > 0
    }

    /// Whether the section and the line are read back as they are.
    fn check(&self, section: &str, line: &str) -> Result<()> {
        if section_name(&format!("[{section}]")) != Some(section) || section.is_empty() {
            return Err(Error::not_writable(WHAT, format!("a section named {section:?}")));
        }
        for text in [section, line] {
            if text.contains(['\r', '\n', '\0']) {
                return Err(Error::not_writable(WHAT, "a line break or a NUL"));
            }
            if self.encoding == Encoding::Ansi && !text.is_ascii() {
                return Err(Error::not_writable(
                    WHAT,
                    "a character that is not ASCII, in a file whose code page is not known",
                ));
            }
        }
        Ok(())
    }

    fn append(&mut self, section: &str, text: String) {
        let at = match self.range(section) {
            Some((start, end)) => {
                // Before the empty lines that end the section.
                let lines = self.lines.get(start..end).unwrap_or_default();
                let used = lines.iter().rposition(|line| !line.text.trim().is_empty());
                start + used.map_or(0, |last| last + 1)
            }
            None => {
                self.insert(self.lines.len(), format!("[{section}]"));
                self.lines.len()
            }
        };
        self.insert(at, text);
    }

    fn insert(&mut self, at: usize, text: String) {
        if let Some(before) = at.checked_sub(1).and_then(|before| self.lines.get_mut(before))
            && before.ending.is_empty()
        {
            before.ending = CRLF;
        }
        self.lines.insert(at, Line { text, ending: CRLF });
    }
}
