//! The tables that a CA sends in a `CERTTRANSBLOB`: numbers and offsets that a server chooses.
//!
//! Every offset is checked. Two of them can point to the same bytes, so what is copied out of a table is limited to a few
//! times its own length: a small answer does not become a large one.

use std::time::{Duration, SystemTime};

use ironmsrpc_core::{DecodeError, DecodeResult};
use ironmsrpc_icpr::CertTransBlob;

fn bad(structure: &'static str, reason: &'static str) -> DecodeError {
    DecodeError::invalid_field(structure, "pb", reason)
}

fn at(offset: u32) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

/// A table, and how much may still be copied out of it.
struct Reader<'a> {
    structure: &'static str,
    bytes: &'a [u8],
    budget: usize,
}

impl<'a> Reader<'a> {
    fn new(structure: &'static str, blob: &'a CertTransBlob) -> Self {
        let bytes = blob.0.as_deref().unwrap_or_default();
        Self {
            structure,
            bytes,
            budget: bytes.len().saturating_mul(4),
        }
    }

    /// The entries of a table at the start.
    fn entries<const SIZE: usize>(&self, count: u32) -> DecodeResult<&'a [[u8; SIZE]]> {
        let table = at(count).checked_mul(SIZE).and_then(|length| self.bytes.get(..length));
        let table = table.ok_or_else(|| bad(self.structure, "more entries than there are bytes"))?;
        Ok(table.as_chunks().0)
    }

    fn spend(&mut self, length: usize) -> DecodeResult<()> {
        let left = self.budget.checked_sub(length);
        self.budget = left.ok_or_else(|| bad(self.structure, "values that overlap"))?;
        Ok(())
    }

    fn slice(&mut self, offset: u32, length: u32) -> DecodeResult<&'a [u8]> {
        let slice = self.bytes.get(at(offset)..).and_then(|rest| rest.get(..at(length)));
        let slice = slice.ok_or_else(|| bad(self.structure, "a value outside of the table"))?;
        self.spend(slice.len())?;
        Ok(slice)
    }

    /// The text at `offset`, with its terminator.
    fn text(&mut self, offset: u32) -> DecodeResult<String> {
        let rest = self.bytes.get(at(offset)..);
        let rest = rest.ok_or_else(|| bad(self.structure, "a text outside of the table"))?;
        let length = rest.as_chunks::<2>().0.iter().position(|unit| *unit == [0, 0]);
        // Without a terminator, the search itself went through all of it.
        let length = length.ok_or_else(|| bad(self.structure, "a text without its end"))? * 2;
        self.spend(length + 2)?;
        Ok(utf16(rest.get(..length).unwrap_or_default()))
    }
}

/// The text up to a terminator, or to the end.
fn utf16(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit));
    char::decode_utf16(units.take_while(|unit| *unit != 0))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn fields<const SIZE: usize, const COUNT: usize>(entry: &[u8; SIZE]) -> [u32; COUNT] {
    let mut words = entry.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word));
    [(); COUNT].map(|()| words.next().unwrap_or_default())
}

/// A table under construction, with what its entries point to after them.
struct Writer {
    table: Vec<u8>,
    data: Vec<u8>,
    /// Where `data` will start.
    start: usize,
}

impl Writer {
    const fn new(start: usize) -> Self {
        Self {
            table: Vec::new(),
            data: Vec::new(),
            start,
        }
    }

    fn number(&mut self, value: u32) {
        self.table.extend(value.to_le_bytes());
    }

    fn length(value: usize) -> u32 {
        u32::try_from(value).unwrap_or(u32::MAX)
    }

    /// The offset of `bytes`, once they are in the table.
    fn add(&mut self, bytes: &[u8]) -> u32 {
        let offset = Self::length(self.start + self.data.len());
        self.data.extend(bytes);
        self.data.resize(self.data.len().next_multiple_of(4), 0);
        offset
    }

    fn text(&mut self, text: &str) {
        let offset = self.add(&text_bytes(text));
        self.number(offset);
    }

    fn finish(mut self) -> Vec<u8> {
        self.table.append(&mut self.data);
        self.table
    }
}

fn text_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// A `FILETIME`: units of 100 ns since 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FileTime(pub u64);

impl FileTime {
    /// 1970-01-01.
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    pub fn from_system_time(time: SystemTime) -> Self {
        let ticks = |duration: Duration| u64::try_from(duration.as_nanos() / 100).unwrap_or(u64::MAX);
        Self(match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => Self::UNIX_EPOCH.saturating_add(ticks(after)),
            Err(before) => Self::UNIX_EPOCH.saturating_sub(ticks(before.duration())),
        })
    }

    /// The time; `None` when it is not one that this system can hold.
    pub fn to_system_time(self) -> Option<SystemTime> {
        let difference = self.0.abs_diff(Self::UNIX_EPOCH);
        let nanos = u32::try_from(difference % 10_000_000).ok()? * 100;
        let difference = Duration::new(difference / 10_000_000, nanos);
        if self.0 < Self::UNIX_EPOCH {
            SystemTime::UNIX_EPOCH.checked_sub(difference)
        } else {
            SystemTime::UNIX_EPOCH.checked_add(difference)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    Integer,
    Date,
    Binary,
    Text,
    /// Its values are read as [`Value::Binary`].
    Other(u8),
}

impl ValueType {
    const fn from_value(value: u8) -> Self {
        match value {
            1 => Self::Integer,
            2 => Self::Date,
            3 => Self::Binary,
            4 => Self::Text,
            other => Self::Other(other),
        }
    }

    const fn value(self) -> u8 {
        match self {
            Self::Integer => 1,
            Self::Date => 2,
            Self::Binary => 3,
            Self::Text => 4,
            Self::Other(value) => value,
        }
    }
}

/// The bit of `Type` for a column with an index.
const INDEXED: u32 = 0x0001_0000;

/// A column of the database (`CERTTRANSDBCOLUMN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    /// Its number in a query.
    pub index: u32,
    pub value_type: ValueType,
    /// Whether the database finds its values without reading every row.
    pub indexed: bool,
    /// In bytes.
    pub max_length: u32,
    pub name: String,
    /// In the language of the server.
    pub display_name: String,
}

impl Column {
    pub fn read_all(count: u32, blob: &CertTransBlob) -> DecodeResult<Vec<Self>> {
        let mut reader = Reader::new("CERTTRANSDBCOLUMN", blob);
        let entries = reader.entries::<20>(count)?;
        let read = |entry| {
            let [kind, index, max_length, name, display_name] = fields(entry);
            Ok(Self {
                index,
                value_type: ValueType::from_value(kind.to_le_bytes()[0]),
                indexed: kind & INDEXED != 0,
                max_length,
                name: reader.text(name)?,
                display_name: reader.text(display_name)?,
            })
        };
        entries.iter().map(read).collect()
    }

    /// The answer that [`read_all`](Self::read_all) reads.
    pub fn write_all(columns: &[Self]) -> Vec<u8> {
        let mut writer = Writer::new(columns.len() * 20);
        for column in columns {
            let indexed = if column.indexed { INDEXED } else { 0 };
            writer.number(indexed | u32::from(column.value_type.value()));
            writer.number(column.index);
            writer.number(column.max_length);
            writer.text(&column.name);
            writer.text(&column.display_name);
        }
        writer.finish()
    }
}

/// Reads the answer of `GetViewDefaultColumnSet`.
pub fn read_column_ids(count: u32, blob: &CertTransBlob) -> DecodeResult<Vec<u32>> {
    let entries = Reader::new("GetViewDefaultColumnSet", blob).entries::<4>(count)?;
    Ok(entries.iter().map(|entry| u32::from_le_bytes(*entry)).collect())
}

pub fn write_column_ids(columns: &[u32]) -> Vec<u8> {
    columns.iter().copied().flat_map(u32::to_le_bytes).collect()
}

/// A value of the database.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    Integer(u32),
    Date(FileTime),
    Binary(Vec<u8>),
    Text(String),
}

impl From<u32> for Value {
    fn from(value: u32) -> Self {
        Self::Integer(value)
    }
}

impl From<SystemTime> for Value {
    fn from(value: SystemTime) -> Self {
        Self::Date(FileTime::from_system_time(value))
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl Value {
    pub const fn value_type(&self) -> ValueType {
        match self {
            Self::Integer(_) => ValueType::Integer,
            Self::Date(_) => ValueType::Date,
            Self::Binary(_) => ValueType::Binary,
            Self::Text(_) => ValueType::Text,
        }
    }

    /// Reads a value of a row or a restriction. `None` when it does not have the length of its type.
    pub fn from_bytes(value_type: ValueType, bytes: &[u8]) -> Option<Self> {
        Some(match value_type {
            ValueType::Integer => Self::Integer(u32::from_le_bytes(bytes.try_into().ok()?)),
            ValueType::Date => Self::Date(FileTime(u64::from_le_bytes(bytes.try_into().ok()?))),
            ValueType::Binary | ValueType::Other(_) => Self::Binary(bytes.to_vec()),
            ValueType::Text => Self::Text(utf16(bytes)),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Integer(value) => value.to_le_bytes().to_vec(),
            Self::Date(time) => time.0.to_le_bytes().to_vec(),
            Self::Binary(bytes) => bytes.clone(),
            Self::Text(text) => text_bytes(text),
        }
    }
}

/// A value of a row, with the number of its column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub column: u32,
    pub value_type: ValueType,
    /// `None` when the row has none.
    pub value: Option<Value>,
}

/// A row of a view (`CERTTRANSDBRESULTROW`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRow {
    /// The number of the request, or of the CRL.
    pub id: u32,
    /// In the order of the query.
    pub cells: Vec<Cell>,
}

/// Some rows of a view.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RowPage {
    pub rows: Vec<ResultRow>,
    /// How many rows the view has. A CA tells it with the last ones.
    pub total: Option<u32>,
}

const ROW: &str = "CERTTRANSDBRESULTROW";

impl RowPage {
    /// Reads the answer of `OpenView` or `EnumView`.
    pub fn read(count: u32, blob: &CertTransBlob) -> DecodeResult<Self> {
        const HEADER: usize = 12;
        const CELL: usize = 16;
        let mut reader = Reader::new(ROW, blob);
        let mut left = reader.bytes;
        let mut page = Self::default();
        for _ in 0..count {
            let header = left.first_chunk::<HEADER>().ok_or_else(|| bad(ROW, "too short"))?;
            let [id, cells, length] = fields(header);
            let (row, rest) = left
                .split_at_checked(at(length))
                .ok_or_else(|| bad(ROW, "a row longer than the table"))?;
            left = rest;
            // The offsets of the values are from the start of the row.
            reader.bytes = row;
            let end = at(cells)
                .checked_mul(CELL)
                .and_then(|length| length.checked_add(HEADER));
            let table = end.and_then(|end| row.get(HEADER..end));
            let table = table.ok_or_else(|| bad(ROW, "a row shorter than its columns"))?;
            let cells = table.as_chunks::<CELL>().0.iter().map(|cell| {
                let [kind, column, offset, length] = fields(cell);
                let value_type = ValueType::from_value(kind.to_le_bytes()[0]);
                let value = if length == 0 {
                    None
                } else {
                    let bytes = reader.slice(offset, length)?;
                    let value = Value::from_bytes(value_type, bytes);
                    Some(value.ok_or_else(|| bad(ROW, "a value of another length than its type"))?)
                };
                Ok(Cell {
                    column,
                    value_type,
                    value,
                })
            });
            page.rows.push(ResultRow {
                id,
                cells: cells.collect::<DecodeResult<_>>()?,
            });
        }
        // An entry that is not counted, after the last row of the view.
        if let Some(last) = left.first_chunk::<HEADER>() {
            let [total, inverse, _] = fields(last);
            page.total = (inverse == !total).then_some(total);
        }
        Ok(page)
    }

    /// The answer that [`read`](Self::read) reads.
    pub fn write(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for row in &self.rows {
            let mut writer = Writer::new(12 + row.cells.len() * 16);
            for cell in &row.cells {
                writer.number(u32::from(cell.value_type.value()));
                writer.number(cell.column);
                let value = cell.value.as_ref().map(Value::to_bytes).unwrap_or_default();
                let offset = if value.is_empty() { 0 } else { writer.add(&value) };
                writer.number(offset);
                writer.number(Writer::length(value.len()));
            }
            let row_bytes = writer.finish();
            for field in [
                row.id,
                Writer::length(row.cells.len()),
                Writer::length(row_bytes.len() + 12),
            ] {
                bytes.extend(field.to_le_bytes());
            }
            bytes.extend(row_bytes);
        }
        if let Some(total) = self.total {
            for field in [total, !total, 0] {
                bytes.extend(field.to_le_bytes());
            }
        }
        bytes
    }
}

/// An attribute of a request (`CERTTRANSDBATTRIBUTE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub value: String,
}

impl Attribute {
    pub fn read_all(count: u32, blob: &CertTransBlob) -> DecodeResult<Vec<Self>> {
        let mut reader = Reader::new("CERTTRANSDBATTRIBUTE", blob);
        let entries = reader.entries::<8>(count)?;
        let read = |entry| {
            let [name, value] = fields(entry);
            Ok(Self {
                name: reader.text(name)?,
                value: reader.text(value)?,
            })
        };
        entries.iter().map(read).collect()
    }

    /// The answer that [`read_all`](Self::read_all) reads.
    pub fn write_all(attributes: &[Self]) -> Vec<u8> {
        let mut writer = Writer::new(attributes.len() * 8);
        for attribute in attributes {
            writer.text(&attribute.name);
            writer.text(&attribute.value);
        }
        writer.finish()
    }
}

/// An extension of a certificate, or one that a request asks for (`CERTTRANSDBEXTENSION`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// The object identifier.
    pub oid: String,
    pub critical: bool,
    /// Whether the CA leaves it out of the certificate.
    pub disabled: bool,
    /// Where it comes from: the request, the policy of the CA, an administrator and others.
    pub origin: u16,
    /// In DER.
    pub value: Vec<u8>,
}

impl Extension {
    pub fn read_all(count: u32, blob: &CertTransBlob) -> DecodeResult<Vec<Self>> {
        let mut reader = Reader::new("CERTTRANSDBEXTENSION", blob);
        let entries = reader.entries::<16>(count)?;
        let read = |entry| {
            let [oid, flags, length, value] = fields(entry);
            let [_, _, origin0, origin1] = flags.to_le_bytes();
            Ok(Self {
                oid: reader.text(oid)?,
                critical: flags & 1 != 0,
                disabled: flags & 2 != 0,
                origin: u16::from_le_bytes([origin0, origin1]),
                value: reader.slice(value, length)?.to_vec(),
            })
        };
        entries.iter().map(read).collect()
    }

    /// The answer that [`read_all`](Self::read_all) reads.
    pub fn write_all(extensions: &[Self]) -> Vec<u8> {
        let mut writer = Writer::new(extensions.len() * 16);
        for extension in extensions {
            writer.text(&extension.oid);
            let flags = u32::from(extension.critical) | u32::from(extension.disabled) << 1;
            writer.number(flags | u32::from(extension.origin) << 16);
            writer.number(Writer::length(extension.value.len()));
            let offset = writer.add(&extension.value);
            writer.number(offset);
        }
        writer.finish()
    }
}
