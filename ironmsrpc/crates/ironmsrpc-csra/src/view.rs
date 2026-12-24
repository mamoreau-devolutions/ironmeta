//! What a view asks for.

use core::fmt;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, ndr_struct};

use crate::constants::{column, request_disposition};
use crate::table::{Column, Value, ValueType};

/// How a value of the database compares with that of a [`Restriction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeekOperator {
    /// The only one for binary values.
    Equal,
    Less,
    LessOrEqual,
    GreaterOrEqual,
    Greater,
}

impl SeekOperator {
    const fn value(self) -> i32 {
        match self {
            Self::Equal => 0x1,
            Self::Less => 0x2,
            Self::LessOrEqual => 0x4,
            Self::GreaterOrEqual => 0x8,
            Self::Greater => 0x10,
        }
    }

    const fn from_value(value: i32) -> Option<Self> {
        Some(match value {
            0x1 => Self::Equal,
            0x2 => Self::Less,
            0x4 => Self::LessOrEqual,
            0x8 => Self::GreaterOrEqual,
            0x10 => Self::Greater,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SortOrder {
    #[default]
    None,
    Ascending,
    Descending,
}

ndr_struct! {
    /// `CERTVIEWRESTRICTION`.
    struct RawRestriction {
        column: u32,
        operator: i32,
        sort: i32,
        value: Option<Vec<u8>>,
        length: u32,
    }
}

/// A condition on the rows of a view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restriction {
    pub column: u32,
    pub operator: SeekOperator,
    pub sort: SortOrder,
    /// As in the database: see [`Value::to_bytes`].
    pub value: Vec<u8>,
}

/// Why a query cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueryError {
    /// The database has no column of this name.
    UnknownColumn(String),
    /// The value is not of the type of this column.
    WrongType(String),
    /// Only one condition can sort the rows.
    SortedTwice,
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownColumn(name) => write!(f, "the CA has no column called {name}"),
            Self::WrongType(name) => write!(f, "the value is not of the type of the column {name}"),
            Self::SortedTwice => write!(f, "only one condition can sort the rows"),
        }
    }
}

impl core::error::Error for QueryError {}

/// The columns of a table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Schema {
    pub columns: Vec<Column>,
}

impl Schema {
    /// The column of a name such as [`column::SERIAL_NUMBER`].
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))
    }

    fn find(&self, name: &str) -> Result<&Column, QueryError> {
        self.column(name)
            .ok_or_else(|| QueryError::UnknownColumn(name.to_owned()))
    }

    /// A query for the columns of these names.
    pub fn query<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<ViewQuery, QueryError> {
        let columns = names.into_iter().map(|name| Ok(self.find(name)?.index));
        Ok(ViewQuery {
            columns: columns.collect::<Result<_, _>>()?,
            restrictions: Vec::new(),
        })
    }

    /// Keeps the rows whose value in the column `name` compares like this.
    pub fn restrict(
        &self,
        query: ViewQuery,
        name: &str,
        operator: SeekOperator,
        value: impl Into<Value>,
    ) -> Result<ViewQuery, QueryError> {
        self.restrict_sorted(query, name, operator, value, SortOrder::None)
    }

    /// Like [`restrict`](Self::restrict), and sorts the rows by the same column. Without it, they come by their number.
    pub fn restrict_sorted(
        &self,
        mut query: ViewQuery,
        name: &str,
        operator: SeekOperator,
        value: impl Into<Value>,
        sort: SortOrder,
    ) -> Result<ViewQuery, QueryError> {
        let column = self.find(name)?;
        let value = value.into();
        if value.value_type() != column.value_type
            || (column.value_type == ValueType::Binary && operator != SeekOperator::Equal)
        {
            return Err(QueryError::WrongType(name.to_owned()));
        }
        let is_sorted = |restriction: &Restriction| restriction.sort != SortOrder::None;
        if sort != SortOrder::None && query.restrictions.iter().any(is_sorted) {
            return Err(QueryError::SortedTwice);
        }
        query.restrictions.push(Restriction {
            column: column.index,
            operator,
            sort,
            value: value.to_bytes(),
        });
        Ok(query)
    }

    /// Keeps the requests of a [`request_disposition`].
    pub fn with_disposition(&self, query: ViewQuery, disposition: u32) -> Result<ViewQuery, QueryError> {
        self.restrict(query, column::DISPOSITION, SeekOperator::Equal, disposition)
    }

    /// The requests that wait for an administrator.
    pub fn waiting<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<ViewQuery, QueryError> {
        self.with_disposition(self.query(names)?, request_disposition::WAITING)
    }

    pub fn issued<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<ViewQuery, QueryError> {
        self.with_disposition(self.query(names)?, request_disposition::ISSUED)
    }

    pub fn revoked<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<ViewQuery, QueryError> {
        self.with_disposition(self.query(names)?, request_disposition::REVOKED)
    }

    /// The requests that failed, and those that were denied.
    pub fn failed<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<ViewQuery, QueryError> {
        let query = self.query(names)?;
        self.restrict(
            query,
            column::DISPOSITION,
            SeekOperator::GreaterOrEqual,
            request_disposition::FAILED,
        )
    }
}

/// The columns and the conditions of a view. [`Schema`] makes one by the names of the columns.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViewQuery {
    pub columns: Vec<u32>,
    pub restrictions: Vec<Restriction>,
}

impl ViewQuery {
    /// The parameters of `OpenView` between the name of the CA and the rows to return.
    pub fn write(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let count = |length: usize| u32::try_from(length).unwrap_or(u32::MAX);
        let restrictions = self.restrictions.iter().map(|restriction| RawRestriction {
            column: restriction.column,
            operator: restriction.operator.value(),
            sort: match restriction.sort {
                SortOrder::None => 0,
                SortOrder::Ascending => 1,
                SortOrder::Descending => 2,
            },
            value: Some(restriction.value.clone()),
            length: count(restriction.value.len()),
        });
        let restrictions: Vec<_> = restrictions.collect();
        e.write_value(&count(restrictions.len()))?;
        e.write_value(&restrictions)?;
        e.write_value(&count(self.columns.len()))?;
        e.write_value(&self.columns)
    }

    pub fn read(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let bad = |field, reason: &str| DecodeError::invalid_field("CERTVIEWRESTRICTION", field, reason);
        let same = |count: u32, length: usize| {
            let same = usize::try_from(count) == Ok(length);
            same.then_some(())
                .ok_or_else(|| bad("count", "another length than the array"))
        };
        let count = d.read_value()?;
        let raw: Vec<RawRestriction> = d.read_value()?;
        same(count, raw.len())?;
        let restrictions = raw.into_iter().map(|raw| {
            let value = raw.value.unwrap_or_default();
            same(raw.length, value.len())?;
            Ok(Restriction {
                column: raw.column,
                operator: SeekOperator::from_value(raw.operator).ok_or_else(|| bad("SeekOperator", "not known"))?,
                sort: match raw.sort {
                    0 => SortOrder::None,
                    1 => SortOrder::Ascending,
                    2 => SortOrder::Descending,
                    _ => return Err(bad("SortOrder", "not known")),
                },
                value,
            })
        });
        let restrictions = restrictions.collect::<DecodeResult<_>>()?;
        let count = d.read_value()?;
        let columns: Vec<u32> = d.read_value()?;
        same(count, columns.len())?;
        Ok(Self { columns, restrictions })
    }
}
