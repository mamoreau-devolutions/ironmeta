//! Bulk insert (`INSERT BULK` followed by a bulk load data stream, [MS-TDS] 2.2.6.1), apart from I/O: the
//! columns chosen from the destination's metadata (`SELECT TOP 0 * FROM table`) and the `INSERT BULK` statement.
//! The rows are encoded with [`ironsql_pdu::bulk`].
//!
//! [MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

use ironsql_pdu::bulk::{BulkColumn, bulk_type_info};
use ironsql_pdu::token::{ColumnFlags, ColumnMetadata};

/// `timestamp`/`rowversion` user type.
const USER_TYPE_TIMESTAMP: u32 = 80;

/// Sort direction of an [`BulkOptions::order`] hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Ascending,
    Descending,
}

/// Options of a bulk insert.
#[derive(Debug, Clone, Default)]
pub struct BulkOptions {
    /// Destination columns, in the order row values are given. By default, every insertable column in table
    /// order: identity, computed and `rowversion` columns are left out.
    pub columns: Option<Vec<String>>,
    /// Send the values of identity columns instead of letting the server generate them. This only puts the identity
    /// columns in the `INSERT BULK` column list, which is how SQL Server keeps the values sent: `INSERT BULK` has
    /// no `KEEP_IDENTITY` hint (SQL Server 2022 refuses it, and `KEEPIDENTITY`, with error 102).
    pub keep_identity: bool,
    /// Keep NULLs instead of applying column defaults (`KEEP_NULLS`).
    pub keep_nulls: bool,
    /// Take a table lock for the duration of the load (`TABLOCK`).
    pub table_lock: bool,
    /// Check constraints (`CHECK_CONSTRAINTS`).
    pub check_constraints: bool,
    /// Run insert triggers (`FIRE_TRIGGERS`).
    pub fire_triggers: bool,
    /// The order the rows are sent in, matching the clustered index (`ORDER(...)`).
    pub order: Vec<(String, SortOrder)>,
    /// Hint of the number of rows (`ROWS_PER_BATCH`).
    pub rows_per_batch: Option<u32>,
    /// Hint of the data size in KiB (`KILOBYTES_PER_BATCH`).
    pub kilobytes_per_batch: Option<u32>,
}

impl BulkOptions {
    /// The `WITH (...)` clause of `INSERT BULK`, empty without hints.
    pub fn hints(&self) -> String {
        let mut hints = Vec::new();
        if self.keep_nulls {
            hints.push(String::from("KEEP_NULLS"));
        }
        if self.table_lock {
            hints.push(String::from("TABLOCK"));
        }
        if self.check_constraints {
            hints.push(String::from("CHECK_CONSTRAINTS"));
        }
        if self.fire_triggers {
            hints.push(String::from("FIRE_TRIGGERS"));
        }
        if let Some(rows) = self.rows_per_batch {
            hints.push(format!("ROWS_PER_BATCH = {rows}"));
        }
        if let Some(kib) = self.kilobytes_per_batch {
            hints.push(format!("KILOBYTES_PER_BATCH = {kib}"));
        }
        if !self.order.is_empty() {
            let order = self
                .order
                .iter()
                .map(|(column, order)| {
                    let direction = match order {
                        SortOrder::Ascending => "ASC",
                        SortOrder::Descending => "DESC",
                    };
                    format!("{} {direction}", quote_name(column))
                })
                .collect::<Vec<_>>()
                .join(", ");
            hints.push(format!("ORDER({order})"));
        }
        if hints.is_empty() {
            String::new()
        } else {
            format!(" WITH ({})", hints.join(", "))
        }
    }
}

/// What a bulk insert sends before its rows.
#[derive(Debug, Clone)]
pub struct BulkPlan {
    /// The destination columns, in the order row values are given.
    pub columns: Vec<BulkColumn>,
    /// The `INSERT BULK` statement, sent as a SQL batch.
    pub statement: String,
}

impl BulkPlan {
    /// Chooses the columns of `table` (its `metadata`) that `options` asks for. An error names a column that does
    /// not exist or cannot be inserted (computed, `rowversion`, identity without `keep_identity`).
    pub fn new(table: &str, metadata: &[ColumnMetadata], options: &BulkOptions) -> Result<Self, String> {
        let insertable = |c: &&ColumnMetadata| {
            !c.flags.contains(ColumnFlags::COMPUTED)
                && c.user_type != USER_TYPE_TIMESTAMP
                && (options.keep_identity || !c.flags.contains(ColumnFlags::IDENTITY))
        };
        let selected: Vec<&ColumnMetadata> = match &options.columns {
            None => metadata.iter().filter(insertable).collect(),
            Some(names) => names
                .iter()
                .map(|name| {
                    let column = metadata
                        .iter()
                        .find(|c| &c.name == name)
                        .or_else(|| metadata.iter().find(|c| c.name.eq_ignore_ascii_case(name)))
                        .ok_or_else(|| format!("{table} has no column {name}"))?;
                    if insertable(&column) {
                        Ok(column)
                    } else {
                        Err(format!("column {name} of {table} cannot be inserted"))
                    }
                })
                .collect::<Result<_, String>>()?,
        };
        if selected.is_empty() {
            return Err(format!("{table} has no insertable column"));
        }
        let columns = selected
            .iter()
            .map(|c| BulkColumn {
                name: c.name.clone(),
                type_info: bulk_type_info(&c.type_info),
                flags: c.flags,
            })
            .collect();
        let declarations = selected
            .iter()
            .map(|c| format!("{} {}", quote_name(&c.name), c.type_info.sql_type_name()))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            columns,
            statement: format!("INSERT BULK {table} ({declarations}){}", options.hints()),
        })
    }
}

/// Quotes an identifier with brackets.
pub fn quote_name(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}
