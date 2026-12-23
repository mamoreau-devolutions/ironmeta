//! Bulk insert (`INSERT BULK` followed by a bulk load data stream, [MS-TDS] 2.2.6.1).
//!
//! [MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

use ironsql_connector::bulk::{BulkOptions, BulkPlan};
use ironsql_connector::column_encryption::ColumnEncryption;
use ironsql_core::WriteBuf;
use ironsql_pdu::bulk::{BulkColumn, encode_bulk_done, encode_bulk_metadata, encode_bulk_row};
use ironsql_pdu::packet::{HEADER_SIZE, PacketStatus, PacketType};
use ironsql_pdu::types::SqlValue;

use crate::client::Client;
use crate::{Error, Result};

/// A bulk insert in progress, from [`Client::bulk_insert`]. Dropped before [`BulkInsert::finalize`], it is abandoned
/// by the next request: nothing is inserted.
#[derive(Debug)]
pub struct BulkInsert<'a> {
    client: &'a mut Client,
    columns: Vec<BulkColumn>,
    pending: Vec<u8>,
    rows: u64,
}

fn key_stores(client: &Client) -> Result<&ColumnEncryption> {
    client
        .config()
        .column_encryption
        .as_ref()
        .ok_or_else(|| Error::Usage(String::from("the configuration has no column encryption")))
}

impl Client {
    /// Starts a bulk insert into `table` (a possibly qualified and bracketed name).
    ///
    /// Rows hold one value per insertable column, in table order: identity, computed and `rowversion` columns are
    /// skipped.
    pub async fn bulk_insert(&mut self, table: &str) -> Result<BulkInsert<'_>> {
        self.bulk_insert_with(table, &BulkOptions::default()).await
    }

    /// Starts a bulk insert into `table` with options: chosen columns, kept identity values, table hints.
    pub async fn bulk_insert_with(&mut self, table: &str, options: &BulkOptions) -> Result<BulkInsert<'_>> {
        let results = self.simple_query(&format!("SELECT TOP 0 * FROM {table}")).await?;
        // Not the columns of the results, which hide how they are encrypted.
        let metadata = self
            .decoder
            .columns()
            .filter(|_| !results.result_sets.is_empty())
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("no column metadata for {table}")))?;
        let BulkPlan { columns, statement } = BulkPlan::new(table, &metadata, options).map_err(Error::Usage)?;
        // A key that cannot be had is an error of the caller, before the server waits for rows.
        if columns.iter().any(|column| column.crypto.is_some()) {
            key_stores(self)?.prepare_bulk(&columns)?;
        }
        self.simple_query(&statement).await?;
        // The server now takes nothing but the data (error 4022), even if none is sent before the insert is dropped.
        self.writing = Some(PacketType::BulkLoad);

        let mut buf = WriteBuf::new();
        encode_bulk_metadata(
            &mut buf,
            &columns,
            self.connection_info().column_encryption_version() > 0,
        )?;
        Ok(BulkInsert {
            client: self,
            columns,
            pending: buf.into_inner(),
            rows: 0,
        })
    }
}

impl BulkInsert<'_> {
    /// The destination columns, in the order row values are expected. Those of Always Encrypted take values of the
    /// `base_type` of their `crypto`, which are encrypted here.
    pub fn columns(&self) -> &[BulkColumn] {
        &self.columns
    }

    /// Queues a row; data is sent as packets fill up.
    pub async fn send(&mut self, row: &[SqlValue]) -> Result<()> {
        let mut buf = WriteBuf::new();
        if self.columns.iter().any(|column| column.crypto.is_some()) {
            let row = key_stores(self.client)?.encrypt_bulk_row(&self.columns, row)?;
            encode_bulk_row(&mut buf, &self.columns, &row)?;
        } else {
            encode_bulk_row(&mut buf, &self.columns, row)?;
        }
        self.pending.extend_from_slice(buf.as_slice());
        self.rows += 1;

        let chunk = self.client.io.packet_size - HEADER_SIZE;
        if self.pending.len() >= chunk * 4 {
            let full = (self.pending.len() / chunk) * chunk;
            self.client
                .io
                .send_part(PacketType::BulkLoad, &self.pending[..full], PacketStatus::empty())
                .await?;
            self.pending.drain(..full);
        }
        Ok(())
    }

    /// Sends the end of the data and returns the number of rows inserted.
    pub async fn finalize(mut self) -> Result<u64> {
        let mut buf = WriteBuf::new();
        encode_bulk_done(&mut buf, self.rows);
        self.pending.extend_from_slice(buf.as_slice());
        self.client.writing = None;
        self.client
            .io
            .send_part(PacketType::BulkLoad, &self.pending, PacketStatus::END_OF_MESSAGE)
            .await?;
        let results = self.client.response().into_results().await?;
        Ok(results.row_counts.last().copied().unwrap_or(self.rows))
    }
}
