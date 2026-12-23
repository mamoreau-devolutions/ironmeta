//! Bulk insert (`INSERT BULK` followed by a bulk load data stream, [MS-TDS] 2.2.6.1).

use ironsql_connector::bulk::BulkPlan;
pub use ironsql_connector::bulk::{BulkOptions, SortOrder, quote_name};
use ironsql_connector::column_encryption::ColumnEncryption;
use ironsql_core::WriteBuf;
use ironsql_pdu::bulk::{BulkColumn, encode_bulk_done, encode_bulk_metadata, encode_bulk_row};
use ironsql_pdu::packet::{HEADER_SIZE, PacketType};
use ironsql_pdu::types::SqlValue;

use crate::client::Client;
use crate::stream::QueryItem;
use crate::{Error, Result};

/// A bulk insert in progress, created by [`Client::bulk_insert`]. Dropped before [`BulkInsert::finalize`], it is
/// abandoned by the next request (a packet with IGNORE, [MS-TDS] 2.2.1.6): the server inserts none of it, and the
/// connection goes on.
///
/// [MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
#[derive(Debug)]
pub struct BulkInsert<'a> {
    client: &'a mut Client,
    columns: Vec<BulkColumn>,
    pending: Vec<u8>,
    rows: u64,
}

fn key_stores(client: &Client) -> Result<&ColumnEncryption> {
    client
        .column_encryption()
        .ok_or_else(|| Error::Usage(String::from("the configuration has no column encryption")))
}

impl Client {
    /// Starts a bulk insert into `table` (a possibly qualified and bracketed name).
    ///
    /// Rows hold one value per insertable column, in table order: identity, computed and `rowversion` columns
    /// are skipped.
    pub async fn bulk_insert(&mut self, table: &str) -> Result<BulkInsert<'_>> {
        self.bulk_insert_with(table, &BulkOptions::default()).await
    }

    /// Starts a bulk insert into `table` with options: chosen columns, kept identity values, table hints.
    pub async fn bulk_insert_with(&mut self, table: &str, options: &BulkOptions) -> Result<BulkInsert<'_>> {
        // Fetch the destination columns.
        let mut stream = self.simple_query(&format!("SELECT TOP 0 * FROM {table}")).await?;
        let mut described = false;
        while let Some(item) = stream.try_next().await? {
            described |= matches!(item, QueryItem::Metadata(_));
        }
        // Not the columns of the stream, which hide how they are encrypted.
        let metadata = self
            .decoder
            .columns()
            .filter(|_| described)
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("no column metadata for {table}")))?;

        let BulkPlan { columns, statement } = BulkPlan::new(table, &metadata, options).map_err(Error::Usage)?;
        // A key that cannot be had is an error of the caller, before the server waits for rows.
        if columns.iter().any(|column| column.crypto.is_some()) {
            key_stores(self)?.prepare_bulk(&columns)?;
        }
        self.execute(&statement, &[]).await?;
        // The server now takes nothing but the data (error 4022), even if none is sent before the insert is dropped.
        self.unfinished = Some(PacketType::BulkLoad);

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

        let chunk = self.client.packet_size() - HEADER_SIZE;
        if self.pending.len() >= chunk * 4 {
            let full = (self.pending.len() / chunk) * chunk;
            self.client
                .send_partial(PacketType::BulkLoad, &self.pending[..full], false)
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
        self.client
            .send_partial(PacketType::BulkLoad, &self.pending, true)
            .await?;

        let mut stream = crate::stream::QueryStream::new(self.client);
        let mut inserted = None;
        while let Some(item) = stream.try_next().await? {
            if let QueryItem::Done(done) = item {
                inserted = done.rows.or(inserted);
            }
        }
        Ok(inserted.unwrap_or(self.rows))
    }
}
