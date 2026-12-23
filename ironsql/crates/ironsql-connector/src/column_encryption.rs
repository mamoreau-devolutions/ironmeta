//! Always Encrypted cryptography: column encryption keys (encrypted with a column master key held by a key store
//! provider) and the cell cipher, AEAD_AES_256_CBC_HMAC_SHA256, with the formats of SQL Server's drivers.
//!
//! - A column encryption key (CEK) reaches the client encrypted: `0x01 || key path length (u16) || ciphertext
//!   length (u16) || key path (UTF-16LE) || RSA-OAEP-SHA1 ciphertext || signature`, the signature being RSA
//!   PKCS#1 v1.5 with SHA-256 over everything before it. [`KeyStoreProvider`]s decrypt it;
//!   [`RsaKeyStoreProvider`] holds RSA private keys by key path.
//! - A cell is `0x01 || HMAC-SHA256 tag || IV || AES-256-CBC ciphertext`, with keys derived from the CEK, the IV
//!   derived from the plaintext for deterministic encryption.
//! - Plaintexts are normalized ([`ironsql_pdu::encryption::normalize`]) before encryption.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use ironsql_pdu::bulk::BulkColumn;
use ironsql_pdu::encryption::{
    AEAD_AES_256_CBC_HMAC_SHA256, CryptoMetadata, EncryptionKeyInfo, EncryptionKeyValue, EncryptionType,
    NORMALIZATION_VERSION, ParamCipherInfo, denormalize, normalize,
};
use ironsql_pdu::rpc::{ParamStatus, ParamValue, RpcCall, RpcParam, RpcProc};
use ironsql_pdu::token::{ColumnMetadata, ReturnValue};
use ironsql_pdu::types::{SqlValue, TypeInfo};
use picky::hash::HashAlgorithm;
use picky::key::{PrivateKey, PublicKey};
use picky::signature::SignatureAlgorithm;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// The key store provider of keys in a Windows certificate store, whose name SQL Server records.
pub const CERTIFICATE_STORE: &str = "MSSQL_CERTIFICATE_STORE";
/// The only CEK encryption algorithm of the standard key store providers.
pub const RSA_OAEP: &str = "RSA_OAEP";

const VERSION: u8 = 0x01;
const ENCRYPTION_LABEL: &str = "Microsoft SQL Server cell encryption key with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256";
const MAC_LABEL: &str =
    "Microsoft SQL Server cell MAC key with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256";
const IV_LABEL: &str =
    "Microsoft SQL Server cell IV key with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256";
const BLOCK: usize = 16;
const TAG: usize = 32;

/// An Always Encrypted failure: a key that cannot be found or decrypted, or a value that does not authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnEncryptionError(pub String);

impl ColumnEncryptionError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ColumnEncryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Always Encrypted: {}", self.0)
    }
}

impl std::error::Error for ColumnEncryptionError {}

type Result<T> = core::result::Result<T, ColumnEncryptionError>;

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The keys of the cell cipher, derived from a 32-byte column encryption key.
#[derive(Clone)]
pub struct CellKey {
    encryption: [u8; 32],
    mac: [u8; 32],
    iv: [u8; 32],
}

impl fmt::Debug for CellKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CellKey(..)")
    }
}

impl CellKey {
    pub fn new(column_encryption_key: &[u8]) -> Result<Self> {
        if column_encryption_key.len() != 32 {
            return Err(ColumnEncryptionError::new(format!(
                "a column encryption key has 32 bytes, not {}",
                column_encryption_key.len()
            )));
        }
        Ok(Self {
            encryption: hmac(column_encryption_key, &[&utf16(ENCRYPTION_LABEL)]),
            mac: hmac(column_encryption_key, &[&utf16(MAC_LABEL)]),
            iv: hmac(column_encryption_key, &[&utf16(IV_LABEL)]),
        })
    }

    fn tag(&self, iv: &[u8], ciphertext: &[u8]) -> [u8; 32] {
        hmac(&self.mac, &[&[VERSION], iv, ciphertext, &[1]])
    }

    /// Encrypts a normalized plaintext.
    pub fn encrypt(&self, plaintext: &[u8], encryption_type: EncryptionType) -> Result<Vec<u8>> {
        let mut iv = [0u8; BLOCK];
        match encryption_type {
            EncryptionType::Deterministic => iv.copy_from_slice(&hmac(&self.iv, &[plaintext])[..BLOCK]),
            EncryptionType::Randomized => getrandom::fill(&mut iv)
                .map_err(|e| ColumnEncryptionError::new(format!("no random numbers for an IV: {e}")))?,
            EncryptionType::Other(other) => {
                return Err(ColumnEncryptionError::new(format!("unknown encryption type {other}")));
            }
        }
        let ciphertext =
            cbc::Encryptor::<Aes256>::new(&self.encryption.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext);
        let tag = self.tag(&iv, &ciphertext);
        let mut out = Vec::with_capacity(1 + TAG + BLOCK + ciphertext.len());
        out.push(VERSION);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Authenticates and decrypts a cell, returning the normalized plaintext.
    pub fn decrypt(&self, cell: &[u8]) -> Result<Vec<u8>> {
        if cell.len() < 1 + TAG + BLOCK + BLOCK || !(cell.len() - 1 - TAG - BLOCK).is_multiple_of(BLOCK) {
            return Err(ColumnEncryptionError::new("the encrypted value is truncated"));
        }
        if cell[0] != VERSION {
            return Err(ColumnEncryptionError::new(format!("unknown cell version {}", cell[0])));
        }
        let (tag, rest) = cell[1..].split_at(TAG);
        let (iv, ciphertext) = rest.split_at(BLOCK);
        let mut mac = HmacSha256::new_from_slice(&self.mac).expect("HMAC takes keys of any length");
        mac.update(&[VERSION]);
        mac.update(iv);
        mac.update(ciphertext);
        mac.update(&[1]);
        mac.verify_slice(tag)
            .map_err(|_| ColumnEncryptionError::new("the encrypted value does not authenticate (wrong key?)"))?;
        let iv: [u8; BLOCK] = iv.try_into().expect("16 bytes");
        cbc::Decryptor::<Aes256>::new(&self.encryption.into(), &iv.into())
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .map_err(|_| ColumnEncryptionError::new("bad padding in an authenticated value"))
    }
}

/// Decrypts column encryption keys with the column master keys of one key store.
pub trait KeyStoreProvider: Send + Sync {
    /// The key store's name, as SQL Server records it (`MSSQL_CERTIFICATE_STORE`, `AZURE_KEY_VAULT`, ...).
    fn name(&self) -> &str;

    /// The plaintext of `encrypted_key`, encrypted with the master key at `key_path` using `algorithm`.
    fn decrypt_column_encryption_key(&self, key_path: &str, algorithm: &str, encrypted_key: &[u8]) -> Result<Vec<u8>>;
}

/// The signed envelope of an encrypted CEK, split.
struct Envelope<'a> {
    signed: &'a [u8],
    ciphertext: &'a [u8],
    signature: &'a [u8],
}

fn envelope(encrypted_key: &[u8]) -> Result<Envelope<'_>> {
    let truncated = || ColumnEncryptionError::new("the encrypted column encryption key is truncated");
    let header = encrypted_key.get(..5).ok_or_else(truncated)?;
    if header[0] != VERSION {
        return Err(ColumnEncryptionError::new(format!(
            "unknown encrypted key version {}",
            header[0]
        )));
    }
    let path_len = usize::from(u16::from_le_bytes([header[1], header[2]]));
    let cipher_len = usize::from(u16::from_le_bytes([header[3], header[4]]));
    let signed_len = 5 + path_len + cipher_len;
    let signed = encrypted_key.get(..signed_len).ok_or_else(truncated)?;
    Ok(Envelope {
        signed,
        ciphertext: &signed[5 + path_len..],
        signature: &encrypted_key[signed_len..],
    })
}

fn rsa_private(key: &PrivateKey) -> Result<rsa::PrivateKey> {
    rsa::PrivateKey::try_from(key).map_err(|e| ColumnEncryptionError::new(format!("not an RSA key: {e}")))
}

fn check_algorithm(algorithm: &str) -> Result<()> {
    if algorithm.eq_ignore_ascii_case(RSA_OAEP) {
        Ok(())
    } else {
        Err(ColumnEncryptionError::new(format!(
            "column encryption keys encrypted with {algorithm} are not supported (only {RSA_OAEP})"
        )))
    }
}

/// Encrypts a column encryption key with an RSA column master key, signed, as `CREATE COLUMN ENCRYPTION KEY ...
/// ENCRYPTED_VALUE` takes it. `key_path` is the master key's path (`CurrentUser/My/<thumbprint>` for the
/// certificate store).
pub fn encrypt_column_encryption_key(key_path: &str, cek: &[u8], master_key: &PrivateKey) -> Result<Vec<u8>> {
    let rsa_key = rsa_private(master_key)?;
    let public = rsa_key.to_public_key();
    let mut rng = getrandom::SysRng;
    let ciphertext = public
        .encrypt(&mut rng, rsa::Oaep::<sha1::Sha1>::new(), cek)
        .map_err(|e| ColumnEncryptionError::new(format!("RSA-OAEP: {e}")))?;
    let path = utf16(key_path);
    let mut out = vec![VERSION];
    out.extend_from_slice(
        &u16::try_from(path.len())
            .map_err(|_| ColumnEncryptionError::new("key path too long"))?
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u16::try_from(ciphertext.len())
            .map_err(|_| ColumnEncryptionError::new("RSA key too large"))?
            .to_le_bytes(),
    );
    out.extend_from_slice(&path);
    out.extend_from_slice(&ciphertext);
    let signature = SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256)
        .sign(&out, master_key)
        .map_err(|e| ColumnEncryptionError::new(format!("signing the encrypted key: {e}")))?;
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Checks the signature of an encrypted column encryption key with the master key's public key and decrypts it.
pub fn decrypt_column_encryption_key(encrypted_key: &[u8], master_key: &PrivateKey) -> Result<Vec<u8>> {
    let envelope = envelope(encrypted_key)?;
    let public = master_key
        .to_public_key()
        .map_err(|e| ColumnEncryptionError::new(format!("master key: {e}")))?;
    verify(&envelope, &public)?;
    rsa_private(master_key)?
        .decrypt(rsa::Oaep::<sha1::Sha1>::new(), envelope.ciphertext)
        .map_err(|e| ColumnEncryptionError::new(format!("RSA-OAEP: {e}")))
}

fn verify(envelope: &Envelope<'_>, public: &PublicKey) -> Result<()> {
    if envelope.signature.len() != envelope.ciphertext.len() {
        return Err(ColumnEncryptionError::new(
            "the encrypted key's signature has the wrong length",
        ));
    }
    SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256)
        .verify(public, envelope.signed, envelope.signature)
        .map_err(|_| ColumnEncryptionError::new("the encrypted key's signature does not verify (wrong master key?)"))
}

/// A key store of RSA column master keys held by the application, by key path: the private keys of certificates
/// from a Windows certificate store (`MSSQL_CERTIFICATE_STORE`, key paths `CurrentUser/My/<thumbprint>`), exported,
/// or any key store whose keys are RSA.
#[derive(Clone)]
pub struct RsaKeyStoreProvider {
    name: String,
    keys: HashMap<String, PrivateKey>,
}

impl fmt::Debug for RsaKeyStoreProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaKeyStoreProvider")
            .field("name", &self.name)
            .field("key_paths", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl RsaKeyStoreProvider {
    /// A provider answering for the key store `name` (such as [`CERTIFICATE_STORE`]).
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            keys: HashMap::new(),
        }
    }

    /// Adds the master key at `key_path` (compared without case).
    #[must_use]
    pub fn with_key(mut self, key_path: &str, key: PrivateKey) -> Self {
        self.keys.insert(key_path.to_lowercase(), key);
        self
    }
}

impl KeyStoreProvider for RsaKeyStoreProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn decrypt_column_encryption_key(&self, key_path: &str, algorithm: &str, encrypted_key: &[u8]) -> Result<Vec<u8>> {
        check_algorithm(algorithm)?;
        let key = self
            .keys
            .get(&key_path.to_lowercase())
            .ok_or_else(|| ColumnEncryptionError::new(format!("no column master key {key_path} in {}", self.name)))?;
        decrypt_column_encryption_key(encrypted_key, key)
    }
}

/// The key store providers of a connection and the column encryption keys they decrypted: decrypts result
/// values and encrypts parameters.
#[derive(Clone, Default)]
pub struct ColumnEncryption {
    providers: Vec<Arc<dyn KeyStoreProvider>>,
    /// The decrypted keys, by what they were decrypted from: the ids are a server's own, and connections to several
    /// servers may share the cache.
    keys: Arc<Mutex<HashMap<EncryptionKeyValue, Arc<CellKey>>>>,
}

impl fmt::Debug for ColumnEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColumnEncryption")
            .field(
                "providers",
                &self.providers.iter().map(|p| p.name().to_owned()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl PartialEq for ColumnEncryption {
    fn eq(&self, other: &Self) -> bool {
        self.providers.len() == other.providers.len()
            && self
                .providers
                .iter()
                .zip(&other.providers)
                .all(|(a, b)| Arc::ptr_eq(a, b))
    }
}

impl ColumnEncryption {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a key store provider.
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<dyn KeyStoreProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// The cell key of a column encryption key, decrypted by the first provider that knows one of its master keys.
    pub fn cell_key(&self, info: &EncryptionKeyInfo) -> Result<Arc<CellKey>> {
        {
            let keys = self.keys.lock().expect("not poisoned");
            if let Some(key) = info.values.iter().find_map(|value| keys.get(value)) {
                return Ok(Arc::clone(key));
            }
        }
        let mut errors = Vec::new();
        for value in &info.values {
            let Some(provider) = self
                .providers
                .iter()
                .find(|provider| provider.name().eq_ignore_ascii_case(&value.key_store_name))
            else {
                errors.push(format!("no provider for key store {}", value.key_store_name));
                continue;
            };
            match provider
                .decrypt_column_encryption_key(&value.key_path, &value.algorithm, &value.encrypted_key)
                .and_then(|cek| CellKey::new(&cek))
            {
                Ok(key) => {
                    let key = Arc::new(key);
                    self.keys
                        .lock()
                        .expect("not poisoned")
                        .insert(value.clone(), Arc::clone(&key));
                    return Ok(key);
                }
                Err(error) => errors.push(format!("{} {}: {}", value.key_store_name, value.key_path, error.0)),
            }
        }
        Err(ColumnEncryptionError::new(format!(
            "cannot decrypt column encryption key {} of database {}: {}",
            info.cek_id,
            info.database_id,
            errors.join("; ")
        )))
    }

    /// Decrypts the value of an encrypted column or output parameter (`key` given for output parameters, which
    /// carry none).
    pub fn decrypt_value(
        &self,
        crypto: &CryptoMetadata,
        key: Option<&EncryptionKeyInfo>,
        value: &SqlValue,
    ) -> Result<SqlValue> {
        let cell = match value {
            SqlValue::Null => return Ok(SqlValue::Null),
            SqlValue::Binary(cell) => cell,
            _ => return Err(ColumnEncryptionError::new("an encrypted value is not binary")),
        };
        check_cipher(crypto.algorithm, crypto.normalization_version)?;
        let info = crypto
            .key
            .as_deref()
            .or(key)
            .ok_or_else(|| ColumnEncryptionError::new("no column encryption key for an encrypted value"))?;
        let plaintext = self.cell_key(info)?.decrypt(cell)?;
        denormalize(&plaintext, &crypto.base_type)
            .map_err(|e| ColumnEncryptionError::new(format!("decrypted value: {e}")))
    }

    /// Encrypts a parameter value of plaintext type `base_type` with the key `info`.
    pub fn encrypt_value(
        &self,
        value: &SqlValue,
        base_type: &TypeInfo,
        info: &EncryptionKeyInfo,
        encryption_type: EncryptionType,
    ) -> Result<(Vec<u8>, ParamCipherInfo)> {
        let plaintext =
            normalize(value, base_type).map_err(|e| ColumnEncryptionError::new(format!("parameter value: {e}")))?;
        let ciphertext = self.cell_key(info)?.encrypt(&plaintext, encryption_type)?;
        Ok((ciphertext, cipher_info(base_type, info, encryption_type)))
    }
}

/// The metadata a client shows for a result set: encrypted columns get the type of their plaintext (and keep
/// their [`CryptoMetadata`]). The same `Arc` when no column is encrypted.
pub fn plaintext_columns(columns: &Arc<[ColumnMetadata]>) -> Arc<[ColumnMetadata]> {
    if columns.iter().all(|column| column.crypto.is_none()) {
        return Arc::clone(columns);
    }
    columns
        .iter()
        .map(|column| {
            let mut column = column.clone();
            if let Some(crypto) = &column.crypto {
                column.type_info = crypto.base_type.clone();
                column.user_type = crypto.user_type;
            }
            column
        })
        .collect()
}

impl ColumnEncryption {
    /// Decrypts the values of the encrypted columns of a row, in place.
    pub fn decrypt_row(&self, columns: &[ColumnMetadata], values: &mut [SqlValue]) -> Result<()> {
        for (column, value) in columns.iter().zip(values.iter_mut()) {
            if let Some(crypto) = &column.crypto {
                *value = self
                    .decrypt_value(crypto, None, value)
                    .map_err(|e| ColumnEncryptionError::new(format!("column {}: {}", column.name, e.0)))?;
            }
        }
        Ok(())
    }

    /// Checks that values can be encrypted for the encrypted columns of a bulk insert, which decrypts their keys.
    pub fn prepare_bulk(&self, columns: &[BulkColumn]) -> Result<()> {
        for column in columns {
            if let Some(crypto) = &column.crypto {
                check_cipher(crypto.algorithm, crypto.normalization_version)
                    .and_then(|()| self.column_key(crypto).map(drop))
                    .map_err(|e| ColumnEncryptionError::new(format!("column {}: {}", column.name, e.0)))?;
            }
        }
        Ok(())
    }

    /// A row of a bulk insert with the values of the encrypted columns encrypted. NULL is not encrypted. An error is a
    /// value that does not fit in its column, which no server can check.
    pub fn encrypt_bulk_row(&self, columns: &[BulkColumn], row: &[SqlValue]) -> Result<Vec<SqlValue>> {
        let mut row = row.to_vec();
        for (column, value) in columns.iter().zip(&mut row) {
            if let Some(crypto) = &column.crypto
                && !value.is_null()
            {
                let encrypted = normalize(value, &crypto.base_type)
                    .map_err(|e| ColumnEncryptionError::new(e.to_string()))
                    .and_then(|plaintext| self.column_key(crypto)?.encrypt(&plaintext, crypto.encryption_type))
                    .map_err(|e| ColumnEncryptionError::new(format!("column {}: {}", column.name, e.0)))?;
                *value = SqlValue::Binary(encrypted);
            }
        }
        Ok(row)
    }

    fn column_key(&self, crypto: &CryptoMetadata) -> Result<Arc<CellKey>> {
        let info = crypto
            .key
            .as_deref()
            .ok_or_else(|| ColumnEncryptionError::new("an encrypted column comes without its key"))?;
        self.cell_key(info)
    }

    /// Decrypts an encrypted output parameter in place, giving it its plaintext type. Its crypto metadata names no
    /// key: the key is the one `sp_describe_parameter_encryption` gave for that parameter, in `plan`.
    pub fn decrypt_return_value(&self, value: &mut ReturnValue, plan: Option<&ParameterEncryption>) -> Result<()> {
        let Some(crypto) = value.crypto.take() else {
            return Ok(());
        };
        let key = plan
            .and_then(|plan| plan.parameter(&value.name).and_then(|p| plan.keys.get(&p.key_ordinal)))
            .ok_or_else(|| {
                ColumnEncryptionError::new(format!(
                    "output parameter {}: encrypted with a key sp_describe_parameter_encryption did not give",
                    value.name
                ))
            })?;
        value.value = self
            .decrypt_value(&crypto, Some(key), &value.value)
            .map_err(|e| ColumnEncryptionError::new(format!("output parameter {}: {}", value.name, e.0)))?;
        value.type_info = crypto.base_type;
        value.user_type = crypto.user_type;
        Ok(())
    }

    /// Encrypts the parameters of a call that [`ParameterEncryption`] says target encrypted columns, giving them
    /// the type of their declaration in `declarations`.
    pub fn encrypt_parameters(&self, call: &mut RpcCall<'_>, plan: &ParameterEncryption) -> Result<()> {
        for param in &mut call.params {
            let Some(target) = plan.parameter(&param.name) else {
                continue;
            };
            let value = match param.value.value() {
                Some(value) => value.clone(),
                None => continue,
            };
            let base_type = param
                .value
                .type_info()
                .ok_or_else(|| ColumnEncryptionError::new(format!("parameter {} has no type", param.name)))?;
            if target.algorithm != AEAD_AES_256_CBC_HMAC_SHA256 {
                return Err(ColumnEncryptionError::new(format!(
                    "parameter {}: unknown cell encryption algorithm {}",
                    param.name, target.algorithm
                )));
            }
            let key = plan.keys.get(&target.key_ordinal).ok_or_else(|| {
                ColumnEncryptionError::new(format!(
                    "parameter {}: sp_describe_parameter_encryption gave no key {}",
                    param.name, target.key_ordinal
                ))
            })?;
            let (ciphertext, cipher) = if value == SqlValue::Null {
                // NULL is not encrypted: a NULL varbinary with the cipher information of the column.
                (None, cipher_info(&base_type, key, target.encryption_type))
            } else {
                let (ciphertext, cipher) = self.encrypt_value(&value, &base_type, key, target.encryption_type)?;
                (Some(ciphertext), cipher)
            };
            param.value = ParamValue::Encrypted { ciphertext, cipher };
            param.status |= ParamStatus::ENCRYPTED;
        }
        Ok(())
    }
}

/// One parameter of a statement that targets an encrypted column, from `sp_describe_parameter_encryption`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedParameter {
    pub name: String,
    pub algorithm: u8,
    pub encryption_type: EncryptionType,
    pub key_ordinal: i32,
    pub normalization_version: u8,
}

/// What `sp_describe_parameter_encryption` says about a statement: the column encryption keys and the parameters
/// to encrypt with them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParameterEncryption {
    pub keys: HashMap<i32, EncryptionKeyInfo>,
    pub parameters: Vec<EncryptedParameter>,
}

/// The `sp_describe_parameter_encryption` call for a statement and its parameter declarations (`@P1 int, ...`).
pub fn describe_parameter_encryption(sql: &str, declarations: &str) -> RpcCall<'static> {
    let mut call = RpcCall::new(RpcProc::Name(Cow::Borrowed("sp_describe_parameter_encryption")));
    call.params.push(RpcParam::new("@tsql", sql));
    call.params.push(RpcParam::new("@params", declarations));
    call
}

/// The statement and declarations of an `sp_executesql` call: its first two parameters.
pub fn executesql_statement(call: &RpcCall<'_>) -> Option<(String, String)> {
    let text = |index: usize| match call.params.get(index).and_then(|p| p.value.value()) {
        Some(SqlValue::String(text)) => Some(text.clone()),
        _ => None,
    };
    Some((text(0)?, text(1)?))
}

fn int(row: &[SqlValue], index: usize, what: &str) -> Result<i64> {
    match row.get(index) {
        Some(SqlValue::TinyInt(v)) => Ok(i64::from(*v)),
        Some(SqlValue::SmallInt(v)) => Ok(i64::from(*v)),
        Some(SqlValue::Int(v)) => Ok(i64::from(*v)),
        Some(SqlValue::BigInt(v)) => Ok(*v),
        other => Err(ColumnEncryptionError::new(format!(
            "sp_describe_parameter_encryption: {what} is {other:?}"
        ))),
    }
}

fn text(row: &[SqlValue], index: usize, what: &str) -> Result<String> {
    match row.get(index) {
        Some(SqlValue::String(v)) => Ok(v.clone()),
        other => Err(ColumnEncryptionError::new(format!(
            "sp_describe_parameter_encryption: {what} is {other:?}"
        ))),
    }
}

fn bytes(row: &[SqlValue], index: usize, what: &str) -> Result<Vec<u8>> {
    match row.get(index) {
        Some(SqlValue::Binary(v)) => Ok(v.clone()),
        other => Err(ColumnEncryptionError::new(format!(
            "sp_describe_parameter_encryption: {what} is {other:?}"
        ))),
    }
}

fn narrow<T: TryFrom<i64>>(value: i64, what: &str) -> Result<T> {
    T::try_from(value)
        .map_err(|_| ColumnEncryptionError::new(format!("sp_describe_parameter_encryption: {what} {value}")))
}

impl ParameterEncryption {
    /// Reads the two result sets of `sp_describe_parameter_encryption`: the keys (ordinal, database id, key id,
    /// version, metadata version, encrypted value, key store, key path, algorithm; one row per encrypted value),
    /// then the parameters (ordinal, name, algorithm, encryption type, key ordinal, normalization version).
    pub fn from_results(keys: &[Vec<SqlValue>], parameters: &[Vec<SqlValue>]) -> Result<Self> {
        let mut plan = Self::default();
        for row in keys {
            let ordinal = narrow(int(row, 0, "key ordinal")?, "key ordinal")?;
            let md_version = bytes(row, 4, "key metadata version")?;
            let value = EncryptionKeyValue {
                encrypted_key: bytes(row, 5, "encrypted key")?,
                key_store_name: text(row, 6, "key store")?,
                key_path: text(row, 7, "key path")?,
                algorithm: text(row, 8, "key algorithm")?,
            };
            let info = plan.keys.entry(ordinal).or_insert_with(|| EncryptionKeyInfo {
                database_id: 0,
                cek_id: 0,
                cek_version: 0,
                cek_md_version: 0,
                values: Vec::new(),
            });
            info.database_id = narrow(int(row, 1, "database id")?, "database id")?;
            info.cek_id = narrow(int(row, 2, "key id")?, "key id")?;
            info.cek_version = narrow(int(row, 3, "key version")?, "key version")?;
            info.cek_md_version = u64::from_le_bytes(
                md_version
                    .get(..8)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| ColumnEncryptionError::new("sp_describe_parameter_encryption: metadata version"))?,
            );
            info.values.push(value);
        }
        for row in parameters {
            let encryption_type = narrow::<u8>(int(row, 3, "encryption type")?, "encryption type")?;
            if encryption_type == 0 {
                continue; // plaintext
            }
            plan.parameters.push(EncryptedParameter {
                name: text(row, 1, "parameter name")?,
                algorithm: narrow(int(row, 2, "algorithm")?, "algorithm")?,
                encryption_type: EncryptionType::from_u8(encryption_type),
                key_ordinal: narrow(int(row, 4, "key ordinal")?, "key ordinal")?,
                normalization_version: narrow(int(row, 5, "normalization version")?, "normalization version")?,
            });
        }
        Ok(plan)
    }

    /// The parameter named `name` (with or without `@`, without case), if it is to be encrypted.
    pub fn parameter(&self, name: &str) -> Option<&EncryptedParameter> {
        let name = name.trim_start_matches('@');
        self.parameters
            .iter()
            .find(|p| p.name.trim_start_matches('@').eq_ignore_ascii_case(name))
    }
}

fn cipher_info(base_type: &TypeInfo, info: &EncryptionKeyInfo, encryption_type: EncryptionType) -> ParamCipherInfo {
    ParamCipherInfo {
        base_type: base_type.clone(),
        algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
        algorithm_name: None,
        encryption_type,
        database_id: info.database_id,
        cek_id: info.cek_id,
        cek_version: info.cek_version,
        cek_md_version: info.cek_md_version,
        normalization_version: NORMALIZATION_VERSION,
    }
}

fn check_cipher(algorithm: u8, normalization_version: u8) -> Result<()> {
    if algorithm != AEAD_AES_256_CBC_HMAC_SHA256 {
        return Err(ColumnEncryptionError::new(format!(
            "unknown cell encryption algorithm {algorithm}"
        )));
    }
    if normalization_version != NORMALIZATION_VERSION {
        return Err(ColumnEncryptionError::new(format!(
            "unknown normalization version {normalization_version}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ironsql_pdu::types::param_type_info;

    use super::*;

    const PATH: &str = "CurrentUser/My/0123456789ABCDEF0123456789ABCDEF01234567";

    fn master_key() -> PrivateKey {
        PrivateKey::generate_rsa(2048).unwrap()
    }

    #[test]
    fn cell_cipher() {
        let key = CellKey::new(&[7; 32]).unwrap();
        let a = key.encrypt(b"hello", EncryptionType::Deterministic).unwrap();
        let b = key.encrypt(b"hello", EncryptionType::Deterministic).unwrap();
        assert_eq!(a, b, "deterministic");
        assert_eq!(a.len(), 1 + 32 + 16 + 16);
        assert_eq!(key.decrypt(&a).unwrap(), b"hello");
        let c = key.encrypt(b"hello", EncryptionType::Randomized).unwrap();
        assert_ne!(a, c);
        assert_eq!(key.decrypt(&c).unwrap(), b"hello");

        let mut tampered = a.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(key.decrypt(&tampered).is_err());
        assert!(CellKey::new(&[8; 32]).unwrap().decrypt(&a).is_err(), "another key");
    }

    #[test]
    fn column_encryption_keys_are_signed() {
        let master = master_key();
        let encrypted = encrypt_column_encryption_key(PATH, &[9; 32], &master).unwrap();
        assert_eq!(decrypt_column_encryption_key(&encrypted, &master).unwrap(), [9; 32]);
        assert!(
            decrypt_column_encryption_key(&encrypted, &master_key()).is_err(),
            "another master key"
        );
        let mut tampered = encrypted;
        tampered[10] ^= 1;
        assert!(decrypt_column_encryption_key(&tampered, &master).is_err(), "signature");
    }

    #[test]
    fn values_round_trip_through_a_provider() {
        let master = master_key();
        let info = EncryptionKeyInfo {
            database_id: 5,
            cek_id: 1,
            cek_version: 1,
            cek_md_version: 42,
            values: vec![EncryptionKeyValue {
                encrypted_key: encrypt_column_encryption_key(PATH, &[3; 32], &master).unwrap(),
                key_store_name: String::from(CERTIFICATE_STORE),
                key_path: String::from(PATH),
                algorithm: String::from(RSA_OAEP),
            }],
        };
        let encryption = ColumnEncryption::new().with_provider(Arc::new(
            RsaKeyStoreProvider::new(CERTIFICATE_STORE).with_key(&PATH.to_lowercase(), master),
        ));
        let value = SqlValue::String(String::from("123-45-6789"));
        let base = param_type_info(&value);
        let (ciphertext, cipher) = encryption
            .encrypt_value(&value, &base, &info, EncryptionType::Deterministic)
            .unwrap();
        assert_eq!(cipher.cek_id, 1);
        let crypto = CryptoMetadata {
            ordinal: 0,
            user_type: 0,
            base_type: base,
            algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
            algorithm_name: None,
            encryption_type: EncryptionType::Deterministic,
            normalization_version: 1,
            key: Some(Arc::new(info)),
        };
        assert_eq!(
            encryption
                .decrypt_value(&crypto, None, &SqlValue::Binary(ciphertext))
                .unwrap(),
            value
        );
        assert_eq!(
            encryption.decrypt_value(&crypto, None, &SqlValue::Null).unwrap(),
            SqlValue::Null
        );

        let without = ColumnEncryption::new();
        let error = without
            .decrypt_value(&crypto, None, &SqlValue::Binary(vec![1; 65]))
            .unwrap_err();
        assert!(error.0.contains("no provider"), "{error}");
    }

    /// Two servers number their keys alike: the one a connection decrypted is not used for the other.
    #[test]
    fn keys_of_two_servers_with_the_same_ids() {
        let master = master_key();
        let key = |cek: &[u8]| EncryptionKeyInfo {
            database_id: 5,
            cek_id: 1,
            cek_version: 1,
            cek_md_version: 42,
            values: vec![EncryptionKeyValue {
                encrypted_key: encrypt_column_encryption_key(PATH, cek, &master).unwrap(),
                key_store_name: String::from(CERTIFICATE_STORE),
                key_path: String::from(PATH),
                algorithm: String::from(RSA_OAEP),
            }],
        };
        let (first, second) = (key(&[3; 32]), key(&[4; 32]));
        let encryption = ColumnEncryption::new().with_provider(Arc::new(
            RsaKeyStoreProvider::new(CERTIFICATE_STORE).with_key(PATH, master),
        ));
        let one = encryption.cell_key(&first).unwrap();
        // Connections to both share the cache when their configurations are clones.
        let other = encryption.cell_key(&second).unwrap();
        let cell = other.encrypt(b"hello", EncryptionType::Randomized).unwrap();
        assert!(one.decrypt(&cell).is_err());
        assert_eq!(CellKey::new(&[4; 32]).unwrap().decrypt(&cell).unwrap(), b"hello");
        assert!(Arc::ptr_eq(&one, &encryption.cell_key(&first).unwrap()), "cached");
    }

    /// Values SQL Server's .NET driver (System.Data.SqlClient) encrypted deterministically with the column
    /// encryption key `0x42` × 32: decryption must give the values back, and encryption the same bytes.
    #[test]
    fn interoperates_with_sqlclient() {
        use ironsql_pdu::types::{Date, DateTime, DateTime2, DateTimeOffset, Decimal, Money, SmallDateTime, Time};

        fn date() -> Date {
            Date::from_ymd(2024, 2, 29).unwrap()
        }
        let vectors = [
            (
                "nvarchar(11)",
                SqlValue::String(String::from("héllo wörld")),
                "01B048E512AC3A146D13371B670425C2651C9D81B7A331532C0E7BE234ACC3BDC8BE9C4C91926A6B983BCEE100AEE8B6\
             C0021618A443F702D63C57608344C62B5BB458B6D37B8A7C1CFA71179FD303AB23",
            ),
            (
                "varchar(20)",
                SqlValue::String(String::from("café")),
                "0152F9AFFC4541DA5060E928C64EBB065CB75BDFD4608C181DB5268D35552651FAD47E27CF3BF19BF271020711BD109E\
             9FC022757B858A4318E4CA2396DB3C79A4",
            ),
            (
                "char(5)",
                SqlValue::String(String::from("ab   ")),
                "01253EC222E1C6765E040EE3FA20DA9B4D14609B70E0BA5043F32D1DD44D5ED71AA804B1F6848EEE287976651E8AF0D2\
             047821A92E9C929545DB38347253BD2DAC",
            ),
            (
                "int",
                SqlValue::Int(-123_456),
                "018CA5205BD16FDC211F9563A2F7BAA32D5301AC42726D3A9E632C6F0A380FA91BDF0D6E1EA51E6511EF5E2FAD26D188\
             9E1DEA5A37B8968FBA005F44FA73BC1F24",
            ),
            (
                "bigint",
                SqlValue::BigInt(9_007_199_254_740_993),
                "01E8CCE9C45755106737CA6A6E4AAC6FDF281FABDB1A5AC7487B3FB075941C4852774EE00CF6D8C1B64B4F5CCDCB17DF\
             753D29576792D876C533881F12CE44602F",
            ),
            (
                "tinyint",
                SqlValue::TinyInt(200),
                "0114EAFFA81B6FC879984DD9EE26E2B384967C499696544A099A7233A3CA2A5FBB432EFC1BBBC05AAD97FD96EAD70EED\
             D791FD191F331A4054F5DD306DA249B078",
            ),
            (
                "smallint",
                SqlValue::SmallInt(-300),
                "01253B2424C42F2A9655187D4803C988B0A7352A6BFED3BD336FBE24DFC62BA8E4449CDF1BF173AE1E538E5BD6F4DB13\
             2C86C0A7C150CBAF9AEB2C2B7275601049",
            ),
            (
                "bit",
                SqlValue::Bit(true),
                "01F4D08824EF4DF05ECFFEB8FD6C541251F17B2A672AA69DAB0B8BE7CAF29666C55554660DC840654C1635FD5EF56612\
             8267328542103243411E38DAAAF49FF036",
            ),
            (
                "float",
                SqlValue::Float(3.25),
                "010D97BA757B2EFADF5C88506C6125F9482042342BC65A331E58E4FBA50D97BC1BBBAA66009D51C23ADE38FF04283030\
             AC5DD2FF155BF8C4A4D631FEBB94DD4258",
            ),
            (
                "real",
                SqlValue::Real(-1.5),
                "01ACB74EEC597C6E2D9452E1834C64A96F70A5C6E709C696FB230F7359E60C02C83E4C55DDAE49E31095CD79D43423C5\
             4A872833A65B4A6E49BD9F26900801B2E1",
            ),
            (
                "money",
                SqlValue::Money(Money(123_456)),
                "01D940ABF70637EB9C513F36A87040C5C29D88FEA861AD7AF2DE3346B2CB2734DAC39A5BBDFF3DB044B4C8F16E0C6235\
             AA30B3EF6A488CEA67430A0C2DEFEAF098",
            ),
            (
                "smallmoney",
                SqlValue::SmallMoney(Money(-25_000)),
                "0166F9927E54B70B3BCF96F8A16F91B49B7CD7601AC2AE80F43F4730E003AF522B09739089883CB8BE60F1D004EF775D\
             09C3021125A6BAD08A0017894E34E5A9DF",
            ),
            (
                "decimal(10,2)",
                SqlValue::Decimal(Decimal {
                    value: -123_456,
                    precision: 10,
                    scale: 2,
                }),
                "018854B2C107896646A113EB2C4FF90ED5ED7536EA4E9A5099FD47DBC8EBC3CE38F5A81653D8DE09065047AD951E7EBA\
             DC3665AB689F44582809099F119E6233A3A1A5E5C7A3A9E5F60946B029E4BB0741",
            ),
            (
                "numeric(38,6)",
                SqlValue::Decimal(Decimal {
                    value: 123_456_789_012_345_678,
                    precision: 38,
                    scale: 6,
                }),
                "010E24BE0516A30873CB3BF9B5FEF796A111D2229F0446F59CF20FEC373ECFD65230A6E6E5B366A28791197C85D64701\
             6E30BB77B17FC54F542B4109EEE5B5956F0EAB6D2A15CDDC6E5AAC1E1153173B33",
            ),
            (
                "date",
                SqlValue::Date(date()),
                "01F7F4BE109650306C90B689185B68B1801A10920842EA2D982A30030ADA5F02E5ED3C3D5076C84C49C8D1140837BD04\
             48E03D9ECCB6B645FFDC8DBA66D85F7986",
            ),
            (
                "time(7)",
                SqlValue::Time(Time::new(495_301_234_567, 7).unwrap()),
                "01FB9DEFECC2B325DF9B1BA18D8EA50BF103BC74BBA1C0097667049F6C759B7308DC8B113EDE9FB3A47F7AE81903D351\
             41C9478A6D5381C1428F63132814D528FC",
            ),
            (
                "time(3)",
                SqlValue::Time(Time::new(3_723_456, 3).unwrap()),
                "0154700ED2649EEBEF9D6999CCC2FDF9A5424E58E5CD93D611ED389D8760212BF22E124D5010EB53E73F2BE6A1D6A839\
             88EFB69CE89872A6ABD4F8DA3A7190029F",
            ),
            (
                "datetime2(3)",
                SqlValue::DateTime2(DateTime2::new(date(), Time::new(49_530_123, 3).unwrap())),
                "01281DDDD7E545F821A5E95FDF0EA617FAACA4AD4C4BBE7E537AD18223BB9E898FB1E34D4AD26E91BB37BF918B14931D\
             C6DB92D0DAB08A0A0FFE26743FB45E5EF1",
            ),
            (
                "datetimeoffset(7)",
                SqlValue::DateTimeOffset(DateTimeOffset {
                    utc: DateTime2::new(date(), Time::new(675_301_234_567, 7).unwrap()),
                    offset_minutes: -300,
                }),
                "01FB0FF7F5C538349A7725DBFD1DECE065AAA1C27CF5ECEB2E3084AFE300C724248266578898172EB8C14853C6F4911E\
             E3F0609F300DA892112E42F11845EF27D9",
            ),
            (
                "datetime",
                SqlValue::DateTime(DateTime {
                    days: 45349,
                    ticks: 49_530 * 300 + 37,
                }),
                "015F3E7477195DEFD59D85B3B218B58DA66F5A3847F3320E01CB173CF89BB5EB88D476AFE391A20D05A9989526E042F0\
             97978F8203E7CF7661E1DB299995ED7066",
            ),
            (
                "smalldatetime",
                SqlValue::SmallDateTime(SmallDateTime {
                    days: 45349,
                    minutes: 825,
                }),
                "0170F41F31EE795E0A2F01E014D315912C774644483F68915CD1E134F8CCAFF5EE39B742FCAC78A9C0F5D3E5B9508CD9\
             F776A5123B85F3620E0C181A46DFB349EF",
            ),
            (
                "uniqueidentifier",
                SqlValue::Guid("6F9619FF-8B86-D011-B42D-00C04FC964FF".parse().unwrap()),
                "01D5F1945D61E755E8040904652FB06BC229FBA109CE99ABF91AC090BB414BF85964CCF19EFD48FCA6B5FE3CA2A03688\
             2ECABF1EF0DBE2459AA118E87B937B74C22CC99DFE1DA39A0FA9EC2857D96CA10D",
            ),
            (
                "binary(4)",
                SqlValue::Binary(vec![1, 2, 0, 0]),
                "01278B778F93BB2DF460E7D3833FC4CD68D7C82C6EDD61D74823C151A0D7C28A2F4C17C80A80CCA00CAFFFB420BCDBD4\
             9303141D124FFE68F2463188D504EE66F2",
            ),
            (
                "varbinary(10)",
                SqlValue::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                "01CCC0F55D68B60AF739BC29CF6988EA2DFF91902DFAE8655A017AA31936D0A43BAD55374984CA090D37743792B902F5\
             A44364E62BEB70EF1714FB847B37CA483A",
            ),
        ];
        let key = CellKey::new(&[0x42; 32]).unwrap();
        for (declaration, value, ciphertext) in vectors {
            // What was sent: fixed-length values are read back padded.
            let sent = match declaration {
                "char(5)" => SqlValue::String(String::from("ab")),
                "binary(4)" => SqlValue::Binary(vec![1, 2]),
                _ => value.clone(),
            };
            let base = TypeInfo::from_sql_type(declaration).unwrap();
            let ciphertext: Vec<u8> = ciphertext
                .as_bytes()
                .chunks(2)
                .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            let plaintext = key.decrypt(&ciphertext).unwrap();
            assert_eq!(denormalize(&plaintext, &base).unwrap(), value, "{declaration}");
            assert_eq!(
                normalize(&sent, &base).unwrap(),
                plaintext,
                "{declaration}: normalization"
            );
            assert_eq!(
                key.encrypt(&plaintext, EncryptionType::Deterministic).unwrap(),
                ciphertext,
                "{declaration}: deterministic encryption"
            );
        }
    }
}
