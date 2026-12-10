// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::wildcard_imports)]
use crate::database::Connection;
use crate::*;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncryptionMode {
    SqlCipher,
    InsecureTestSqlite,
}

#[derive(Clone, Eq, PartialEq)]
pub struct AccountDbKey {
    bytes: [u8; 32],
}

impl Drop for AccountDbKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}
impl std::fmt::Debug for AccountDbKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccountDbKey([redacted])")
    }
}

impl AccountDbKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }
    /// # Errors
    /// Returns an error when the operating system CSPRNG cannot provide fresh key material.
    pub fn generate() -> Result<Self, StorageError> {
        Ok(Self { bytes: ramflux_crypto::random_32()? })
    }

    #[must_use]
    pub fn derive(local_account_id: &str, secret: &[u8]) -> Self {
        let mut input = Vec::new();
        input.extend_from_slice(b"ramflux.account_db_key.v1");
        input.extend_from_slice(local_account_id.as_bytes());
        input.extend_from_slice(secret);
        Self { bytes: *blake3::hash(&input).as_bytes() }
    }

    #[must_use]
    pub const fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        blake3::hash(self.bytes()).to_hex().to_string()
    }

    pub(crate) fn sqlcipher_hex(&self) -> String {
        let mut hex = String::with_capacity(64);
        for byte in self.bytes {
            hex.push(hex_char(byte >> 4));
            hex.push(hex_char(byte & 0x0f));
        }
        hex
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrappedAccountDbKey {
    pub key_wrapping_provider: String,
    pub key_wrapping_ref: String,
    pub nonce: [u8; 12],
    pub wrapped_key: Vec<u8>,
}

pub trait VaultSecretSource {
    /// # Errors
    /// Returns an error when the vault secret cannot be generated, read, or persisted.
    fn vault_secret(&self, local_account_id: &str) -> Result<[u8; 32], StorageError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVaultSecretSource {
    root: PathBuf,
}

impl FileVaultSecretSource {
    /// Namespace of the account-DB file-key owner. Distinct from primary/branch vault refs.
    pub const OWNER_PREFIX: &'static str = "platform-local-vault:";

    #[must_use]
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self { root: root.as_ref().to_path_buf() }
    }

    /// Wrapping-ref the data-store key source records for `local_account_id`.
    #[must_use]
    pub fn owner_ref(local_account_id: &str) -> String {
        format!("{}{local_account_id}", Self::OWNER_PREFIX)
    }

    #[must_use]
    pub fn vault_secret_path(&self, local_account_id: &str) -> PathBuf {
        self.root.join("vault").join(format!("{local_account_id}.key"))
    }

    pub(crate) fn remove_erased_owner(&self, local_account_id: &str) -> Result<(), StorageError> {
        let path = self.vault_secret_path(local_account_id);
        let parent = path.parent().ok_or(StorageError::AuthorizationRejected)?;
        for candidate in [parent, path.as_path()] {
            match fs::symlink_metadata(candidate) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(StorageError::Integrity("account erase symlink"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        fs::remove_file(&path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }
}

impl VaultSecretSource for FileVaultSecretSource {
    fn vault_secret(&self, local_account_id: &str) -> Result<[u8; 32], StorageError> {
        let path = self.vault_secret_path(local_account_id);
        if path.exists() {
            let mut file = fs::File::open(&path)?;
            let mut bytes = [0_u8; 32];
            file.read_exact(&mut bytes)?;
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            return Ok(bytes);
        }

        let secret = ramflux_crypto::random_32()?;
        let parent = path.parent().ok_or_else(|| {
            StorageError::KeyWrappingFailed("invalid vault secret path".to_owned())
        })?;
        fs::create_dir_all(parent)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&path)?;
        file.write_all(&secret)?;
        file.sync_all()?;
        crate::sync_path::sync_path(parent)?;
        crate::sync_path::sync_path(&self.root)?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(secret)
    }
}

pub trait AccountKeyWrappingProvider {
    fn provider_name(&self) -> &'static str;

    /// # Errors
    /// Returns an error when the platform provider cannot wrap or persist the account DB key.
    fn wrap_account_db_key(
        &mut self,
        local_account_id: &str,
        key: &AccountDbKey,
    ) -> Result<WrappedAccountDbKey, StorageError>;

    /// # Errors
    /// Returns an error when the platform provider cannot restore the prior wrapped key.
    fn restore_wrapped_account_db_key(
        &mut self,
        local_account_id: &str,
        previous: &WrappedAccountDbKey,
    ) -> Result<(), StorageError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalVaultKeyWrappingProvider {
    vault_secret: [u8; 32],
    wrapped_keys: BTreeMap<String, WrappedAccountDbKey>,
    fail_next_wrap: bool,
}

impl LocalVaultKeyWrappingProvider {
    #[must_use]
    pub fn new(vault_secret: [u8; 32]) -> Self {
        Self { vault_secret, wrapped_keys: BTreeMap::new(), fail_next_wrap: false }
    }

    pub fn fail_next_wrap(&mut self) {
        self.fail_next_wrap = true;
    }

    #[must_use]
    pub fn wrapped_key(&self, local_account_id: &str) -> Option<&WrappedAccountDbKey> {
        self.wrapped_keys.get(local_account_id)
    }
}

impl AccountKeyWrappingProvider for LocalVaultKeyWrappingProvider {
    fn provider_name(&self) -> &'static str {
        "platform-local-vault"
    }

    fn wrap_account_db_key(
        &mut self,
        local_account_id: &str,
        key: &AccountDbKey,
    ) -> Result<WrappedAccountDbKey, StorageError> {
        if self.fail_next_wrap {
            self.fail_next_wrap = false;
            return Err(StorageError::KeyWrappingFailed("injected provider failure".to_owned()));
        }
        let (nonce, wrapped_key) = wrap_with_vault_secret(&self.vault_secret, key.bytes())?;
        let wrapped = WrappedAccountDbKey {
            key_wrapping_provider: self.provider_name().to_owned(),
            key_wrapping_ref: FileVaultSecretSource::owner_ref(local_account_id),
            nonce,
            wrapped_key,
        };
        self.wrapped_keys.insert(local_account_id.to_owned(), wrapped.clone());
        Ok(wrapped)
    }

    fn restore_wrapped_account_db_key(
        &mut self,
        local_account_id: &str,
        previous: &WrappedAccountDbKey,
    ) -> Result<(), StorageError> {
        self.wrapped_keys.insert(local_account_id.to_owned(), previous.clone());
        Ok(())
    }
}

/// # Errors
/// Returns an error when fresh nonce generation or AEAD encryption fails.
pub fn wrap_with_vault_secret(
    vault_secret: &[u8; 32],
    key: &[u8; 32],
) -> Result<([u8; 12], Vec<u8>), StorageError> {
    let random = ramflux_crypto::random_32()?;
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&random[..12]);
    let mut ciphertext = zeroize::Zeroizing::new(Vec::with_capacity(48));
    ciphertext.extend_from_slice(key);
    ChaCha20Poly1305::new(Key::from_slice(vault_secret))
        .encrypt_in_place(
            Nonce::from_slice(&nonce),
            b"ramflux.account_db_key.wrap.v1",
            &mut *ciphertext,
        )
        .map_err(|_| {
            StorageError::KeyWrappingFailed("account DB key AEAD wrap failed".to_owned())
        })?;
    let ciphertext = std::mem::take(&mut *ciphertext);
    Ok((nonce, ciphertext))
}

/// Integrity message of a failed code-wrap authentication: a wrong account code or a damaged
/// wrapped key (cryptographically indistinguishable).
pub const WRAP_AUTH_FAILED: &str = "wrong passphrase or damaged local key";

/// # Errors
/// Returns an error when the wrapped key was tampered with or the wrong vault secret is used.
pub fn unwrap_with_vault_secret(
    vault_secret: &[u8; 32],
    wrapped: &WrappedAccountDbKey,
) -> Result<AccountDbKey, StorageError> {
    let mut plaintext = zeroize::Zeroizing::new(wrapped.wrapped_key.clone());
    ChaCha20Poly1305::new(Key::from_slice(vault_secret))
        .decrypt_in_place(
            Nonce::from_slice(&wrapped.nonce),
            b"ramflux.account_db_key.wrap.v1",
            &mut *plaintext,
        )
        .map_err(|_| StorageError::Integrity(WRAP_AUTH_FAILED))?;
    if plaintext.len() != 32 {
        return Err(StorageError::Integrity("invalid unwrapped DB key length"));
    }
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    bytes.copy_from_slice(&plaintext);
    Ok(AccountDbKey { bytes: *bytes })
}

pub(crate) fn key_pragma_sql(key: &AccountDbKey) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(format!(
        "PRAGMA key = \"x'{}'\";
         PRAGMA cipher_page_size = 4096;
         PRAGMA kdf_iter = 256000;
         PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
         PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
         PRAGMA foreign_keys = ON;",
        zeroize::Zeroizing::new(key.sqlcipher_hex()).as_str()
    ))
}

pub(crate) fn apply_key(connection: &Connection, key: &AccountDbKey) -> Result<(), StorageError> {
    connection.execute_batch(&key_pragma_sql(key))?;
    Ok(())
}

pub(crate) fn verify_or_install_key_fingerprint(
    connection: &Connection,
    key: &AccountDbKey,
) -> Result<(), StorageError> {
    let existing: Option<String> = connection
        .query_row(
            "SELECT key_fingerprint FROM account_key_check WHERE singleton_id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match existing {
        Some(value) if value == key.fingerprint() => Ok(()),
        Some(_value) => Err(StorageError::AccountKeyMismatch),
        None => {
            connection.execute(
                "INSERT INTO account_key_check (singleton_id, key_fingerprint) VALUES (1, ?1)",
                params![key.fingerprint()],
            )?;
            Ok(())
        }
    }
}

pub(crate) fn current_encryption_mode(connection: &Connection) -> EncryptionMode {
    let cipher_version =
        connection.query_row("PRAGMA cipher_version", [], |row| row.get::<_, String>(0)).optional();
    match cipher_version {
        Ok(Some(_version)) => EncryptionMode::SqlCipher,
        Ok(None) => EncryptionMode::InsecureTestSqlite,
        Err(_err) => EncryptionMode::InsecureTestSqlite,
    }
}

fn hex_char(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + (value - 10)),
    }
}
