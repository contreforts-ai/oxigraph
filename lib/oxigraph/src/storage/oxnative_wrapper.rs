//! Adapter that plugs the pure-Rust [`oxnative`] engine in place of
//! `rocksdb_wrapper.rs` (selected by the `oxnative` feature).
//!
//! `oxnative` exposes the same API as `rocksdb_wrapper.rs` but cannot name
//! Oxigraph's error types. The types returning a `Result` are wrapped here to
//! convert [`oxnative::KvError`] into [`StorageError`], so that `rocksdb.rs` works
//! unchanged with either backend.

use crate::storage::error::{CorruptionError, StorageError};
pub use oxnative::{ColumnFamily, ColumnFamilyDefinition, DbOptions, PinnableSlice};
#[cfg(feature = "vault")]
pub use oxnative::{VaultKey, VaultOptions};
use std::path::{Path, PathBuf};

impl From<oxnative::KvError> for StorageError {
    #[inline]
    fn from(error: oxnative::KvError) -> Self {
        match error {
            oxnative::KvError::Io(e) => Self::Io(e),
            oxnative::KvError::Corruption(e) => Self::Corruption(CorruptionError::new(e)),
            oxnative::KvError::MissingColumnFamily(name) => {
                Self::Corruption(CorruptionError::from_missing_column_family_name(name))
            }
            oxnative::KvError::Other(e) => Self::Other(e),
            e => Self::Other(Box::new(e)),
        }
    }
}

#[derive(Clone)]
pub struct Db(oxnative::Db);

impl Db {
    pub fn open_read_write(
        path: &Path,
        column_families: Vec<ColumnFamilyDefinition>,
        db_options: DbOptions,
    ) -> Result<Self, StorageError> {
        Ok(Self(oxnative::Db::open_read_write(
            path,
            column_families,
            db_options,
        )?))
    }

    pub fn open_read_only(
        path: &Path,
        column_families: Vec<ColumnFamilyDefinition>,
    ) -> Result<Self, StorageError> {
        Ok(Self(oxnative::Db::open_read_only(path, column_families)?))
    }

    #[cfg(feature = "vault")]
    pub fn open_read_write_with_vault(
        path: &Path,
        column_families: Vec<ColumnFamilyDefinition>,
        db_options: DbOptions,
        vault: VaultOptions,
    ) -> Result<Self, StorageError> {
        Ok(Self(oxnative::Db::open_read_write_with_vault(
            path,
            column_families,
            db_options,
            vault,
        )?))
    }

    #[cfg(feature = "vault")]
    pub fn open_read_only_with_vault(
        path: &Path,
        column_families: Vec<ColumnFamilyDefinition>,
        vault: VaultOptions,
    ) -> Result<Self, StorageError> {
        Ok(Self(oxnative::Db::open_read_only_with_vault(
            path,
            column_families,
            vault,
        )?))
    }

    pub fn is_writable(&self) -> bool {
        self.0.is_writable()
    }

    pub fn column_family(&self, name: &'static str) -> Result<ColumnFamily, StorageError> {
        Ok(self.0.column_family(name)?)
    }

    #[must_use]
    pub fn snapshot(&self) -> Reader<'static> {
        Reader(self.0.snapshot())
    }

    pub fn start_transaction(&self) -> Result<Transaction, StorageError> {
        Ok(Transaction(self.0.start_transaction()?))
    }

    pub fn start_readable_transaction(&self) -> Result<ReadableTransaction<'_>, StorageError> {
        Ok(ReadableTransaction(self.0.start_readable_transaction()?))
    }

    pub fn get(
        &self,
        column_family: &ColumnFamily,
        key: &[u8],
    ) -> Result<Option<PinnableSlice>, StorageError> {
        Ok(self.0.get(column_family, key)?)
    }

    pub fn contains_key(
        &self,
        column_family: &ColumnFamily,
        key: &[u8],
    ) -> Result<bool, StorageError> {
        Ok(self.0.contains_key(column_family, key)?)
    }

    pub fn insert(
        &self,
        column_family: &ColumnFamily,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        Ok(self.0.insert(column_family, key, value)?)
    }

    pub fn flush(&self) -> Result<(), StorageError> {
        Ok(self.0.flush()?)
    }

    pub fn compact(&self, column_family: &ColumnFamily) -> Result<(), StorageError> {
        Ok(self.0.compact(column_family)?)
    }

    pub fn new_sst_file(&self) -> Result<SstFileWriter, StorageError> {
        Ok(SstFileWriter(self.0.new_sst_file()?))
    }

    /// RED scaffolding (P1 (#19)): not implemented yet.
    #[expect(clippy::unused_self, reason = "RED scaffolding")]
    #[cfg_attr(not(test), expect(dead_code, reason = "RED scaffolding"))]
    pub fn new_sst_file_for(
        &self,
        _column_family: &ColumnFamily,
    ) -> Result<SstFileWriter, StorageError> {
        Err(StorageError::Other(
            "new_sst_file_for is not implemented".into(),
        ))
    }

    pub fn insert_stt_files(
        &self,
        ssts_for_cf: &[(ColumnFamily, PathBuf)],
    ) -> Result<(), StorageError> {
        Ok(self.0.insert_stt_files(ssts_for_cf)?)
    }

    pub fn backup(&self, target_directory: &Path) -> Result<(), StorageError> {
        Ok(self.0.backup(target_directory)?)
    }
}

#[derive(Clone)]
pub struct Reader<'a>(oxnative::Reader<'a>);

impl<'a> Reader<'a> {
    pub fn get(
        &self,
        column_family: &ColumnFamily,
        key: &[u8],
    ) -> Result<Option<PinnableSlice>, StorageError> {
        Ok(self.0.get(column_family, key)?)
    }

    pub fn contains_key(
        &self,
        column_family: &ColumnFamily,
        key: &[u8],
    ) -> Result<bool, StorageError> {
        Ok(self.0.contains_key(column_family, key)?)
    }

    #[expect(clippy::iter_not_returning_iterator)]
    pub fn iter(&self, column_family: &ColumnFamily) -> Iter<'a> {
        Iter(self.0.iter(column_family))
    }

    pub fn scan_prefix(&self, column_family: &ColumnFamily, prefix: &[u8]) -> Iter<'a> {
        Iter(self.0.scan_prefix(column_family, prefix))
    }

    pub fn len(&self, column_family: &ColumnFamily) -> Result<usize, StorageError> {
        Ok(self.0.len(column_family)?)
    }

    pub fn is_empty(&self, column_family: &ColumnFamily) -> Result<bool, StorageError> {
        Ok(self.0.is_empty(column_family)?)
    }
}

pub struct Transaction(oxnative::Transaction);

impl Transaction {
    pub fn insert(&mut self, column_family: &ColumnFamily, key: &[u8], value: &[u8]) {
        self.0.insert(column_family, key, value)
    }

    pub fn insert_empty(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.0.insert_empty(column_family, key)
    }

    pub fn remove(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.0.remove(column_family, key)
    }

    pub fn remove_range(&mut self, column_family: &ColumnFamily, start_key: &[u8], end_key: &[u8]) {
        self.0.remove_range(column_family, start_key, end_key)
    }

    pub fn commit(self) -> Result<(), StorageError> {
        Ok(self.0.commit()?)
    }
}

pub struct ReadableTransaction<'a>(oxnative::ReadableTransaction<'a>);

impl ReadableTransaction<'_> {
    pub fn reader(&self) -> Reader<'_> {
        Reader(self.0.reader())
    }

    pub fn insert(&mut self, column_family: &ColumnFamily, key: &[u8], value: &[u8]) {
        self.0.insert(column_family, key, value)
    }

    pub fn insert_empty(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.0.insert_empty(column_family, key)
    }

    pub fn remove(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.0.remove(column_family, key)
    }

    pub fn commit(self) -> Result<(), StorageError> {
        Ok(self.0.commit()?)
    }
}

pub struct Iter<'a>(oxnative::Iter<'a>);

impl Iter<'_> {
    pub fn status(&self) -> Result<(), StorageError> {
        Ok(self.0.status()?)
    }

    pub fn next(&mut self) {
        self.0.next()
    }

    pub fn key(&self) -> Option<&[u8]> {
        self.0.key()
    }
}

pub struct SstFileWriter(oxnative::SstFileWriter);

impl SstFileWriter {
    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        Ok(self.0.insert(key, value)?)
    }

    pub fn insert_empty(&mut self, key: &[u8]) -> Result<(), StorageError> {
        Ok(self.0.insert_empty(key)?)
    }

    pub fn finish(self) -> Result<PathBuf, StorageError> {
        Ok(self.0.finish()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const PLAIN: &str = "plain";
    #[cfg(feature = "vault")]
    const SEALED: &str = "sealed";

    fn definitions(names: &[&'static str]) -> Vec<ColumnFamilyDefinition> {
        names
            .iter()
            .map(|name| ColumnFamilyDefinition {
                name,
                use_iter: true,
                min_prefix_size: 0,
                unordered_writes: false,
            })
            .collect()
    }

    fn get_vec(db: &Db, cf: &ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(db.get(cf, key)?.map(|v| v.as_ref().to_vec()))
    }

    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn new_sst_file_for_plain_column_family_on_plain_db() -> Result<(), StorageError> {
        let dir = TempDir::new()?;
        let db = Db::open_read_write(dir.path(), definitions(&[PLAIN]), DbOptions::default())?;
        let cf = db.column_family(PLAIN)?;
        let mut file = db.new_sst_file_for(&cf)?;
        file.insert(b"a", b"1")?;
        file.insert_empty(b"b")?;
        db.insert_stt_files(&[(cf.clone(), file.finish()?)])?;
        assert_eq!(get_vec(&db, &cf, b"a")?.as_deref(), Some(&b"1"[..]));
        assert!(db.contains_key(&cf, b"b")?);
        Ok(())
    }

    #[cfg(feature = "vault")]
    fn open_vault(dir: &Path) -> Result<Db, StorageError> {
        Db::open_read_write_with_vault(
            dir,
            definitions(&[SEALED, PLAIN]),
            DbOptions::default(),
            VaultOptions {
                key: VaultKey::new([7; 32]),
                vault_column_families: vec![SEALED],
            },
        )
    }

    #[cfg(feature = "vault")]
    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn new_sst_file_for_works_for_both_kinds_of_column_family_on_a_vault_db()
    -> Result<(), StorageError> {
        let dir = TempDir::new()?;
        let db = open_vault(dir.path())?;
        let sealed = db.column_family(SEALED)?;
        let plain = db.column_family(PLAIN)?;
        // The cf-less entry point does not work on a vault database.
        assert!(db.new_sst_file().is_err());
        let mut sealed_file = db.new_sst_file_for(&sealed)?;
        sealed_file.insert(b"k", b"distinctive-sealed-value")?;
        let mut plain_file = db.new_sst_file_for(&plain)?;
        plain_file.insert(b"k", b"plain-value")?;
        db.insert_stt_files(&[
            (sealed.clone(), sealed_file.finish()?),
            (plain.clone(), plain_file.finish()?),
        ])?;
        assert_eq!(
            get_vec(&db, &sealed, b"k")?.as_deref(),
            Some(&b"distinctive-sealed-value"[..])
        );
        assert_eq!(
            get_vec(&db, &plain, b"k")?.as_deref(),
            Some(&b"plain-value"[..])
        );
        Ok(())
    }

    #[cfg(feature = "vault")]
    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn vault_entry_points_round_trip_and_check_the_key() -> Result<(), StorageError> {
        let dir = TempDir::new()?;
        {
            let db = open_vault(dir.path())?;
            let sealed = db.column_family(SEALED)?;
            db.insert(&sealed, b"k", b"v")?;
            db.flush()?;
        }
        let options = |byte| VaultOptions {
            key: VaultKey::new([byte; 32]),
            vault_column_families: vec![SEALED],
        };
        let ro =
            Db::open_read_only_with_vault(dir.path(), definitions(&[SEALED, PLAIN]), options(7))?;
        let sealed = ro.column_family(SEALED)?;
        assert_eq!(get_vec(&ro, &sealed, b"k")?.as_deref(), Some(&b"v"[..]));
        assert!(
            Db::open_read_only_with_vault(dir.path(), definitions(&[SEALED, PLAIN]), options(8))
                .is_err()
        );
        Ok(())
    }
}
