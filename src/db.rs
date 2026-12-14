use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{constant_time_hash_eq, hash_token};

const ACCOUNTS: TableDefinition<&str, &[u8]> = TableDefinition::new("accounts");
const TOKEN_INDEX: TableDefinition<&[u8; 32], &str> = TableDefinition::new("token_index");
const SUBDOMAIN_INDEX: TableDefinition<&str, &str> = TableDefinition::new("subdomain_index");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxtRecordEntry {
    pub record_id: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedCert {
    pub cert_pem: String,
    pub encrypted_key: Vec<u8>,
    pub expires_at: u64,
    pub cert_wildcard: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountRecord {
    pub username: String,
    pub subdomain: String,
    pub token_hash: [u8; 32],
    pub ip: IpAddr,
    pub wildcard: bool,
    pub host_record_id: Option<String>,
    pub wildcard_record_id: Option<String>,
    pub txt_records: Vec<TxtRecordEntry>,
    pub cached_cert: Option<CachedCert>,
    pub created_at: u64,
    pub last_used_at: u64,
    /// Base domain this account's hostname lives under. `None` (all records written
    /// before v0.3.0, and new accounts on the default domain) means `BASE_DOMAIN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_domain: Option<String>,
}

/// Key in the subdomain index. Accounts on the default `BASE_DOMAIN` keep the bare
/// subdomain (as before v0.3.0); accounts on an extra base domain are keyed by their
/// full hostname, so the same label may exist once per base domain.
pub fn subdomain_index_key(subdomain: &str, base_domain: Option<&str>) -> String {
    match base_domain {
        None => subdomain.to_string(),
        Some(domain) => format!("{subdomain}.{domain}"),
    }
}

impl AccountRecord {
    /// The account's base domain, falling back to the configured default `BASE_DOMAIN`.
    pub fn domain<'a>(&'a self, default_base_domain: &'a str) -> &'a str {
        self.base_domain.as_deref().unwrap_or(default_base_domain)
    }

    pub fn hostname(&self, default_base_domain: &str) -> String {
        format!("{}.{}", self.subdomain, self.domain(default_base_domain))
    }

    pub fn index_key(&self) -> String {
        subdomain_index_key(&self.subdomain, self.base_domain.as_deref())
    }
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("maximum account limit ({0}) reached")]
    MaxAccountsReached(usize),
    #[error("subdomain already exists")]
    SubdomainConflict,
    #[error("account not found")]
    NotFound,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct AccountStore {
    db: Database,
}

impl AccountStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create data dir {}", parent.display()))?;
        }
        let db = Database::create(path)
            .with_context(|| format!("failed to open redb at {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(ACCOUNTS)?;
            let _ = write_txn.open_table(TOKEN_INDEX)?;
            let _ = write_txn.open_table(SUBDOMAIN_INDEX)?;
        }
        write_txn.commit()?;

        Ok(Self { db })
    }

    pub fn create_account(
        &self,
        record: &AccountRecord,
        max_accounts: usize,
    ) -> Result<(), anyhow::Error> {
        let write_txn = self.db.begin_write()?;
        {
            let mut accounts = write_txn.open_table(ACCOUNTS)?;
            let mut token_idx = write_txn.open_table(TOKEN_INDEX)?;
            let mut sub_idx = write_txn.open_table(SUBDOMAIN_INDEX)?;

            if accounts.len()? as usize >= max_accounts {
                return Err(DbError::MaxAccountsReached(max_accounts).into());
            }
            let index_key = record.index_key();
            if sub_idx.get(index_key.as_str())?.is_some() {
                return Err(DbError::SubdomainConflict.into());
            }
            let encoded = serde_json::to_vec(record)?;
            accounts.insert(record.username.as_str(), encoded.as_slice())?;
            token_idx.insert(&record.token_hash, record.username.as_str())?;
            sub_idx.insert(index_key.as_str(), record.username.as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn get_by_username(&self, username: &str) -> Result<Option<AccountRecord>> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS)?;
        match accounts.get(username)? {
            Some(val) => Ok(Some(serde_json::from_slice(val.value())?)),
            None => Ok(None),
        }
    }

    /// Looks up an account by subdomain index key (see [`subdomain_index_key`]).
    pub fn get_by_subdomain(&self, subdomain: &str) -> Result<Option<AccountRecord>> {
        let read_txn = self.db.begin_read()?;
        let sub_idx = read_txn.open_table(SUBDOMAIN_INDEX)?;
        let Some(username_val) = sub_idx.get(subdomain)? else {
            return Ok(None);
        };
        let accounts = read_txn.open_table(ACCOUNTS)?;
        match accounts.get(username_val.value())? {
            Some(val) => Ok(Some(serde_json::from_slice(val.value())?)),
            None => Ok(None),
        }
    }

    pub fn authenticate_bearer(&self, token: &str) -> Result<Option<AccountRecord>> {
        let digest = hash_token(token);
        let read_txn = self.db.begin_read()?;
        let token_idx = read_txn.open_table(TOKEN_INDEX)?;
        let Some(username_val) = token_idx.get(&digest)? else {
            return Ok(None);
        };
        let username = username_val.value();
        let accounts = read_txn.open_table(ACCOUNTS)?;
        let Some(acc_val) = accounts.get(username)? else {
            return Ok(None);
        };
        let record: AccountRecord = serde_json::from_slice(acc_val.value())?;
        if !constant_time_hash_eq(&record.token_hash, &digest) {
            return Ok(None);
        }
        Ok(Some(record))
    }

    pub fn authenticate_user_key(
        &self,
        username: &str,
        api_key: &str,
    ) -> Result<Option<AccountRecord>> {
        let Some(record) = self.get_by_username(username)? else {
            return Ok(None);
        };
        let digest = hash_token(api_key);
        if !constant_time_hash_eq(&record.token_hash, &digest) {
            return Ok(None);
        }
        Ok(Some(record))
    }

    pub fn update_account<F>(&self, username: &str, f: F) -> Result<AccountRecord>
    where
        F: FnOnce(&mut AccountRecord) -> Result<()>,
    {
        let write_txn = self.db.begin_write()?;
        let updated = {
            let mut accounts = write_txn.open_table(ACCOUNTS)?;
            let existing_bytes = accounts
                .get(username)?
                .ok_or(DbError::NotFound)?
                .value()
                .to_vec();
            let mut record: AccountRecord = serde_json::from_slice(&existing_bytes)?;
            f(&mut record)?;
            let encoded = serde_json::to_vec(&record)?;
            accounts.insert(username, encoded.as_slice())?;
            record
        };
        write_txn.commit()?;
        Ok(updated)
    }

    pub fn touch_last_used(&self, username: &str, ts: u64) -> Result<()> {
        let _ = self.update_account(username, |rec| {
            rec.last_used_at = ts;
            Ok(())
        })?;
        Ok(())
    }

    pub fn list_expired(&self, now: u64, ttl_secs: u64) -> Result<Vec<AccountRecord>> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS)?;
        let mut expired = Vec::new();
        for entry in accounts.iter()? {
            let (_k, v) = entry?;
            let rec: AccountRecord = serde_json::from_slice(v.value())?;
            if now.saturating_sub(rec.last_used_at) > ttl_secs {
                expired.push(rec);
            }
        }
        Ok(expired)
    }

    pub fn delete_account(&self, username: &str) -> Result<bool> {
        let write_txn = self.db.begin_write()?;
        let existed = {
            let mut accounts = write_txn.open_table(ACCOUNTS)?;
            let mut token_idx = write_txn.open_table(TOKEN_INDEX)?;
            let mut sub_idx = write_txn.open_table(SUBDOMAIN_INDEX)?;

            if let Some(existing) = accounts.remove(username)? {
                let rec: AccountRecord = serde_json::from_slice(existing.value())?;
                let _ = token_idx.remove(&rec.token_hash)?;
                let _ = sub_idx.remove(rec.index_key().as_str())?;
                true
            } else {
                false
            }
        };
        write_txn.commit()?;
        Ok(existed)
    }

    pub fn count_accounts(&self) -> Result<usize> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS)?;
        Ok(accounts.len()? as usize)
    }

    pub fn list_all(&self) -> Result<Vec<AccountRecord>> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS)?;
        let mut out = Vec::new();
        for entry in accounts.iter()? {
            let (_k, v) = entry?;
            let rec: AccountRecord = serde_json::from_slice(v.value())?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Checks a subdomain index key (see [`subdomain_index_key`]).
    pub fn subdomain_exists(&self, subdomain: &str) -> Result<bool> {
        let read_txn = self.db.begin_read()?;
        let sub_idx = read_txn.open_table(SUBDOMAIN_INDEX)?;
        Ok(sub_idx.get(subdomain)?.is_some())
    }

    pub fn check_ready(&self) -> Result<()> {
        let _ = self.count_accounts()?;
        Ok(())
    }

    /// Helper ensuring a record wasn't tampered with in tests
    #[allow(dead_code)]
    pub fn ensure_consistent(&self) -> Result<()> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS)?;
        let token_idx = read_txn.open_table(TOKEN_INDEX)?;
        let sub_idx = read_txn.open_table(SUBDOMAIN_INDEX)?;
        if accounts.len()? != token_idx.len()? || accounts.len()? != sub_idx.len()? {
            bail!("index count mismatch");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(username: &str, subdomain: &str, base_domain: Option<&str>) -> AccountRecord {
        AccountRecord {
            username: username.into(),
            subdomain: subdomain.into(),
            token_hash: hash_token(username),
            ip: "192.168.1.1".parse().unwrap(),
            wildcard: false,
            host_record_id: None,
            wildcard_record_id: None,
            txt_records: Vec::new(),
            cached_cert: None,
            created_at: 1,
            last_used_at: 1,
            base_domain: base_domain.map(str::to_string),
        }
    }

    #[test]
    fn legacy_record_without_base_domain_deserializes() {
        // JSON exactly as written by v0.2.0 (no `base_domain` field)
        let legacy = r#"{"username":"u1","subdomain":"quiet-otter-1a2b","token_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"ip":"192.168.1.5","wildcard":false,"host_record_id":"h1","wildcard_record_id":null,"txt_records":[],"cached_cert":null,"created_at":10,"last_used_at":20}"#;
        let rec: AccountRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(rec.base_domain, None);
        assert_eq!(rec.domain("iot.hexe.monster"), "iot.hexe.monster");
        assert_eq!(
            rec.hostname("iot.hexe.monster"),
            "quiet-otter-1a2b.iot.hexe.monster"
        );
        assert_eq!(rec.index_key(), "quiet-otter-1a2b");
        // Default-domain records keep serializing without the new field
        assert!(!serde_json::to_string(&rec).unwrap().contains("base_domain"));
    }

    #[test]
    fn same_label_allowed_once_per_base_domain() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = AccountStore::open(&dir.path().join("state.redb")).unwrap();
        store
            .create_account(&record("a", "mqtt", None), 10)
            .unwrap();
        store
            .create_account(&record("b", "mqtt", Some("lan.hexe.monster")), 10)
            .unwrap();
        let dup = store
            .create_account(&record("c", "mqtt", Some("lan.hexe.monster")), 10)
            .unwrap_err();
        assert!(matches!(
            dup.downcast_ref::<DbError>(),
            Some(DbError::SubdomainConflict)
        ));
        assert!(store.subdomain_exists("mqtt.lan.hexe.monster").unwrap());
        assert_eq!(
            store
                .get_by_subdomain("mqtt.lan.hexe.monster")
                .unwrap()
                .unwrap()
                .username,
            "b"
        );
        assert!(store.delete_account("b").unwrap());
        assert!(!store.subdomain_exists("mqtt.lan.hexe.monster").unwrap());
        assert!(store.subdomain_exists("mqtt").unwrap());
        store.ensure_consistent().unwrap();
    }
}
