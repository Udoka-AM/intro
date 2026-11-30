//! SQLite storage of sealed entries, served at most once. SPEC § Single
//! serving.
//!
//! Serving is one transaction under a mutex: select the lowest unserved
//! index, mark it served and erase its blob. A served entry is never
//! returned again, including after a restart.

use std::path::Path;
use std::sync::Mutex;

use intro_core::handle::handle_id;
use intro_core::params::SEALED_LEN;
use intro_core::wire::{ErrorCode, StatusInfo, Upload};
use rusqlite::{params, Connection, OptionalExtension};

mod ext;
pub use ext::Redeem;

/// The server's database.
pub struct Store {
    db: Mutex<Connection>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS handles (
    handle_id  BLOB PRIMARY KEY,
    vk         BLOB NOT NULL,
    next_index INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    handle_id  BLOB NOT NULL,
    idx        INTEGER NOT NULL,
    sealed     BLOB,
    served     INTEGER NOT NULL DEFAULT 0,
    served_seq INTEGER,
    PRIMARY KEY (handle_id, idx)
);
CREATE INDEX IF NOT EXISTS unserved ON entries (handle_id, served, idx);
CREATE TABLE IF NOT EXISTS pow_seen (
    handle_id BLOB NOT NULL,
    hour      INTEGER NOT NULL,
    nonce     INTEGER NOT NULL,
    PRIMARY KEY (handle_id, hour, nonce)
);
";

fn internal<E>(_: E) -> ErrorCode {
    ErrorCode::Internal
}

impl Store {
    /// Opens (creating if needed) the database at `path`; `:memory:` for a
    /// throwaway one. Spec: none (storage).
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = if path.as_os_str() == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(ext::SCHEMA)?;
        Ok(Store { db: Mutex::new(db) })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores a verified upload. Indices must start at or after the
    /// handle's `next_index` (append only), so an index can never be
    /// uploaded twice, and the handle's total stays within `max_entries`.
    /// Returns the unserved count. SPEC § Upload.
    pub fn upload(&self, u: &Upload, max_entries: u32) -> Result<u32, ErrorCode> {
        let hid = handle_id(&u.vk);
        let count = u32::try_from(u.entries.len()).map_err(internal)?;
        let end = u
            .first_index
            .checked_add(count)
            .ok_or(ErrorCode::BadRequest)?;
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        let next: Option<u32> = tx
            .query_row(
                "SELECT next_index FROM handles WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(internal)?;
        if next.is_some_and(|n| u.first_index < n) {
            return Err(ErrorCode::IndexOverlap);
        }
        let total: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if total.saturating_add(count) > max_entries {
            return Err(ErrorCode::TooMany);
        }
        tx.execute(
            "INSERT INTO handles (handle_id, vk, next_index) VALUES (?1, ?2, ?3)
             ON CONFLICT(handle_id) DO UPDATE SET next_index = ?3",
            params![&hid[..], &u.vk[..], end],
        )
        .map_err(internal)?;
        for (k, e) in u.entries.iter().enumerate() {
            tx.execute(
                "INSERT INTO entries (handle_id, idx, sealed) VALUES (?1, ?2, ?3)",
                params![&hid[..], u.first_index + k as u32, &e[..]],
            )
            .map_err(internal)?;
        }
        let remaining = Self::remaining_in(&tx, &hid)?;
        tx.commit().map_err(internal)?;
        Ok(remaining)
    }

    fn remaining_in(c: &Connection, hid: &[u8; 32]) -> Result<u32, ErrorCode> {
        c.query_row(
            "SELECT COUNT(*) FROM entries WHERE handle_id = ?1 AND served = 0",
            params![&hid[..]],
            |r| r.get(0),
        )
        .map_err(internal)
    }

    /// Whether the handle has ever uploaded here. Spec: SPEC § Fetch.
    pub fn knows(&self, hid: &[u8; 32]) -> Result<bool, ErrorCode> {
        self.conn()
            .query_row(
                "SELECT 1 FROM handles WHERE handle_id = ?1",
                params![&hid[..]],
                |_| Ok(()),
            )
            .optional()
            .map(|o| o.is_some())
            .map_err(internal)
    }

    /// Serves the lowest unserved entry and marks it served, atomically.
    /// SPEC § Single serving.
    pub fn take(&self, hid: &[u8; 32]) -> Result<Box<[u8; SEALED_LEN]>, ErrorCode> {
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        let row: Option<(u32, Vec<u8>)> = tx
            .query_row(
                "SELECT idx, sealed FROM entries WHERE handle_id = ?1 AND served = 0
                 ORDER BY idx LIMIT 1",
                params![&hid[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(internal)?;
        let Some((idx, blob)) = row else {
            return Err(ErrorCode::Exhausted);
        };
        let seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(served_seq), 0) + 1 FROM entries WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .map_err(internal)?;
        let changed = tx
            .execute(
                "UPDATE entries SET served = 1, sealed = NULL, served_seq = ?3
                 WHERE handle_id = ?1 AND idx = ?2 AND served = 0",
                params![&hid[..], idx, seq],
            )
            .map_err(internal)?;
        if changed != 1 {
            return Err(ErrorCode::Internal);
        }
        tx.commit().map_err(internal)?;
        let sealed: [u8; SEALED_LEN] = blob.try_into().map_err(internal)?;
        Ok(Box::new(sealed))
    }

    /// The handle's state, for its owner. SPEC § Refill.
    pub fn status(&self, vk: &[u8; 32]) -> Result<StatusInfo, ErrorCode> {
        let hid = handle_id(vk);
        let db = self.conn();
        let next: Option<u32> = db
            .query_row(
                "SELECT next_index FROM handles WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(internal)?;
        let Some(next_index) = next else {
            return Err(ErrorCode::UnknownHandle);
        };
        let mut stmt = db
            .prepare(
                "SELECT idx FROM entries WHERE handle_id = ?1 AND served = 1 ORDER BY served_seq",
            )
            .map_err(internal)?;
        let served = stmt
            .query_map(params![&hid[..]], |r| r.get(0))
            .map_err(internal)?
            .collect::<Result<Vec<u32>, _>>()
            .map_err(internal)?;
        Ok(StatusInfo {
            next_index,
            remaining: Self::remaining_in(&db, &hid)?,
            served,
        })
    }

    /// Records a proof-of-work nonce; false if it was already used. Forgets
    /// nonces older than `oldest_hour`. SPEC § Denial of service.
    pub fn record_pow(
        &self,
        hid: &[u8; 32],
        hour: u32,
        nonce: u64,
        oldest_hour: u32,
    ) -> Result<bool, ErrorCode> {
        let db = self.conn();
        db.execute("DELETE FROM pow_seen WHERE hour < ?1", params![oldest_hour])
            .map_err(internal)?;
        let n = db
            .execute(
                "INSERT OR IGNORE INTO pow_seen (handle_id, hour, nonce) VALUES (?1, ?2, ?3)",
                params![&hid[..], hour, nonce as i64],
            )
            .map_err(internal)?;
        Ok(n == 1)
    }
}
