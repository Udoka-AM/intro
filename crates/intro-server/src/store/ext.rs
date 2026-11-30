//! Storage for the optional modes: split-mode shares and tickets
//! (SPEC § 20) and epoch certificates and released secrets (SPEC § 21).
//!
//! Kept in their own tables, apart from v0 entries: serving a share is one
//! transaction under the store mutex, like v0 single serving.

use intro_core::epoch::{EpochCert, EpochStatus, MAX_EPOCHS_LISTED};
use intro_core::handle::handle_id;
use intro_core::params::SEALED_LEN;
use intro_core::split::{DoubleServeEvidence, Role, Share, Ticket, TICKET_LEN};
use intro_core::wire::ErrorCode;
use intro_core::wire_ext::{SplitStatusInfo, SplitUpload};
use rusqlite::{params, Connection, OptionalExtension};

use super::{internal, Store};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS split_handles (
    handle_id  BLOB PRIMARY KEY,
    vk         BLOB NOT NULL,
    role       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS split_shares (
    handle_id   BLOB NOT NULL,
    slot        BLOB NOT NULL,
    upload_seq  INTEGER NOT NULL,
    share       BLOB,
    peer_id     BLOB NOT NULL,
    peer_pubkey BLOB NOT NULL,
    served      INTEGER NOT NULL DEFAULT 0,
    served_seq  INTEGER,
    ticket      BLOB,
    PRIMARY KEY (handle_id, slot)
);
CREATE INDEX IF NOT EXISTS split_unserved ON split_shares (handle_id, served, upload_seq);
CREATE TABLE IF NOT EXISTS split_conflicts (
    handle_id BLOB NOT NULL,
    slot      BLOB NOT NULL,
    first     BLOB NOT NULL,
    second    BLOB NOT NULL,
    PRIMARY KEY (handle_id, slot, second)
);
CREATE TABLE IF NOT EXISTS epochs (
    handle_id BLOB NOT NULL,
    epoch     INTEGER NOT NULL,
    cert      BLOB NOT NULL,
    secret    BLOB,
    PRIMARY KEY (handle_id, epoch)
);
";

/// The outcome of redeeming a ticket at operator 2. SPEC § 20.
#[derive(Debug)]
pub enum Redeem {
    /// The share, served for the first and only time.
    Share(Box<Share>),
    /// The slot was already redeemed, by this ticket. If it differs from
    /// the one presented, the pair is now stored as evidence.
    Used(Ticket),
}

fn ticket_of(b: Vec<u8>) -> Result<Ticket, ErrorCode> {
    let b: [u8; TICKET_LEN] = b.try_into().map_err(internal)?;
    Ok(Ticket::from_bytes(&b))
}

fn role_in(c: &Connection, hid: &[u8; 32]) -> Result<Option<Role>, ErrorCode> {
    let r: Option<u8> = c
        .query_row(
            "SELECT role FROM split_handles WHERE handle_id = ?1",
            params![&hid[..]],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?;
    r.map(|b| Role::from_byte(b).ok_or(ErrorCode::Internal))
        .transpose()
}

fn next_seq(c: &Connection, hid: &[u8; 32]) -> Result<i64, ErrorCode> {
    c.query_row(
        "SELECT COALESCE(MAX(served_seq), 0) + 1 FROM split_shares WHERE handle_id = ?1",
        params![&hid[..]],
        |r| r.get(0),
    )
    .map_err(internal)
}

fn split_remaining(c: &Connection, hid: &[u8; 32]) -> Result<u32, ErrorCode> {
    c.query_row(
        "SELECT COUNT(*) FROM split_shares WHERE handle_id = ?1 AND served = 0",
        params![&hid[..]],
        |r| r.get(0),
    )
    .map_err(internal)
}

impl Store {
    /// Stores a verified split upload. Append-only per slot: a slot this
    /// operator has ever held for the handle, served or not, is refused
    /// with SlotReused, and so is a slot repeated within the upload,
    /// because a second share under one mask would leak `sealed ⊕ sealed'`.
    /// The whole upload is then refused. A handle keeps one role at an
    /// operator. Returns the unserved count. SPEC § 20.
    pub fn split_upload(&self, u: &SplitUpload, max_entries: u32) -> Result<u32, ErrorCode> {
        let hid = handle_id(&u.vk);
        let count = u32::try_from(u.shares.len()).map_err(internal)?;
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        if role_in(&tx, &hid)?.is_some_and(|r| r != u.role) {
            return Err(ErrorCode::BadRequest);
        }
        let total: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM split_shares WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if total.saturating_add(count) > max_entries {
            return Err(ErrorCode::TooMany);
        }
        tx.execute(
            "INSERT OR IGNORE INTO split_handles (handle_id, vk, role) VALUES (?1, ?2, ?3)",
            params![&hid[..], &u.vk[..], u.role as u8],
        )
        .map_err(internal)?;
        let mut seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(upload_seq), 0) FROM split_shares WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .map_err(internal)?;
        for (slot, s) in &u.shares {
            seq += 1;
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO split_shares
                     (handle_id, slot, upload_seq, share, peer_id, peer_pubkey)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        &hid[..],
                        &slot[..],
                        seq,
                        &s[..],
                        &u.peer_id[..],
                        &u.peer_pubkey[..]
                    ],
                )
                .map_err(internal)?;
            if n != 1 {
                // Dropping `tx` rolls the whole upload back.
                return Err(ErrorCode::SlotReused);
            }
        }
        let remaining = split_remaining(&tx, &hid)?;
        tx.commit().map_err(internal)?;
        Ok(remaining)
    }

    /// The handle's split-mode role here, if any. SPEC § 20.
    pub fn split_role(&self, hid: &[u8; 32]) -> Result<Option<Role>, ErrorCode> {
        role_in(&self.conn(), hid)
    }

    /// Operator 1: serves the oldest unserved share (upload order), with
    /// the ticket `issue(slot, redeemer)` returns, atomically. The share is
    /// erased and the ticket kept. SPEC § 20.
    pub fn split_take_first(
        &self,
        hid: &[u8; 32],
        issue: impl FnOnce([u8; 32], [u8; 32]) -> Ticket,
    ) -> Result<(Box<Share>, Ticket), ErrorCode> {
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        if role_in(&tx, hid)? != Some(Role::First) {
            return Err(ErrorCode::UnknownHandle);
        }
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT slot, share, peer_id FROM split_shares WHERE handle_id = ?1 AND served = 0
                 ORDER BY upload_seq LIMIT 1",
                params![&hid[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(internal)?;
        let Some((slot, share, peer)) = row else {
            return Err(ErrorCode::Exhausted);
        };
        let slot: [u8; 32] = slot.try_into().map_err(internal)?;
        let peer: [u8; 32] = peer.try_into().map_err(internal)?;
        let ticket = issue(slot, peer);
        let seq = next_seq(&tx, hid)?;
        let changed = tx
            .execute(
                "UPDATE split_shares SET served = 1, share = NULL, served_seq = ?3, ticket = ?4
                 WHERE handle_id = ?1 AND slot = ?2 AND served = 0",
                params![&hid[..], &slot[..], seq, &ticket.to_bytes()[..]],
            )
            .map_err(internal)?;
        if changed != 1 {
            return Err(ErrorCode::Internal);
        }
        tx.commit().map_err(internal)?;
        let share: [u8; SEALED_LEN] = share.try_into().map_err(internal)?;
        Ok((Box::new(share), ticket))
    }

    /// Operator 2: serves the share for the ticket's slot if the ticket
    /// verifies under the issuer key the recipient registered and the slot
    /// is unredeemed. A redeemed slot is never served again, even for the
    /// same ticket; a different valid ticket is stored as evidence.
    /// SPEC § 20.
    pub fn split_redeem(&self, t: &Ticket) -> Result<Redeem, ErrorCode> {
        let hid = t.handle_id;
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        if role_in(&tx, &hid)? != Some(Role::Second) {
            return Err(ErrorCode::UnknownHandle);
        }
        type Row = (Option<Vec<u8>>, Vec<u8>, Vec<u8>, bool, Option<Vec<u8>>);
        let row: Option<Row> = tx
            .query_row(
                "SELECT share, peer_id, peer_pubkey, served, ticket FROM split_shares
                 WHERE handle_id = ?1 AND slot = ?2",
                params![&hid[..], &t.slot[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(internal)?;
        let Some((share, peer_id, peer_pubkey, served, earlier)) = row else {
            return Err(ErrorCode::BadRequest);
        };
        let peer_pubkey: [u8; 32] = peer_pubkey.try_into().map_err(internal)?;
        if peer_id[..] != t.issuer[..] || !t.verify(&peer_pubkey) {
            return Err(ErrorCode::BadSignature);
        }
        if served {
            let earlier = ticket_of(earlier.ok_or(ErrorCode::Internal)?)?;
            if earlier != *t {
                tx.execute(
                    "INSERT OR IGNORE INTO split_conflicts (handle_id, slot, first, second)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        &hid[..],
                        &t.slot[..],
                        &earlier.to_bytes()[..],
                        &t.to_bytes()[..]
                    ],
                )
                .map_err(internal)?;
                tx.commit().map_err(internal)?;
            }
            return Ok(Redeem::Used(earlier));
        }
        let seq = next_seq(&tx, &hid)?;
        tx.execute(
            "UPDATE split_shares SET served = 1, share = NULL, served_seq = ?3, ticket = ?4
             WHERE handle_id = ?1 AND slot = ?2 AND served = 0",
            params![&hid[..], &t.slot[..], seq, &t.to_bytes()[..]],
        )
        .map_err(internal)?;
        tx.commit().map_err(internal)?;
        let share: [u8; SEALED_LEN] = share
            .ok_or(ErrorCode::Internal)?
            .try_into()
            .map_err(internal)?;
        Ok(Redeem::Share(Box::new(share)))
    }

    /// The handle's split-mode state, for its owner. SPEC § 20.
    pub fn split_status(&self, vk: &[u8; 32]) -> Result<SplitStatusInfo, ErrorCode> {
        let hid = handle_id(vk);
        let db = self.conn();
        let Some(role) = role_in(&db, &hid)? else {
            return Err(ErrorCode::UnknownHandle);
        };
        let held: u32 = db
            .query_row(
                "SELECT COUNT(*) FROM split_shares WHERE handle_id = ?1",
                params![&hid[..]],
                |r| r.get(0),
            )
            .map_err(internal)?;
        let mut stmt = db
            .prepare(
                "SELECT slot FROM split_shares WHERE handle_id = ?1 AND served = 1
                 ORDER BY served_seq",
            )
            .map_err(internal)?;
        let served = stmt
            .query_map(params![&hid[..]], |r| r.get::<_, Vec<u8>>(0))
            .map_err(internal)?
            .map(|r| r.map_err(internal)?.try_into().map_err(internal))
            .collect::<Result<Vec<[u8; 32]>, ErrorCode>>()?;
        let mut stmt = db
            .prepare(
                "SELECT first, second FROM split_conflicts WHERE handle_id = ?1
                 ORDER BY rowid",
            )
            .map_err(internal)?;
        let conflicts = stmt
            .query_map(params![&hid[..]], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(internal)?
            .map(|r| {
                let (a, b) = r.map_err(internal)?;
                Ok(DoubleServeEvidence {
                    first: ticket_of(a)?,
                    second: ticket_of(b)?,
                })
            })
            .collect::<Result<Vec<_>, ErrorCode>>()?;
        Ok(SplitStatusInfo {
            role,
            held,
            remaining: split_remaining(&db, &hid)?,
            served,
            conflicts,
        })
    }

    /// Stores a verified epoch certificate, and the epoch's secret if
    /// given. A different certificate for a stored epoch is refused.
    /// Returns whether the epoch is released. SPEC § 21.
    pub fn epoch_publish(
        &self,
        hid: &[u8; 32],
        cert: &EpochCert,
        secret: Option<&[u8; 32]>,
    ) -> Result<bool, ErrorCode> {
        let mut db = self.conn();
        let tx = db.transaction().map_err(internal)?;
        let stored: Option<(Vec<u8>, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT cert, secret FROM epochs WHERE handle_id = ?1 AND epoch = ?2",
                params![&hid[..], cert.epoch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(internal)?;
        let mut released = false;
        match stored {
            Some((c, _)) if c[..] != cert.to_bytes()[..] => return Err(ErrorCode::IndexOverlap),
            Some((_, s)) => released = s.is_some(),
            None => {
                tx.execute(
                    "INSERT INTO epochs (handle_id, epoch, cert) VALUES (?1, ?2, ?3)",
                    params![&hid[..], cert.epoch, &cert.to_bytes()[..]],
                )
                .map_err(internal)?;
            }
        }
        if let Some(s) = secret {
            tx.execute(
                "UPDATE epochs SET secret = ?3 WHERE handle_id = ?1 AND epoch = ?2",
                params![&hid[..], cert.epoch, &s[..]],
            )
            .map_err(internal)?;
            released = true;
        }
        tx.commit().map_err(internal)?;
        Ok(released)
    }

    /// The handle's most recent epochs, oldest first. SPEC § 21.
    pub fn epochs(&self, hid: &[u8; 32]) -> Result<Vec<EpochStatus>, ErrorCode> {
        let db = self.conn();
        let mut stmt = db
            .prepare(
                "SELECT cert, secret FROM epochs WHERE handle_id = ?1
                 ORDER BY epoch DESC LIMIT ?2",
            )
            .map_err(internal)?;
        let mut out = stmt
            .query_map(params![&hid[..], MAX_EPOCHS_LISTED as i64], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .map_err(internal)?
            .map(|r| {
                let (c, s) = r.map_err(internal)?;
                Ok(EpochStatus {
                    cert: EpochCert::from_bytes(&c.try_into().map_err(internal)?),
                    released: s.map(|s| s.try_into().map_err(internal)).transpose()?,
                })
            })
            .collect::<Result<Vec<_>, ErrorCode>>()?;
        out.reverse();
        Ok(out)
    }
}
