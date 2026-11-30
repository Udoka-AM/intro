//! Epoch subkeys on the wallet side: publishing certificates, releasing
//! secrets, and fetching epoch-signed addresses. SPEC § 21.

use intro_core::epoch::{
    entry_epoch, epoch_end, epoch_of, open_unverified, verify_epoch_entry, EpochStatus,
};
use intro_core::pow;
use intro_core::wire::{Fetch, Request, Response};
use intro_core::wire_ext::{EpochPublish, ExtRequest, ExtResponse};
use intro_core::{Handle, IntroKeys, SignedEntry};
use zunker_client::ServerEntry;

use super::{Client, ClientError, FetchError, Fetched, Published, RecipientState};

impl Client {
    /// Publishes epoch `epoch`'s certificate at `op`, and its secret when
    /// `release` is set. Returns whether `op` now publishes the secret.
    /// SPEC § 21.
    pub async fn publish_epoch_cert(
        &self,
        keys: &IntroKeys,
        op: &ServerEntry,
        epoch: u32,
        release: bool,
        now_hours: u32,
    ) -> Result<bool, ClientError> {
        let secret = release.then(|| keys.epoch_key(epoch).to_bytes());
        let req = EpochPublish::sign(
            keys.signing_key(),
            op.server_id,
            now_hours,
            keys.epoch_cert(epoch),
            secret,
        );
        match self.call_ext(op, &ExtRequest::EpochPublish(req)).await? {
            ExtResponse::EpochAccepted { released } => Ok(released),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// What `op` publishes about a handle's epochs. Public. SPEC § 21.
    pub async fn epoch_info(
        &self,
        op: &ServerEntry,
        handle_id: &[u8; 32],
    ) -> Result<Vec<EpochStatus>, ClientError> {
        match self
            .call_ext(op, &ExtRequest::EpochQuery(*handle_id))
            .await?
        {
            ExtResponse::EpochInfo(l) => Ok(l),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// Releases every ended epoch up to `last_epoch` at each operator that
    /// holds a certificate for it. Returns `(server_id, epoch)` for each
    /// release accepted. SPEC § 21.
    pub async fn release_epochs(
        &self,
        keys: &IntroKeys,
        last_epoch: u32,
        now_hours: u32,
    ) -> Vec<([u8; 32], u32)> {
        let hid = keys.handle().id();
        let mut out = Vec::new();
        for op in self.operators_for(&hid) {
            let Ok(list) = self.epoch_info(op, &hid).await else {
                continue;
            };
            for st in list {
                let e = st.cert.epoch;
                if e <= last_epoch && st.released.is_none() {
                    if let Ok(true) = self.publish_epoch_cert(keys, op, e, true, now_hours).await {
                        out.push((op.server_id, e));
                    }
                }
            }
        }
        out
    }

    /// Publishes `count` entries signed by the current epoch's key, as
    /// [`Client::publish`] does, after publishing the epoch certificate at
    /// each operator that gets entries. Expiry is capped at the epoch's end.
    /// SPEC § 21.
    pub async fn publish_epoch_entries(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        count: u32,
        replicas: usize,
        expiry_hours: u32,
        now_hours: u32,
    ) -> Result<Vec<Published>, ClientError> {
        let e = epoch_of(now_hours);
        let expiry = expiry_hours.min(epoch_end(e));
        let hid = keys.handle().id();
        // Certificates first, at the operators publish will most likely
        // pick, so no entry is served before its certificate is there.
        let mut certified = Vec::new();
        for op in self.operators_for(&hid) {
            if certified.len() == replicas {
                break;
            }
            if self
                .publish_epoch_cert(keys, op, e, false, now_hours)
                .await
                .is_ok()
            {
                certified.push(op.server_id);
            }
        }
        let seal = |j| {
            keys.sealed_epoch_entry(j, expiry)
                .expect("expiry is after the epoch's start")
        };
        let out = self
            .publish_sealed(keys, state, count, replicas, &seal, now_hours)
            .await?;
        for p in &out {
            if !certified.contains(&p.server_id) {
                if let Some(op) = self.entry_by_id(&p.server_id) {
                    self.publish_epoch_cert(keys, op, e, false, now_hours)
                        .await?;
                }
            }
        }
        Ok(out)
    }

    /// Checks an epoch-signed entry against the certificate `op` publishes
    /// for its epoch. SPEC § 21.
    pub(super) async fn verify_epoch_at(
        &self,
        op: &ServerEntry,
        handle: &Handle,
        entry: &SignedEntry,
        now_hours: u32,
    ) -> Result<(), String> {
        let e = entry_epoch(entry.entry.expiry_hours).ok_or("entry has expired")?;
        let list = self
            .epoch_info(op, &handle.id())
            .await
            .map_err(|x| x.to_string())?;
        let st = list
            .iter()
            .find(|s| s.cert.epoch == e)
            .ok_or("no certificate for the entry's epoch")?;
        verify_epoch_entry(handle, entry, st, now_hours).map_err(|x| x.to_string())
    }

    /// Fetches one fresh epoch-signed address: as [`Client::fetch_address`],
    /// but the entry is checked against the certificate of its epoch, which
    /// must not be released (SPEC § 21).
    pub async fn fetch_epoch_address(
        &self,
        handle: &Handle,
        now_secs: u64,
    ) -> Result<Fetched, FetchError> {
        let hid = handle.id();
        let hour = (now_secs / 3600) as u32;
        let mut attempts = Vec::new();
        for op in self.operators_for(&hid) {
            let mut start = [0u8; 8];
            getrandom::fill(&mut start).expect("OS randomness");
            let nonce = pow::solve(
                &op.server_id,
                &hid,
                hour,
                self.pow_bits,
                u64::from_le_bytes(start),
            );
            let req = Request::Fetch(Fetch {
                handle_id: hid,
                hour,
                nonce,
            });
            let why = match self.call(op, &req).await {
                Ok(Response::Address(sealed)) => match open_unverified(handle, &sealed) {
                    Ok(entry) => match self.verify_epoch_at(op, handle, &entry, hour).await {
                        Ok(()) => {
                            return Ok(Fetched {
                                entry,
                                server_id: op.server_id,
                            })
                        }
                        Err(e) => format!("invalid entry: {e}"),
                    },
                    Err(e) => format!("invalid entry: {e}"),
                },
                Ok(_) => ClientError::BadResponse.to_string(),
                Err(e) => e.to_string(),
            };
            attempts.push((op.server_id, why));
        }
        Err(FetchError { attempts })
    }
}
