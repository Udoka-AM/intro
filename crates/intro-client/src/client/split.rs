//! Split mode on the wallet side: publishing shares to operator pairs,
//! fetching with a ticket, and collecting double-serve evidence. SPEC § 20.

use std::collections::HashMap;

use intro_core::epoch::open_unverified;
use intro_core::params::MAX_BATCH;
use intro_core::pow;
use intro_core::split::{xor, Role, Share, Ticket};
use intro_core::wire::{ErrorCode, Fetch};
use intro_core::wire_ext::{
    ExtRequest, ExtResponse, SplitStatusInfo, SplitStatusRequest, SplitUpload,
};
use intro_core::{EntryError, Handle, IntroKeys, SignedEntry};
use zunker_client::ServerEntry;
use zunker_core::signed_list::SignedList;

use super::{Client, ClientError, FetchError, Sealer};
use crate::state::{RecipientState, SplitRange};

/// `server_id → operator_pubkey` for every operator with a real key in the
/// signed Server List. Legacy entries (all-zero key) cannot sign tickets.
pub type OperatorKeys = HashMap<[u8; 32], [u8; 32]>;

/// The operator keys of a verified signed list (for example the list
/// store's current one). SPEC § 20.
pub fn operator_keys(list: &SignedList) -> OperatorKeys {
    list.body()
        .entries
        .iter()
        .filter(|e| !e.is_legacy())
        .map(|e| (e.server_id, e.operator_pubkey))
        .collect()
}

/// One pair's part of a split publish.
#[derive(Debug, PartialEq, Eq)]
pub struct SplitPublished {
    /// Operator 1.
    pub first_op: [u8; 32],
    /// Operator 2.
    pub second_op: [u8; 32],
    /// First index uploaded.
    pub first: u32,
    /// Entries uploaded.
    pub count: u32,
}

/// A verified address fetched in split mode.
pub struct SplitFetched {
    /// The entry, opened from both shares and verified.
    pub entry: SignedEntry,
    /// The ticket that redeemed it.
    pub ticket: Ticket,
}

/// Why redeeming a ticket at operator 2 failed.
#[derive(Debug)]
pub enum SplitFetchError {
    /// Operator 2 unreachable or refusing.
    Client(ClientError),
    /// The slot was already redeemed, by `earlier`. If `earlier` differs
    /// from the ticket presented, operator 2 now holds evidence that
    /// operator 1 issued two tickets for one slot.
    TicketUsed {
        /// The ticket operator 2 honoured.
        earlier: Box<Ticket>,
    },
    /// The ticket names an operator that is not in the list.
    UnknownRedeemer,
    /// The two shares combined into something that is not a valid entry.
    Invalid(String),
}

impl std::fmt::Display for SplitFetchError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SplitFetchError::Client(e) => write!(f, "operator 2: {e}"),
            SplitFetchError::TicketUsed { .. } => f.write_str("ticket's slot already redeemed"),
            SplitFetchError::UnknownRedeemer => f.write_str("ticket names an unlisted operator"),
            SplitFetchError::Invalid(e) => write!(f, "invalid entry: {e}"),
        }
    }
}

impl std::error::Error for SplitFetchError {}

impl Client {
    /// One request of the optional modes, one response, on a fresh stream.
    pub(super) async fn call_ext(
        &self,
        to: &ServerEntry,
        req: &ExtRequest,
    ) -> Result<ExtResponse, ClientError> {
        let bytes = self
            .transport
            .request(&to.onion, &req.encode(), true)
            .await
            .map_err(ClientError::Transport)?
            .ok_or(ClientError::NoResponse)?;
        match ExtResponse::decode(&bytes).ok_or(ClientError::BadResponse)? {
            ExtResponse::Error(c) => Err(ClientError::Refused(c)),
            r => Ok(r),
        }
    }

    pub(super) fn entry_by_id(&self, server_id: &[u8; 32]) -> Option<&ServerEntry> {
        self.operators
            .entries()
            .iter()
            .find(|e| &e.server_id == server_id)
    }

    /// Uploads one role's shares of indices `first..first+count` to `op`,
    /// in chunks, each under its slot. `peer` is the other operator's
    /// `(server_id, operator_pubkey)`. An operator refuses a slot it has
    /// held before (SlotReused), so a mask is never reused. SPEC § 20.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_split_shares(
        &self,
        keys: &IntroKeys,
        op: &ServerEntry,
        role: Role,
        peer: ([u8; 32], [u8; 32]),
        first: u32,
        count: u32,
        seal: &Sealer<'_>,
        now_hours: u32,
    ) -> Result<u32, ClientError> {
        let mut remaining = 0;
        let mut i = first;
        while i < first + count {
            let n = (first + count - i).min(MAX_BATCH as u32);
            let shares = (i..i + n)
                .map(|j| {
                    (
                        keys.slot(j),
                        keys.split_shares(j, &seal(j))[role as usize - 1],
                    )
                })
                .collect();
            let up = SplitUpload::sign(
                keys.signing_key(),
                op.server_id,
                role,
                peer.0,
                peer.1,
                now_hours,
                shares,
            );
            match self.call_ext(op, &ExtRequest::SplitUpload(up)).await? {
                ExtResponse::Uploaded { remaining: r } => remaining = r,
                _ => return Err(ClientError::BadResponse),
            }
            i += n;
        }
        Ok(remaining)
    }

    /// Publishes `count` fresh entries in split mode to each of `pairs`
    /// operator pairs, with disjoint index ranges. Pairs are formed in rank
    /// order: operator 1 is the next operator with a real key in `op_keys`,
    /// operator 2 the next operator after it. Operator 2 is uploaded to
    /// first, so operator 1 never serves a share whose other half is
    /// missing. A failed upload burns its indices; the failed operator is
    /// skipped. Records each pair's range in `state`. SPEC § 20.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_split(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        op_keys: &OperatorKeys,
        count: u32,
        pairs: usize,
        expiry_hours: u32,
        now_hours: u32,
    ) -> Result<Vec<SplitPublished>, ClientError> {
        let seal = |j| keys.sealed_entry(j, expiry_hours);
        self.publish_split_sealed(keys, state, op_keys, count, pairs, &seal, now_hours)
            .await
    }

    /// [`Client::publish_split`], sealing index `j` as `seal(j)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn publish_split_sealed(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        op_keys: &OperatorKeys,
        count: u32,
        pairs: usize,
        seal: &Sealer<'_>,
        now_hours: u32,
    ) -> Result<Vec<SplitPublished>, ClientError> {
        let hid = keys.handle().id();
        let mut out = Vec::new();
        let mut first_op: Option<(&ServerEntry, [u8; 32])> = None;
        for op in self.operators_for(&hid) {
            if out.len() == pairs {
                break;
            }
            let Some((a, a_key)) = first_op else {
                first_op = op_keys.get(&op.server_id).map(|k| (op, *k));
                continue;
            };
            let first = state.next_index;
            // Indices of a failed upload are never reused.
            state.next_index = first + count;
            let b_key = op_keys.get(&op.server_id).copied().unwrap_or([0; 32]);
            if let Err(e) = self
                .upload_split_shares(
                    keys,
                    op,
                    Role::Second,
                    (a.server_id, a_key),
                    first,
                    count,
                    seal,
                    now_hours,
                )
                .await
            {
                tracing::warn!(
                    "operator {}: {e}; trying the next",
                    &hex::encode(op.server_id)[..16]
                );
                continue;
            }
            if let Err(e) = self
                .upload_split_shares(
                    keys,
                    a,
                    Role::First,
                    (op.server_id, b_key),
                    first,
                    count,
                    seal,
                    now_hours,
                )
                .await
            {
                tracing::warn!(
                    "operator {}: {e}; trying the next",
                    &hex::encode(a.server_id)[..16]
                );
                first_op = None;
                continue;
            }
            state.split_ranges.push(SplitRange {
                first_op: hex::encode(a.server_id),
                second_op: hex::encode(op.server_id),
                first,
                count,
            });
            out.push(SplitPublished {
                first_op: a.server_id,
                second_op: op.server_id,
                first,
                count,
            });
            first_op = None;
        }
        if out.len() < pairs {
            return Err(ClientError::NotEnoughOperators);
        }
        Ok(out)
    }

    /// The handle's split-mode state at `op`, including any double-serve
    /// evidence operator 2 holds. SPEC § 20.
    pub async fn split_status(
        &self,
        keys: &IntroKeys,
        op: &ServerEntry,
        now_hours: u32,
    ) -> Result<SplitStatusInfo, ClientError> {
        let req = SplitStatusRequest::sign(keys.signing_key(), op.server_id, now_hours);
        match self.call_ext(op, &ExtRequest::SplitStatus(req)).await? {
            ExtResponse::SplitStatus(s) => Ok(s),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// Step 1 of a split fetch: operator 1's share and ticket, after proof
    /// of work. The ticket must name `op` and the handle. SPEC § 20.
    pub async fn split_fetch_first(
        &self,
        op: &ServerEntry,
        handle_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<(Box<Share>, Ticket), ClientError> {
        let hour = (now_secs / 3600) as u32;
        let mut start = [0u8; 8];
        getrandom::fill(&mut start).expect("OS randomness");
        let nonce = pow::solve(
            &op.server_id,
            handle_id,
            hour,
            self.pow_bits,
            u64::from_le_bytes(start),
        );
        let req = ExtRequest::SplitFetch(Fetch {
            handle_id: *handle_id,
            hour,
            nonce,
        });
        match self.call_ext(op, &req).await? {
            ExtResponse::Share1(s, t) if t.issuer == op.server_id && &t.handle_id == handle_id => {
                Ok((s, t))
            }
            _ => Err(ClientError::BadResponse),
        }
    }

    /// Step 2 of a split fetch: redeems `ticket` at the operator it names
    /// and checks the combined entry. SPEC § 20.
    pub async fn split_redeem(
        &self,
        handle: &Handle,
        share_1: &Share,
        ticket: &Ticket,
        now_secs: u64,
    ) -> Result<SplitFetched, SplitFetchError> {
        let op2 = self
            .entry_by_id(&ticket.redeemer)
            .ok_or(SplitFetchError::UnknownRedeemer)?;
        let share_2 = match self
            .call_ext(op2, &ExtRequest::SplitRedeem(*ticket))
            .await
            .map_err(SplitFetchError::Client)?
        {
            ExtResponse::Share2(s) => s,
            ExtResponse::TicketUsed(earlier) => {
                return Err(SplitFetchError::TicketUsed {
                    earlier: Box::new(earlier),
                })
            }
            _ => return Err(SplitFetchError::Client(ClientError::BadResponse)),
        };
        let sealed = xor(share_1, &share_2);
        let entry = self
            .verify_any(handle, &sealed, &[ticket.issuer, ticket.redeemer], now_secs)
            .await
            .map_err(SplitFetchError::Invalid)?;
        Ok(SplitFetched {
            entry,
            ticket: *ticket,
        })
    }

    /// Opens a sealed entry and accepts it under the handle key (§ 7) or,
    /// failing that, under a certified, unreleased epoch key published by
    /// one of `cert_ops` (§ 21).
    pub(super) async fn verify_any(
        &self,
        handle: &Handle,
        sealed: &[u8; intro_core::params::SEALED_LEN],
        cert_ops: &[[u8; 32]],
        now_secs: u64,
    ) -> Result<SignedEntry, String> {
        let hour = (now_secs / 3600) as u32;
        match SignedEntry::open(handle, sealed, hour) {
            Ok(e) => return Ok(e),
            Err(EntryError::Signature) => {}
            Err(e) => return Err(e.to_string()),
        }
        let entry = open_unverified(handle, sealed).map_err(|e| e.to_string())?;
        let mut why = "no epoch certificate".to_owned();
        for id in cert_ops {
            let Some(op) = self.entry_by_id(id) else {
                continue;
            };
            match self.verify_epoch_at(op, handle, &entry, hour).await {
                Ok(()) => return Ok(entry),
                Err(e) => why = e,
            }
        }
        Err(why)
    }

    /// Fetches one fresh address in split mode: tries operators in rank
    /// order for operator 1's share and ticket, redeems the ticket at
    /// operator 2, and accepts only an entry that opens and verifies. An
    /// operator 2 that is down or refuses burns that index; the sender then
    /// moves on to the next operator in rank. SPEC § 20.
    pub async fn fetch_split_address(
        &self,
        handle: &Handle,
        now_secs: u64,
    ) -> Result<SplitFetched, FetchError> {
        let hid = handle.id();
        let mut attempts = Vec::new();
        for op in self.operators_for(&hid) {
            let why = match self.split_fetch_first(op, &hid, now_secs).await {
                Ok((share, ticket)) => {
                    match self.split_redeem(handle, &share, &ticket, now_secs).await {
                        Ok(f) => return Ok(f),
                        Err(e) => e.to_string(),
                    }
                }
                Err(ClientError::Refused(ErrorCode::UnknownHandle)) => {
                    "not operator 1 for this handle".to_owned()
                }
                Err(e) => e.to_string(),
            };
            attempts.push((op.server_id, why));
        }
        Err(FetchError { attempts })
    }
}
