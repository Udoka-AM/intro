//! Publishing batches, refilling, checking status and fetching addresses.
//! SPEC § Upload, § Refill, § Fetch, § Operators.

use std::collections::BTreeSet;

use intro_core::params::{MAX_BATCH, SEALED_LEN};
use intro_core::pow;
use intro_core::receipt::Receipt;
use intro_core::wire::{ErrorCode, Fetch, Request, Response, StatusInfo, StatusRequest, Upload};
use intro_core::{Handle, IntroKeys, SignedEntry};
use zunker_client::{ServerEntry, ServerList, Transport, TransportError};

use crate::list::ranked;
use crate::state::{Range, RecipientState};

mod epoch;
mod rotation;
mod split;

pub use rotation::{SplitServed, UsedHandle};
pub use split::{operator_keys, OperatorKeys, SplitFetchError, SplitFetched, SplitPublished};

/// Seals the entry for an index (v0 or epoch-signed).
type Sealer<'a> = dyn Fn(u32) -> [u8; SEALED_LEN] + Sync + 'a;

/// Why a request to one operator failed.
#[derive(Debug)]
pub enum ClientError {
    /// The transport failed (operator down, Tor trouble, timeout).
    Transport(TransportError),
    /// The operator closed the stream without answering.
    NoResponse,
    /// The answer was malformed or of the wrong kind.
    BadResponse,
    /// The operator refused.
    Refused(ErrorCode),
    /// Fewer usable operators than needed.
    NotEnoughOperators,
}

impl std::fmt::Display for ClientError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Transport(e) => write!(f, "transport: {e}"),
            ClientError::NoResponse => f.write_str("no response"),
            ClientError::BadResponse => f.write_str("malformed response"),
            ClientError::Refused(c) => write!(f, "refused: {c:?}"),
            ClientError::NotEnoughOperators => f.write_str("not enough reachable operators"),
        }
    }
}

impl std::error::Error for ClientError {}

/// A verified fresh address and the operator that served it.
pub struct Fetched {
    /// The entry, signature checked against the handle.
    pub entry: SignedEntry,
    /// The operator that served it.
    pub server_id: [u8; 32],
    /// The operator's signed receipt for this fetch, checked against its
    /// `operator_pubkey`. Evidence that this operator served this entry;
    /// see SPEC § 10 for what the sender does with it.
    pub receipt: Receipt,
}

/// Every operator failed; one reason per operator tried, in order.
#[derive(Debug)]
pub struct FetchError {
    /// `(server_id, reason)` per attempt.
    pub attempts: Vec<([u8; 32], String)>,
}

impl std::fmt::Display for FetchError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no operator served a valid address:")?;
        for (id, why) in &self.attempts {
            write!(f, " [{}: {why}]", &hex::encode(id)[..16])?;
        }
        Ok(())
    }
}

impl std::error::Error for FetchError {}

/// One operator's part of a publish or refill.
#[derive(Debug, PartialEq, Eq)]
pub struct Published {
    /// The operator.
    pub server_id: [u8; 32],
    /// First index uploaded.
    pub first: u32,
    /// Entries uploaded.
    pub count: u32,
    /// Unserved entries there afterwards.
    pub remaining: u32,
}

/// An introduction-service client.
pub struct Client {
    transport: Box<dyn Transport>,
    operators: ServerList,
    op_keys: OperatorKeys,
    pow_bits: u32,
}

impl Client {
    /// A client reaching `operators` over `transport`, solving proofs of work
    /// of `pow_bits`. Spec: SPEC § Operators.
    pub fn new(transport: Box<dyn Transport>, operators: ServerList, pow_bits: u32) -> Self {
        Client {
            transport,
            operators,
            op_keys: OperatorKeys::new(),
            pow_bits,
        }
    }

    /// Sets the operators' keys, from the same signed list as the operator
    /// set ([`operator_keys`], or [`crate::list::load_operators_with_keys`]).
    /// Fetching needs them: a sender accepts an address only with a receipt
    /// that verifies under the serving operator's key, and skips an operator
    /// without one. SPEC § 10.
    pub fn with_operator_keys(mut self, keys: OperatorKeys) -> Self {
        self.op_keys = keys;
        self
    }

    /// The `operator_pubkey` the signed list carries for `server_id`, if it
    /// has a real one. Checks fetch receipts and double-serve evidence
    /// (SPEC § 10).
    pub fn operator_key(&self, server_id: &[u8; 32]) -> Option<&[u8; 32]> {
        self.op_keys.get(server_id)
    }

    /// Operators for `handle_id`, best first. SPEC § Operators.
    pub fn operators_for(&self, handle_id: &[u8; 32]) -> Vec<&ServerEntry> {
        ranked(&self.operators, handle_id)
    }

    /// One request, one response, on a fresh stream. SPEC § Privacy.
    async fn call(&self, to: &ServerEntry, req: &Request) -> Result<Response, ClientError> {
        let bytes = self
            .transport
            .request(&to.onion, &req.encode(), true)
            .await
            .map_err(ClientError::Transport)?
            .ok_or(ClientError::NoResponse)?;
        match Response::decode(&bytes).ok_or(ClientError::BadResponse)? {
            Response::Error(c) => Err(ClientError::Refused(c)),
            r => Ok(r),
        }
    }

    /// Uploads indices `first..first+count` to `op`, in chunks, sealing
    /// index `j` as `seal(j)`.
    async fn upload_range(
        &self,
        keys: &IntroKeys,
        op: &ServerEntry,
        first: u32,
        count: u32,
        seal: &Sealer<'_>,
        now_hours: u32,
    ) -> Result<u32, ClientError> {
        let mut remaining = 0;
        let mut i = first;
        while i < first + count {
            let n = (first + count - i).min(MAX_BATCH as u32);
            let entries = (i..i + n).map(seal).collect();
            let up = Upload::sign(keys.signing_key(), op.server_id, i, now_hours, entries);
            match self.call(op, &Request::Upload(up)).await? {
                Response::Uploaded { remaining: r } => remaining = r,
                _ => return Err(ClientError::BadResponse),
            }
            i += n;
        }
        Ok(remaining)
    }

    /// Publishes `count` fresh entries to each of the `replicas` best
    /// reachable operators, with disjoint index ranges, so no index is held
    /// by two operators. An unreachable operator is skipped for the next in
    /// rank. Records each range in `state`. SPEC § Upload, § Operators.
    pub async fn publish(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        count: u32,
        replicas: usize,
        expiry_hours: u32,
        now_hours: u32,
    ) -> Result<Vec<Published>, ClientError> {
        let seal = |j| keys.sealed_entry(j, expiry_hours);
        self.publish_sealed(keys, state, count, replicas, &seal, now_hours)
            .await
    }

    /// [`Client::publish`], sealing index `j` as `seal(j)`.
    async fn publish_sealed(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        count: u32,
        replicas: usize,
        seal: &Sealer<'_>,
        now_hours: u32,
    ) -> Result<Vec<Published>, ClientError> {
        let hid = keys.handle().id();
        let mut out = Vec::new();
        for op in self.operators_for(&hid) {
            if out.len() == replicas {
                break;
            }
            let first = state.next_index;
            match self
                .upload_range(keys, op, first, count, seal, now_hours)
                .await
            {
                Ok(remaining) => {
                    state.next_index = first + count;
                    state.ranges.push(Range {
                        server_id: hex::encode(op.server_id),
                        first,
                        count,
                    });
                    out.push(Published {
                        server_id: op.server_id,
                        first,
                        count,
                        remaining,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        "operator {}: {e}; trying the next",
                        &hex::encode(op.server_id)[..16]
                    );
                    // Indices of a failed upload are never reused: a partial
                    // upload may have stored some of them.
                    state.next_index = first + count;
                }
            }
        }
        if out.len() < replicas {
            return Err(ClientError::NotEnoughOperators);
        }
        Ok(out)
    }

    /// The handle's state at `op`. SPEC § Refill.
    pub async fn status(
        &self,
        keys: &IntroKeys,
        op: &ServerEntry,
        now_hours: u32,
    ) -> Result<StatusInfo, ClientError> {
        let req = StatusRequest::sign(keys.signing_key(), op.server_id, now_hours);
        match self.call(op, &Request::Status(req)).await? {
            Response::Status(s) => Ok(s),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// For each operator holding entries of ours (per `state`), tops it up
    /// with `count` new indices when fewer than `low_water` remain.
    /// SPEC § Refill.
    pub async fn refill(
        &self,
        keys: &IntroKeys,
        state: &mut RecipientState,
        low_water: u32,
        count: u32,
        expiry_hours: u32,
        now_hours: u32,
    ) -> Vec<Result<Option<Published>, ClientError>> {
        let hid = keys.handle().id();
        let mut out = Vec::new();
        let ops: Vec<ServerEntry> = self
            .operators_for(&hid)
            .into_iter()
            .filter(|op| state.ranges_at(&op.server_id).next().is_some())
            .cloned()
            .collect();
        for op in ops {
            let r = async {
                let s = self.status(keys, &op, now_hours).await?;
                if s.remaining >= low_water {
                    return Ok(None);
                }
                let first = state.next_index.max(s.next_index);
                state.next_index = first + count;
                let seal = |j| keys.sealed_entry(j, expiry_hours);
                let remaining = self
                    .upload_range(keys, &op, first, count, &seal, now_hours)
                    .await?;
                state.ranges.push(Range {
                    server_id: hex::encode(op.server_id),
                    first,
                    count,
                });
                Ok(Some(Published {
                    server_id: op.server_id,
                    first,
                    count,
                    remaining,
                }))
            }
            .await;
            out.push(r);
        }
        out
    }

    /// Asks every operator in the list for this handle's state and returns
    /// the union of served indices and the highest `next_index`, for
    /// recovery. Unreachable operators are reported. SPEC § Recovery.
    pub async fn served_everywhere(
        &self,
        keys: &IntroKeys,
        now_hours: u32,
    ) -> (BTreeSet<u32>, u32, Vec<([u8; 32], ClientError)>) {
        let mut served = BTreeSet::new();
        let mut hw = 0;
        let mut failed = Vec::new();
        for op in self.operators.entries() {
            match self.status(keys, op, now_hours).await {
                Ok(s) => {
                    served.extend(s.served);
                    hw = hw.max(s.next_index);
                }
                Err(ClientError::Refused(ErrorCode::UnknownHandle)) => {}
                Err(e) => failed.push((op.server_id, e)),
            }
        }
        (served, hw, failed)
    }

    /// One fetch at `op`: solves the proof of work, sends Fetch, and checks
    /// the receipt that comes with the Address against the operator's key
    /// (SPEC § 10). Returns the sealed entry and the receipt, or why this
    /// operator should be skipped.
    pub(crate) async fn fetch_receipted(
        &self,
        op: &ServerEntry,
        handle_id: &[u8; 32],
        hour: u32,
    ) -> Result<(Box<[u8; SEALED_LEN]>, Receipt), String> {
        let Some(op_pubkey) = self.op_keys.get(&op.server_id) else {
            return Err("no operator key in the list: cannot sign receipts".into());
        };
        let mut start = [0u8; 8];
        getrandom::fill(&mut start).expect("OS randomness");
        let nonce = pow::solve(
            &op.server_id,
            handle_id,
            hour,
            self.pow_bits,
            u64::from_le_bytes(start),
        );
        let req = Request::Fetch(Fetch {
            handle_id: *handle_id,
            hour,
            nonce,
        });
        match self.call(op, &req).await {
            Ok(Response::Address {
                sealed,
                receipt_sig,
            }) => {
                let receipt = Receipt::from_fetch(
                    op.server_id,
                    *handle_id,
                    hour,
                    nonce,
                    &sealed[..],
                    receipt_sig,
                );
                if receipt.verify(op_pubkey) {
                    Ok((sealed, receipt))
                } else {
                    Err("invalid receipt".into())
                }
            }
            Ok(_) => Err(ClientError::BadResponse.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Fetches one fresh address for `handle`: tries operators in rank
    /// order, and accepts only an entry that comes with a receipt that
    /// verifies under the operator's key, opens under the handle's seal
    /// key and whose signature verifies under its `vk`. An operator that is
    /// down, exhausted, rate limiting, without an operator key, or serving
    /// a forged or expired entry or a bad receipt is skipped.
    /// SPEC § Fetch, § 10, § Operators.
    pub async fn fetch_address(
        &self,
        handle: &Handle,
        now_secs: u64,
    ) -> Result<Fetched, FetchError> {
        let hid = handle.id();
        let hour = (now_secs / 3600) as u32;
        let mut attempts = Vec::new();
        for op in self.operators_for(&hid) {
            let why = match self.fetch_receipted(op, &hid, hour).await {
                Ok((sealed, receipt)) => match SignedEntry::open(handle, &sealed, hour) {
                    Ok(entry) => {
                        return Ok(Fetched {
                            entry,
                            server_id: op.server_id,
                            receipt,
                        })
                    }
                    Err(e) => format!("invalid entry: {e}"),
                },
                Err(why) => why,
            };
            attempts.push((op.server_id, why));
        }
        Err(FetchError { attempts })
    }
}
