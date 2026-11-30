//! Request handling and the TCP accept loop. SPEC § Wire format, § Fetch,
//! § Upload, § Refill, § Denial of service.

use std::sync::Arc;
use std::time::Duration;

use intro_core::params::MAX_SKEW_HOURS;
use intro_core::pow;
use intro_core::receipt::Receipt;
use intro_core::wire::{
    ErrorCode, Fetch, Request, Response, StatusRequest, Upload, MAX_REQUEST_LEN,
};
use intro_core::wire_ext::{is_ext_request, MAX_EXT_REQUEST_LEN};
use tokio::net::{TcpListener, TcpStream};
use zunker_server::Clock;
use zunker_wire::{read_frame, write_frame};

use crate::config::Config;
use crate::limiter::Limiter;
use crate::store::Store;

mod ext;

/// How long a connection may take to send its request.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// An introduction server.
pub struct Server {
    server_id: [u8; 32],
    config: Config,
    store: Store,
    limiter: Limiter,
    clock: Arc<dyn Clock>,
}

impl Server {
    /// A server with `config`, storing in `store`. Spec: none (setup).
    pub fn new(config: Config, store: Store, clock: Arc<dyn Clock>) -> Self {
        Server {
            server_id: config
                .server_id_bytes()
                .expect("checked in Config::from_toml"),
            limiter: Limiter::new(config.rate_capacity, config.rate_per_hour),
            config,
            store,
            clock,
        }
    }

    /// The store, for operator tooling and tests (including simulating a
    /// malicious operator that writes entries directly). Spec: none.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// This operator's `server_id`. Spec: none (inspection).
    pub fn server_id(&self) -> [u8; 32] {
        self.server_id
    }

    fn fresh(&self, hours: u32) -> bool {
        self.clock.now_hours().abs_diff(hours) <= MAX_SKEW_HOURS
    }

    /// Answers one request frame. SPEC § Wire format.
    pub fn handle(&self, frame: &[u8]) -> Response {
        let r = match Request::decode(frame) {
            None => Err(ErrorCode::BadRequest),
            Some(Request::Upload(u)) => self.upload(&u),
            Some(Request::Fetch(f)) => self.fetch(&f),
            Some(Request::Status(s)) => self.status(&s),
        };
        r.unwrap_or_else(Response::Error)
    }

    /// SPEC § Upload.
    fn upload(&self, u: &Upload) -> Result<Response, ErrorCode> {
        if u.server_id != self.server_id || !u.verify() {
            return Err(ErrorCode::BadSignature);
        }
        if !self.fresh(u.issued_hours) {
            return Err(ErrorCode::StaleTime);
        }
        let remaining = self.store.upload(u, self.config.max_entries_per_handle)?;
        Ok(Response::Uploaded { remaining })
    }

    /// SPEC § Fetch, § Denial of service. The order matters: cheap checks
    /// first, the nonce is recorded before the rate limit so a refused
    /// request cannot be replayed, and only then is an entry consumed.
    /// An operator without an operator key cannot sign the receipt a sender
    /// requires, so it refuses before consuming anything (SPEC § 10).
    fn fetch(&self, f: &Fetch) -> Result<Response, ErrorCode> {
        if !self.fresh(f.hour)
            || !pow::check(
                &self.server_id,
                &f.handle_id,
                f.hour,
                f.nonce,
                self.config.pow_bits,
            )
        {
            return Err(ErrorCode::BadPow);
        }
        let key = self.operator_key()?.ok_or(ErrorCode::Internal)?;
        if !self.store.knows(&f.handle_id)? {
            return Err(ErrorCode::UnknownHandle);
        }
        let oldest = self.clock.now_hours().saturating_sub(MAX_SKEW_HOURS);
        if !self
            .store
            .record_pow(&f.handle_id, f.hour, f.nonce, oldest)?
        {
            return Err(ErrorCode::BadPow);
        }
        if !self.limiter.allow(&f.handle_id, self.clock.now_secs()) {
            return Err(ErrorCode::RateLimited);
        }
        let sealed = self.store.take(&f.handle_id)?;
        let receipt = Receipt::sign(
            &key,
            self.server_id,
            f.handle_id,
            f.hour,
            f.nonce,
            &sealed[..],
        );
        Ok(Response::Address {
            sealed,
            receipt_sig: receipt.sig,
        })
    }

    /// SPEC § Refill.
    fn status(&self, s: &StatusRequest) -> Result<Response, ErrorCode> {
        if s.server_id != self.server_id || !s.verify() {
            return Err(ErrorCode::BadSignature);
        }
        if !self.fresh(s.issued_hours) {
            return Err(ErrorCode::StaleTime);
        }
        Ok(Response::Status(self.store.status(&s.vk)?))
    }

    /// Accepts connections forever; one request and one response each.
    /// Spec: SPEC § Wire format.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.connection(stream).await {
                    tracing::debug!("connection: {e}");
                }
            });
        }
    }

    async fn connection(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let frame = match tokio::time::timeout(
            READ_TIMEOUT,
            read_frame(&mut stream, MAX_REQUEST_LEN.max(MAX_EXT_REQUEST_LEN)),
        )
        .await
        {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(e)) => return Err(e),
        };
        let resp = if is_ext_request(&frame) {
            self.handle_ext(&frame).encode()
        } else {
            self.handle(&frame).encode()
        };
        write_frame(&mut stream, &resp).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use intro_core::IntroKeys;
    use zunker_server::ManualClock;

    const NOW: u64 = 500_000 * 3600;
    const OPERATOR_SEED: [u8; 32] = [0x61; 32];

    fn server(pow_bits: u32, capacity: u32) -> (Server, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(NOW));
        let cfg = Config::from_toml(&format!(
            "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \":memory:\"\n\
             pow_bits = {pow_bits}\nrate_capacity = {capacity}\nrate_per_hour = {capacity}\n\
             max_entries_per_handle = 20\noperator_key = \"{}\"\n",
            hex::encode([0xaa; 32]),
            hex::encode(OPERATOR_SEED)
        ))
        .unwrap();
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        (Server::new(cfg, store, clock.clone()), clock)
    }

    fn fetch(s: &Server, hid: [u8; 32], start: u64) -> Response {
        let hour = (NOW / 3600) as u32;
        let nonce = pow::solve(&s.server_id, &hid, hour, s.config.pow_bits, start);
        s.handle(
            &Request::Fetch(Fetch {
                handle_id: hid,
                hour,
                nonce,
            })
            .encode(),
        )
    }

    /// Uploads are append-only, bound to this operator and fresh; the cap
    /// holds.
    #[test]
    fn upload_rules() {
        let (s, _) = server(0, 100);
        let k = IntroKeys::from_seed(&[1u8; 32]).unwrap();
        let hour = (NOW / 3600) as u32;
        let up = |first: u32, n: u32, sid: [u8; 32], h: u32| {
            let entries = (first..first + n)
                .map(|i| k.sealed_entry(i, hour + 99))
                .collect();
            Request::Upload(Upload::sign(k.signing_key(), sid, first, h, entries)).encode()
        };
        assert_eq!(
            s.handle(&up(0, 3, s.server_id, hour)),
            Response::Uploaded { remaining: 3 }
        );
        assert_eq!(
            s.handle(&up(2, 2, s.server_id, hour)),
            Response::Error(ErrorCode::IndexOverlap)
        );
        assert_eq!(
            s.handle(&up(3, 2, [1; 32], hour)),
            Response::Error(ErrorCode::BadSignature)
        );
        assert_eq!(
            s.handle(&up(3, 2, s.server_id, hour - 2)),
            Response::Error(ErrorCode::StaleTime)
        );
        assert_eq!(
            s.handle(&up(10, 2, s.server_id, hour)),
            Response::Uploaded { remaining: 5 }
        );
        assert_eq!(
            s.handle(&up(20, 16, s.server_id, hour)),
            Response::Error(ErrorCode::TooMany)
        );
        let mut forged = up(30, 1, s.server_id, hour);
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert_eq!(s.handle(&forged), Response::Error(ErrorCode::BadSignature));
    }

    /// Proof of work is required, bound to this server, and single-use;
    /// the rate limit applies per handle and refills.
    #[test]
    fn pow_and_rate_limit() {
        let (s, clock) = server(8, 2);
        let k = IntroKeys::from_seed(&[2u8; 32]).unwrap();
        let hid = k.handle().id();
        let hour = (NOW / 3600) as u32;
        let entries = (0..6).map(|i| k.sealed_entry(i, hour + 99)).collect();
        s.handle(
            &Request::Upload(Upload::sign(k.signing_key(), s.server_id, 0, hour, entries)).encode(),
        );
        // A nonce that fails the difficulty check.
        let bad = (0u64..)
            .find(|n| !pow::check(&s.server_id, &hid, hour, *n, 8))
            .unwrap();
        assert_eq!(
            s.handle(
                &Request::Fetch(Fetch {
                    handle_id: hid,
                    hour,
                    nonce: bad
                })
                .encode()
            ),
            Response::Error(ErrorCode::BadPow)
        );
        // A valid one, then its replay.
        let nonce = pow::solve(&s.server_id, &hid, hour, 8, 1000);
        let req = Request::Fetch(Fetch {
            handle_id: hid,
            hour,
            nonce,
        })
        .encode();
        assert!(matches!(s.handle(&req), Response::Address { .. }));
        assert_eq!(s.handle(&req), Response::Error(ErrorCode::BadPow));
        // Stale hour.
        let old = pow::solve(&s.server_id, &hid, hour - 2, 8, 0);
        assert_eq!(
            s.handle(
                &Request::Fetch(Fetch {
                    handle_id: hid,
                    hour: hour - 2,
                    nonce: old
                })
                .encode()
            ),
            Response::Error(ErrorCode::BadPow)
        );
        // Capacity 2: one more fetch, then rate limited.
        assert!(matches!(fetch(&s, hid, 50_000), Response::Address { .. }));
        assert_eq!(
            fetch(&s, hid, 90_000),
            Response::Error(ErrorCode::RateLimited)
        );
        // Refill: 2 per hour, so half an hour later one more.
        clock.advance(1800);
        assert!(matches!(fetch(&s, hid, 130_000), Response::Address { .. }));
        // Unknown handles are refused before any state changes.
        assert_eq!(
            fetch(&s, [9u8; 32], 0),
            Response::Error(ErrorCode::UnknownHandle)
        );
    }
    /// Every fetch is answered with a receipt signature that verifies under
    /// the operator key for exactly this fetch and entry, and differs per
    /// fetch.
    #[test]
    fn fetch_is_receipted() {
        let (s, _) = server(0, 100);
        let k = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let hid = k.handle().id();
        let hour = (NOW / 3600) as u32;
        let entries: Vec<_> = (0..2).map(|i| k.sealed_entry(i, hour + 99)).collect();
        s.handle(
            &Request::Upload(Upload::sign(
                k.signing_key(),
                s.server_id,
                0,
                hour,
                entries.clone(),
            ))
            .encode(),
        );
        let op_pub = ed25519_dalek::SigningKey::from_bytes(&OPERATOR_SEED)
            .verifying_key()
            .to_bytes();
        let mut sigs = Vec::new();
        for (i, start) in [(0usize, 10u64), (1, 20)] {
            let hour = (NOW / 3600) as u32;
            let nonce = pow::solve(&s.server_id, &hid, hour, 0, start);
            let r = s.handle(
                &Request::Fetch(Fetch {
                    handle_id: hid,
                    hour,
                    nonce,
                })
                .encode(),
            );
            let Response::Address {
                sealed,
                receipt_sig,
            } = r
            else {
                panic!("{r:?}")
            };
            assert_eq!(*sealed, entries[i]);
            let receipt =
                Receipt::from_fetch(s.server_id, hid, hour, nonce, &sealed[..], receipt_sig);
            assert!(receipt.verify(&op_pub));
            // The receipt does not cover any other entry.
            let other =
                Receipt::from_fetch(s.server_id, hid, hour, nonce, &entries[1 - i], receipt_sig);
            assert!(!other.verify(&op_pub));
            sigs.push(receipt_sig);
        }
        assert_ne!(sigs[0], sigs[1]);
    }

    /// An operator without an operator key cannot sign receipts, so it
    /// refuses a fetch before consuming the entry or the proof of work.
    #[test]
    fn keyless_operator_refuses_fetch() {
        let clock = Arc::new(ManualClock::new(NOW));
        let cfg = Config::from_toml(&format!(
            "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \":memory:\"\npow_bits = 0\n",
            hex::encode([0xaa; 32])
        ))
        .unwrap();
        let s = Server::new(
            cfg,
            Store::open(std::path::Path::new(":memory:")).unwrap(),
            clock,
        );
        let k = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let hid = k.handle().id();
        let hour = (NOW / 3600) as u32;
        s.handle(
            &Request::Upload(Upload::sign(
                k.signing_key(),
                s.server_id,
                0,
                hour,
                vec![k.sealed_entry(0, hour + 99)],
            ))
            .encode(),
        );
        assert_eq!(fetch(&s, hid, 0), Response::Error(ErrorCode::Internal));
        assert_eq!(s.store().status(&k.handle().vk).unwrap().remaining, 1);
        // The same nonce is still unspent.
        assert_eq!(fetch(&s, hid, 0), Response::Error(ErrorCode::Internal));
    }

    /// An upload that repeats an entry, at another index, in a later
    /// upload, after the entry was served, or within itself, is refused
    /// whole. A recipient cannot frame an operator this way. SPEC § 10.
    #[test]
    fn repeated_entries_are_refused() {
        let (s, _) = server(0, 100);
        let k = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let hid = k.handle().id();
        let hour = (NOW / 3600) as u32;
        let up = |first: u32, entries: Vec<[u8; intro_core::params::SEALED_LEN]>| {
            Request::Upload(Upload::sign(
                k.signing_key(),
                s.server_id,
                first,
                hour,
                entries,
            ))
            .encode()
        };
        let e = |i| k.sealed_entry(i, hour + 99);
        assert_eq!(
            s.handle(&up(0, vec![e(0), e(1)])),
            Response::Uploaded { remaining: 2 }
        );
        // The same entry at a new index, while unserved.
        assert_eq!(
            s.handle(&up(2, vec![e(1)])),
            Response::Error(ErrorCode::EntryReused)
        );
        // Served, then re-uploaded: the digest outlives the blob.
        assert!(matches!(fetch(&s, hid, 0), Response::Address { .. }));
        assert_eq!(
            s.handle(&up(2, vec![e(0)])),
            Response::Error(ErrorCode::EntryReused)
        );
        // Twice within one upload.
        assert_eq!(
            s.handle(&up(2, vec![e(5), e(5)])),
            Response::Error(ErrorCode::EntryReused)
        );
        // A refused upload changes nothing: e(5) is still free, and the
        // indices are still available.
        assert_eq!(
            s.handle(&up(2, vec![e(5), e(6)])),
            Response::Uploaded { remaining: 3 }
        );
    }
}
