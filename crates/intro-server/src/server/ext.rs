//! Request handling for the optional modes: split mode (SPEC § 20) and
//! epoch subkeys (SPEC § 21).

use intro_core::epoch::{epoch_of, release_from, EpochStatus, MAX_EPOCHS_AHEAD};
use intro_core::handle::handle_id;
use intro_core::params::MAX_SKEW_HOURS;
use intro_core::pow;
use intro_core::split::{Role, Ticket, TICKET_NONCE_LEN};
use intro_core::wire::{ErrorCode, Fetch};
use intro_core::wire_ext::{
    EpochPublish, ExtRequest, ExtResponse, SplitStatusRequest, SplitUpload,
};

use super::Server;
use crate::store::Redeem;

impl Server {
    /// Answers one request frame of the optional modes. SPEC § 20, § 21.
    pub fn handle_ext(&self, frame: &[u8]) -> ExtResponse {
        let r = match ExtRequest::decode(frame) {
            None => Err(ErrorCode::BadRequest),
            Some(ExtRequest::SplitUpload(u)) => self.split_upload(&u),
            Some(ExtRequest::SplitFetch(f)) => self.split_fetch(&f),
            Some(ExtRequest::SplitRedeem(t)) => self.split_redeem(&t),
            Some(ExtRequest::SplitStatus(s)) => self.split_status(&s),
            Some(ExtRequest::EpochPublish(p)) => self.epoch_publish(&p),
            Some(ExtRequest::EpochQuery(hid)) => self.epoch_query(&hid),
        };
        r.unwrap_or_else(ExtResponse::Error)
    }

    /// SPEC § 20. As for Upload, plus: an operator without an operator key
    /// cannot issue tickets, so it refuses role 1; a pair is two operators.
    fn split_upload(&self, u: &SplitUpload) -> Result<ExtResponse, ErrorCode> {
        if u.server_id != self.server_id || !u.verify() {
            return Err(ErrorCode::BadSignature);
        }
        if !self.fresh(u.issued_hours) {
            return Err(ErrorCode::StaleTime);
        }
        if u.peer_id == self.server_id || (u.role == Role::First && self.operator_key()?.is_none())
        {
            return Err(ErrorCode::BadRequest);
        }
        let remaining = self
            .store
            .split_upload(u, self.config.max_entries_per_handle)?;
        Ok(ExtResponse::Uploaded { remaining })
    }

    /// SPEC § 20. Operator 1: the same checks, in the same order, as Fetch
    /// (§ 11), then one share and its ticket, atomically.
    fn split_fetch(&self, f: &Fetch) -> Result<ExtResponse, ErrorCode> {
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
        if self.store.split_role(&f.handle_id)? != Some(Role::First) {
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
        let key = self.operator_key()?.ok_or(ErrorCode::Internal)?;
        let mut nonce = [0u8; TICKET_NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Internal)?;
        let (share, ticket) = self.store.split_take_first(&f.handle_id, |slot, peer| {
            Ticket::sign(&key, self.server_id, peer, f.handle_id, slot, nonce)
        })?;
        Ok(ExtResponse::Share1(share, ticket))
    }

    /// SPEC § 20. Operator 2: no proof of work, since a valid ticket
    /// already cost one at operator 1.
    fn split_redeem(&self, t: &Ticket) -> Result<ExtResponse, ErrorCode> {
        if t.redeemer != self.server_id {
            return Err(ErrorCode::BadSignature);
        }
        Ok(match self.store.split_redeem(t)? {
            Redeem::Share(s) => ExtResponse::Share2(s),
            Redeem::Used(earlier) => ExtResponse::TicketUsed(earlier),
        })
    }

    /// SPEC § 20.
    fn split_status(&self, s: &SplitStatusRequest) -> Result<ExtResponse, ErrorCode> {
        if s.server_id != self.server_id || !s.verify() {
            return Err(ErrorCode::BadSignature);
        }
        if !self.fresh(s.issued_hours) {
            return Err(ErrorCode::StaleTime);
        }
        Ok(ExtResponse::SplitStatus(self.store.split_status(&s.vk)?))
    }

    /// SPEC § 21. A certificate must verify under the handle and be for an
    /// epoch at most [`MAX_EPOCHS_AHEAD`] ahead. A secret must match the
    /// certified key and is accepted only from `end(e) + RELEASE_DELAY_HOURS`.
    fn epoch_publish(&self, p: &EpochPublish) -> Result<ExtResponse, ErrorCode> {
        if p.server_id != self.server_id || !p.verify() || !p.cert.verify(&p.vk) {
            return Err(ErrorCode::BadSignature);
        }
        if !self.fresh(p.issued_hours) {
            return Err(ErrorCode::StaleTime);
        }
        let now = self.clock.now_hours();
        if p.cert.epoch > epoch_of(now).saturating_add(MAX_EPOCHS_AHEAD) {
            return Err(ErrorCode::BadRequest);
        }
        if let Some(s) = &p.secret {
            if !EpochStatus::secret_matches(&p.cert, s) {
                return Err(ErrorCode::BadSignature);
            }
            if now < release_from(p.cert.epoch) {
                return Err(ErrorCode::StaleTime);
            }
        }
        let released = self
            .store
            .epoch_publish(&handle_id(&p.vk), &p.cert, p.secret.as_ref())?;
        Ok(ExtResponse::EpochAccepted { released })
    }

    /// SPEC § 21. Public, like the handle itself.
    fn epoch_query(&self, hid: &[u8; 32]) -> Result<ExtResponse, ErrorCode> {
        let list = self.store.epochs(hid)?;
        if list.is_empty() {
            return Err(ErrorCode::UnknownHandle);
        }
        Ok(ExtResponse::EpochInfo(list))
    }

    pub(super) fn operator_key(&self) -> Result<Option<ed25519_dalek::SigningKey>, ErrorCode> {
        self.config
            .operator_signing_key()
            .map_err(|_| ErrorCode::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::Store;
    use ed25519_dalek::{Signer, SigningKey};
    use intro_core::epoch::{epoch_end, EpochCert};
    use intro_core::IntroKeys;
    use std::sync::Arc;
    use zunker_server::ManualClock;

    const NOW: u64 = 500_000 * 3600;
    const HOUR: u32 = 500_000;

    fn server(operator_key: bool) -> (Server, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(NOW));
        let key = if operator_key {
            format!("operator_key = \"{}\"\n", hex::encode([0x61; 32]))
        } else {
            String::new()
        };
        let cfg = Config::from_toml(&format!(
            "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \":memory:\"\n\
             pow_bits = 0\n{key}",
            hex::encode([0xaa; 32])
        ))
        .unwrap();
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        (Server::new(cfg, store, clock.clone()), clock)
    }

    fn upload(k: &IntroKeys, role: Role, first: u32, peer: [u8; 32]) -> Vec<u8> {
        let shares = (first..first + 2)
            .map(|i| {
                let share = k.split_shares(i, &k.sealed_entry(i, HOUR + 99))[role as usize - 1];
                (k.slot(i), share)
            })
            .collect();
        ExtRequest::SplitUpload(SplitUpload::sign(
            k.signing_key(),
            [0xaa; 32],
            role,
            peer,
            [0x77; 32],
            HOUR,
            shares,
        ))
        .encode()
    }

    /// Split uploads: role 1 needs an operator key; a handle keeps one role
    /// per operator; the peer is another operator; a slot is uploaded at
    /// most once, so a mask is never reused.
    #[test]
    fn split_upload_rules() {
        let k = IntroKeys::from_seed(&[1u8; 32]).unwrap();
        let (s, _) = server(false);
        assert_eq!(
            s.handle_ext(&upload(&k, Role::First, 0, [0xbb; 32])),
            ExtResponse::Error(ErrorCode::BadRequest)
        );
        assert_eq!(
            s.handle_ext(&upload(&k, Role::Second, 0, [0xbb; 32])),
            ExtResponse::Uploaded { remaining: 2 }
        );
        let (s, _) = server(true);
        assert_eq!(
            s.handle_ext(&upload(&k, Role::First, 0, [0xaa; 32])),
            ExtResponse::Error(ErrorCode::BadRequest)
        );
        assert_eq!(
            s.handle_ext(&upload(&k, Role::First, 0, [0xbb; 32])),
            ExtResponse::Uploaded { remaining: 2 }
        );
        assert_eq!(
            s.handle_ext(&upload(&k, Role::Second, 2, [0xbb; 32])),
            ExtResponse::Error(ErrorCode::BadRequest)
        );
        // Slot 1 is held already: the whole upload (slots 1, 2) is refused,
        // so slot 2 stays free.
        assert_eq!(
            s.handle_ext(&upload(&k, Role::First, 1, [0xbb; 32])),
            ExtResponse::Error(ErrorCode::SlotReused)
        );
        assert_eq!(
            s.handle_ext(&upload(&k, Role::First, 2, [0xbb; 32])),
            ExtResponse::Uploaded { remaining: 4 }
        );
        // A slot repeated within one upload.
        let sealed = k.sealed_entry(9, HOUR + 99);
        let dup = ExtRequest::SplitUpload(SplitUpload::sign(
            k.signing_key(),
            [0xaa; 32],
            Role::First,
            [0xbb; 32],
            [0x77; 32],
            HOUR,
            vec![(k.slot(9), k.split_mask(9)), (k.slot(9), sealed)],
        ))
        .encode();
        assert_eq!(
            s.handle_ext(&dup),
            ExtResponse::Error(ErrorCode::SlotReused)
        );
        // Operator 1 does not redeem tickets, and a ticket for another
        // operator is refused.
        let t = Ticket::sign(
            &SigningKey::from_bytes(&[0x61; 32]),
            [0xbb; 32],
            [0xaa; 32],
            k.handle().id(),
            k.slot(0),
            [0; 16],
        );
        assert_eq!(
            s.handle_ext(&ExtRequest::SplitRedeem(t).encode()),
            ExtResponse::Error(ErrorCode::UnknownHandle)
        );
        let mut other = t;
        other.redeemer = [0xcc; 32];
        assert_eq!(
            s.handle_ext(&ExtRequest::SplitRedeem(other).encode()),
            ExtResponse::Error(ErrorCode::BadSignature)
        );
    }

    /// Epoch publication: certificates verify and are not too far ahead; a
    /// stored epoch's certificate cannot be replaced; a secret must match
    /// and is accepted only after the epoch plus the release delay.
    #[test]
    fn epoch_publish_rules() {
        let k = IntroKeys::from_seed(&[2u8; 32]).unwrap();
        let (s, clock) = server(false);
        let e = epoch_of(HOUR);
        let publish = |cert: EpochCert, secret: Option<[u8; 32]>, hour: u32| {
            s.handle_ext(
                &ExtRequest::EpochPublish(EpochPublish::sign(
                    k.signing_key(),
                    [0xaa; 32],
                    hour,
                    cert,
                    secret,
                ))
                .encode(),
            )
        };
        let query = || s.handle_ext(&ExtRequest::EpochQuery(k.handle().id()).encode());
        assert_eq!(query(), ExtResponse::Error(ErrorCode::UnknownHandle));
        assert_eq!(
            publish(k.epoch_cert(e), None, HOUR),
            ExtResponse::EpochAccepted { released: false }
        );
        assert_eq!(
            publish(k.epoch_cert(e + MAX_EPOCHS_AHEAD + 1), None, HOUR),
            ExtResponse::Error(ErrorCode::BadRequest)
        );
        // Another certificate for the same epoch, validly signed.
        let other_vk = k.epoch_key(e + 1).verifying_key().to_bytes();
        let sig = k
            .signing_key()
            .sign(&EpochCert::signed_message(&k.handle().id(), e, &other_vk))
            .to_bytes();
        let other = EpochCert {
            epoch: e,
            epoch_vk: other_vk,
            sig,
        };
        assert!(other.verify(&k.handle().vk));
        assert_eq!(
            publish(other, None, HOUR),
            ExtResponse::Error(ErrorCode::IndexOverlap)
        );
        // Mallory's certificate under Bob's request signature.
        let m = IntroKeys::from_seed(&[3u8; 32]).unwrap();
        assert_eq!(
            publish(m.epoch_cert(e), None, HOUR),
            ExtResponse::Error(ErrorCode::BadSignature)
        );
        let secret = k.epoch_key(e).to_bytes();
        assert_eq!(
            publish(k.epoch_cert(e), Some(secret), HOUR),
            ExtResponse::Error(ErrorCode::StaleTime)
        );
        let at = release_from(e);
        clock.advance(u64::from(at - HOUR) * 3600);
        assert!(at > epoch_end(e));
        assert_eq!(
            publish(k.epoch_cert(e), Some(k.epoch_key(e + 1).to_bytes()), at),
            ExtResponse::Error(ErrorCode::BadSignature)
        );
        assert_eq!(
            publish(k.epoch_cert(e), Some(secret), at),
            ExtResponse::EpochAccepted { released: true }
        );
        assert_eq!(
            query(),
            ExtResponse::EpochInfo(vec![EpochStatus {
                cert: k.epoch_cert(e),
                released: Some(secret),
            }])
        );
    }
}
