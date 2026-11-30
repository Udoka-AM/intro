//! End-to-end tests of the optional modes for public handles: split mode
//! (SPEC § 20), epoch subkeys (SPEC § 21) and handle rotation (SPEC § 22).
//! Real servers on loopback, a signed operator list whose operators have
//! real operator keys, and the wallet client.

mod common;

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use common::{tmp, Running, NOW, NOW_H, ONIONS, POW_BITS};
use intro_client::{
    operator_keys, Client, ClientError, OperatorKeys, RecipientState, SplitFetchError,
};
use intro_core::entry::open_sealed;
use intro_core::epoch::{
    epoch_end, epoch_of, epoch_signature_valid, release_from, sign_epoch_entry, verify_epoch_entry,
    EpochError, EpochStatus,
};
use intro_core::kem::first_contact;
use intro_core::recovery::{reconcile, FirstContact, FirstContactDb};
use intro_core::rotation::{DEFAULT_HANDLE_GAP, DEFAULT_PROBE_INDICES};
use intro_core::split::{DoubleServeEvidence, Role, Ticket};
use intro_core::wire::ErrorCode;
use intro_core::{AddressEntry, EntryError, IntroKeys};
use intro_server::{Config, ManualClock, Server, Store};
use rand::rngs::StdRng;
use rand::SeedableRng;
use tokio::net::TcpListener;
use zunker_client::signed_list::{
    maintainers_to_json, signed_to_json, Draft, DraftServer, DRAFT_FORMAT,
};
use zunker_client::{LoopbackTransport, OnionAddr, ServerEntry, ServerList};
use zunker_core::signed_list::{derive_server_id, MaintainerSet, SignedList, SigningKey};

const BOB_SEED: [u8; 32] = [0xb0; 32];
const EXPIRY: u32 = NOW_H + 24 * 30;
const ONION_EXTRA: &str = "q273hdffbhngfegmjreoxd34qd3mfsdm3zuuayxjjsmsklldl3rxivid.onion:7878";

fn onion(i: usize) -> &'static str {
    if i < 3 {
        ONIONS[i]
    } else {
        ONION_EXTRA
    }
}

fn op_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[0x60 + i as u8; 32])
}

/// Non-legacy `server_id`s, derived from the operator key as Zunker Post's
/// list format specifies.
fn sid(i: usize) -> [u8; 32] {
    derive_server_id(&op_key(i).verifying_key().to_bytes(), &[0xbb; 32])
}

fn index_of(server_id: &[u8; 32]) -> usize {
    (0..4).find(|i| &sid(*i) == server_id).unwrap()
}

/// Starts operator `i`, with its operator key configured.
async fn start(i: usize, db: &str, clock: Arc<ManualClock>) -> Running {
    let cfg = Config::from_toml(&format!(
        "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \"{db}\"\npow_bits = {POW_BITS}\n\
         rate_capacity = 1000\nrate_per_hour = 1000\noperator_key = \"{}\"\n",
        hex::encode(sid(i)),
        hex::encode(op_key(i).to_bytes()),
    ))
    .unwrap();
    let store = Store::open(std::path::Path::new(db)).unwrap();
    let server = Arc::new(Server::new(cfg, store, clock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(server.clone().serve(listener));
    Running { addr, server, task }
}

/// A signed testnet list of operators `0..n` with real operator keys,
/// loaded the way a wallet does; also the operator keys it carries.
fn keyed_list(n: usize, dir: &std::path::Path) -> (ServerList, OperatorKeys) {
    let maint = SigningKey::from_bytes(&[0x42; 32]);
    let draft = Draft {
        format: DRAFT_FORMAT.into(),
        version: 1,
        issued_at: NOW_H - 1,
        expires_at: NOW_H + 24 * 90,
        network: "testnet".into(),
        servers: (0..n)
            .map(|i| DraftServer {
                server_id: hex::encode(sid(i)),
                operator_pubkey: hex::encode(op_key(i).verifying_key().to_bytes()),
                registration_height: 100,
                onions: vec![onion(i).into()],
                nym: None,
                size_classes: vec![2048, 32768, 262144],
                retention_days: 14,
                contact: "ops@example.org".into(),
            })
            .collect(),
    };
    let mut list = SignedList::unsigned(draft.to_body().unwrap()).unwrap();
    list.add_signature(&maint);
    let set = MaintainerSet::new(vec![maint.verifying_key().to_bytes()], 1).unwrap();
    let servers = intro_client::list::load_operators(
        &signed_to_json(&list),
        &maintainers_to_json(&set, None),
        &dir.join("operator-lists.json"),
        NOW_H,
    )
    .unwrap();
    (servers, operator_keys(&list))
}

fn client(running: &[&Running], list: ServerList, keys: OperatorKeys) -> Client {
    let map: HashMap<OnionAddr, SocketAddr> = running
        .iter()
        .map(|r| {
            let i = index_of(&r.server.server_id());
            (onion(i).parse().unwrap(), r.addr)
        })
        .collect();
    Client::new(
        Box::new(LoopbackTransport::new(map).unwrap()),
        list,
        POW_BITS,
    )
    .with_operator_keys(keys)
}

struct Net {
    ops: Vec<Running>,
    list: ServerList,
    keys: OperatorKeys,
    clock: Arc<ManualClock>,
}

impl Net {
    async fn new(name: &str, n: usize) -> Self {
        let dir = tmp(name);
        let clock = Arc::new(ManualClock::new(NOW));
        let mut ops = Vec::new();
        for i in 0..n {
            let db = dir.join(format!("op{i}.sqlite"));
            ops.push(start(i, db.to_str().unwrap(), clock.clone()).await);
        }
        let (list, keys) = keyed_list(n, &dir);
        Net {
            ops,
            list,
            keys,
            clock,
        }
    }
    fn client(&self) -> Client {
        client(
            &self.ops.iter().collect::<Vec<_>>(),
            self.list.clone(),
            self.keys.clone(),
        )
    }
    fn entry(&self, server_id: &[u8; 32]) -> ServerEntry {
        self.list
            .entries()
            .iter()
            .find(|e| &e.server_id == server_id)
            .unwrap()
            .clone()
    }
    fn stop(&self, server_id: &[u8; 32]) {
        self.ops[index_of(server_id)].task.abort();
    }
}

#[derive(Default)]
struct Db(HashMap<[u8; 32], Vec<FirstContact>>);
impl FirstContactDb for Db {
    fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact> {
        self.0.get(tag).cloned().unwrap_or_default()
    }
}
impl Db {
    fn pay(&mut self, ek: &[u8; 1184], height: u32, rng: &mut StdRng) {
        let fc = first_contact(ek, rng).unwrap();
        self.0.entry(fc.tag0).or_default().push(FirstContact {
            c: fc.c,
            memo: vec![],
            height,
            receipt: None,
        });
    }
}

/// Split mode, honest flow: Bob splits each entry over a pair of
/// operators. A sender gets operator 1's share and a ticket, redeems the
/// ticket at operator 2, and opens a valid entry. Operator 1's share alone
/// does not open, even for someone holding the public handle. Both
/// operators report the same indices served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_honest_flow() {
    let net = Net::new("split-honest", 2).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let mut st = RecipientState::default();
    let p = c
        .publish_split(&bob, &mut st, &net.keys, 4, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let ranked: Vec<[u8; 32]> = c
        .operators_for(&h.id())
        .iter()
        .map(|e| e.server_id)
        .collect();
    assert_eq!((p[0].first_op, p[0].second_op), (ranked[0], ranked[1]));
    assert_eq!((p[0].first, p[0].count), (0, 4));
    assert_eq!(st.next_index, 4);
    assert_eq!(st.split_ranges.len(), 1);

    // Step by step: operator 1's share is opaque on its own.
    let op1 = net.entry(&ranked[0]);
    let (share, ticket) = c.split_fetch_first(&op1, &h.id(), NOW).await.unwrap();
    assert_eq!(
        (ticket.issuer, ticket.redeemer, ticket.slot),
        (ranked[0], ranked[1], bob.slot(0))
    );
    // The slot is opaque: it reveals no index, and only Bob maps it back.
    assert_ne!(&ticket.slot[..4], &0u32.to_le_bytes()[..]);
    assert_eq!(bob.locate_slots(&[ticket.slot], 4, 16).0[&ticket.slot], 0);
    assert!(ticket.verify(&net.keys[&ranked[0]]));
    assert!(open_sealed(&h.seal_key(), &share).is_none());
    let f = c.split_redeem(&h, &share, &ticket, NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, bob.address(0).ek);

    // The usual way.
    let f = c.fetch_split_address(&h, NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, bob.address(1).ek);
    assert_eq!(f.ticket.slot, bob.slot(1));

    for (id, role) in [(ranked[0], 1u8), (ranked[1], 2)] {
        let s = c.split_status(&bob, &net.entry(&id), NOW_H).await.unwrap();
        assert_eq!(s.role as u8, role);
        assert_eq!(s.served, vec![bob.slot(0), bob.slot(1)]);
        assert_eq!((s.held, s.remaining), (4, 2));
        assert!(s.conflicts.is_empty());
    }
    // A split handle is not a v0 handle at these operators.
    let e = c.fetch_address(&h, NOW).await.err().unwrap();
    assert!(
        e.attempts.iter().all(|(_, w)| w.contains("UnknownHandle")),
        "{e}"
    );
}

/// Operator 1 double-serving is caught: after Alice redeemed index 0,
/// operator 1 issues a second ticket for it to Carol. Operator 2 refuses
/// Carol, so only one sender ever holds the entry, and keeps both tickets:
/// evidence that verifies under operator 1's list key alone. Also the
/// other order, where operator 1 redeems first to read the entry itself:
/// the honest sender is refused and fails over, and the evidence is the
/// same. A replay of an honoured ticket is refused without framing anyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_double_serve_detected() {
    let net = Net::new("split-double", 2).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let mut st = RecipientState::default();
    let p = c
        .publish_split(&bob, &mut st, &net.keys, 4, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let (op1, op2) = (p[0].first_op, p[0].second_op);
    let op1_key = op_key(index_of(&op1));

    // Alice, honestly.
    let alice = c.fetch_split_address(&h, NOW).await.unwrap();
    let t1 = alice.ticket;
    assert_eq!(t1.slot, bob.slot(0));

    // Operator 1 kept share_1 of index 0 and signs a second ticket.
    let share0 = bob.split_shares(0, &bob.sealed_entry(0, EXPIRY))[0];
    let t2 = Ticket::sign(&op1_key, op1, op2, h.id(), bob.slot(0), [0x22; 16]);
    match c.split_redeem(&h, &share0, &t2, NOW).await {
        Err(SplitFetchError::TicketUsed { earlier }) => assert_eq!(*earlier, t1),
        other => panic!("expected TicketUsed, got {:?}", other.err()),
    }
    // A replay of Alice's own ticket is refused, and is not evidence.
    match c.split_redeem(&h, &share0, &t1, NOW).await {
        Err(SplitFetchError::TicketUsed { earlier }) => assert_eq!(*earlier, t1),
        other => panic!("expected TicketUsed, got {:?}", other.err()),
    }

    // The other order: operator 1 redeems a ticket for index 1 itself
    // first, then serves index 1 to Dave with the ticket it signs for him.
    let share1 = bob.split_shares(1, &bob.sealed_entry(1, EXPIRY))[0];
    let t3 = Ticket::sign(&op1_key, op1, op2, h.id(), bob.slot(1), [0x33; 16]);
    let stolen = c.split_redeem(&h, &share1, &t3, NOW).await.unwrap();
    assert_eq!(stolen.entry.entry.ek, bob.address(1).ek);
    let e = c.fetch_split_address(&h, NOW).await.err().unwrap();
    assert!(e.attempts[0].1.contains("already redeemed"), "{e}");

    let s = c.split_status(&bob, &net.entry(&op2), NOW_H).await.unwrap();
    assert_eq!(s.conflicts.len(), 2, "replays are not conflicts");
    assert_eq!(
        s.conflicts[0],
        DoubleServeEvidence {
            first: t1,
            second: t2
        }
    );
    assert_eq!(s.conflicts[1].first, t3);
    assert_eq!(s.conflicts[1].second.slot, bob.slot(1));
    let op1_pub = net.keys[&op1];
    for ev in &s.conflicts {
        assert!(ev.verify(&op1_pub));
        assert!(!ev.verify(&net.keys[&op2]));
    }
    // Operator 1's own records claim each index was served once.
    let s1 = c.split_status(&bob, &net.entry(&op1), NOW_H).await.unwrap();
    assert_eq!(s1.served, vec![bob.slot(0), bob.slot(1)]);
}

/// A griefing sender cannot burn entries faster than v0 allows, cannot
/// desynchronise the two operators, and cannot frame operator 1: fetching
/// share_1 without redeeming burns one index per proof of work (as a v0
/// fetch would); operator 2 serves nothing without a valid ticket, never
/// for a forged or altered one, and never twice; the next honest sender
/// still gets matching shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_griefing_sender() {
    let net = Net::new("split-grief", 2).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let mut st = RecipientState::default();
    let p = c
        .publish_split(&bob, &mut st, &net.keys, 6, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let (op1, op2) = (net.entry(&p[0].first_op), net.entry(&p[0].second_op));

    // Three share_1 fetches, never redeemed: three indices burnt.
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(c.split_fetch_first(&op1, &h.id(), NOW).await.unwrap());
    }
    let (share0, t0) = held[0].clone();
    // Operator 2 does not serve share_2 to a plain fetch.
    assert!(matches!(
        c.split_fetch_first(&op2, &h.id(), NOW).await,
        Err(ClientError::Refused(ErrorCode::UnknownHandle))
    ));
    // A ticket signed by anyone but operator 1, or altered, is refused.
    let forged = Ticket::sign(
        &op_key(3),
        op1.server_id,
        op2.server_id,
        h.id(),
        bob.slot(3),
        [1; 16],
    );
    let mut altered = t0;
    altered.slot = bob.slot(4);
    for t in [forged, altered] {
        assert!(matches!(
            c.split_redeem(&h, &share0, &t, NOW).await,
            Err(SplitFetchError::Client(ClientError::Refused(
                ErrorCode::BadSignature
            )))
        ));
    }

    // An honest sender gets index 3, both halves matching.
    let f = c.fetch_split_address(&h, NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, bob.address(3).ek);
    // The griefer's ticket still works late, once.
    let late = c.split_redeem(&h, &share0, &t0, NOW).await.unwrap();
    assert_eq!(late.entry.entry.ek, bob.address(0).ek);
    assert!(matches!(
        c.split_redeem(&h, &share0, &t0, NOW).await,
        Err(SplitFetchError::TicketUsed { .. })
    ));

    let s1 = c.split_status(&bob, &op1, NOW_H).await.unwrap();
    let s2 = c.split_status(&bob, &op2, NOW_H).await.unwrap();
    let slots = |v: &[u32]| v.iter().map(|i| bob.slot(*i)).collect::<Vec<_>>();
    assert_eq!(s1.served, slots(&[0, 1, 2, 3]));
    assert_eq!(s2.served, slots(&[3, 0]));
    // Indices 1 and 2 are burnt: served at operator 1, orphaned at 2.
    assert_eq!((s1.remaining, s2.remaining), (2, 4));
    assert!(
        s2.conflicts.is_empty(),
        "griefing produced no false evidence"
    );
}

/// Availability: with split mode, either operator of a pair being down
/// means no entry from that pair. Operator 2 down burns the index operator
/// 1 already served. With two pairs, the sender fails over to the second;
/// with both pairs broken, the fetch fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_one_operator_down() {
    let net = Net::new("split-down", 4).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let mut st = RecipientState::default();
    let p = c
        .publish_split(&bob, &mut st, &net.keys, 3, 2, EXPIRY, NOW_H)
        .await
        .unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!((p[0].first, p[1].first), (0, 3));
    let (a1, a2, b1) = (p[0].first_op, p[0].second_op, p[1].first_op);

    // Pair A's operator 2 is down: index 0 is burnt at operator 1, and the
    // sender is served by pair B.
    net.stop(&a2);
    let f = c.fetch_split_address(&h, NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, bob.address(3).ek);
    let s = c.split_status(&bob, &net.entry(&a1), NOW_H).await.unwrap();
    assert_eq!(s.served, vec![bob.slot(0)]);

    // Pair B's operator 1 down as well: no pair is whole, no entry.
    net.stop(&b1);
    let e = c.fetch_split_address(&h, NOW).await.err().unwrap();
    assert_eq!(e.attempts.len(), 4);
    let why: HashMap<[u8; 32], String> = e.attempts.into_iter().collect();
    assert!(why[&a1].contains("operator 2"), "{}", why[&a1]);
    assert!(why[&b1].contains("transport"), "{}", why[&b1]);
    assert!(why[&p[1].second_op].contains("not operator 1"));
}

/// Masks are never reused: each operator of a pair refuses a second
/// upload to a slot it already holds, served or not, with SlotReused, and
/// the refused upload stores nothing. Fresh slots are still accepted.
/// Recovery maps the served slots back to indices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_slot_reuse_refused() {
    let net = Net::new("split-reuse", 2).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let mut st = RecipientState::default();
    let p = c
        .publish_split(&bob, &mut st, &net.keys, 3, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let (a, b) = (p[0].first_op, p[0].second_op);
    let (op1, op2) = (net.entry(&a), net.entry(&b));
    c.fetch_split_address(&h, NOW).await.unwrap();
    // A wallet that lost its state re-uploads indices 0..3 (slot 0 served,
    // 1 and 2 not), with a different expiry so every share differs.
    let seal = |j| bob.sealed_entry(j, EXPIRY + 1);
    for (op, role, peer) in [
        (&op1, Role::First, (b, net.keys[&b])),
        (&op2, Role::Second, (a, net.keys[&a])),
    ] {
        for first in [0, 2] {
            assert!(
                matches!(
                    c.upload_split_shares(&bob, op, role, peer, first, 1, &seal, NOW_H)
                        .await,
                    Err(ClientError::Refused(ErrorCode::SlotReused))
                ),
                "{role:?} accepted slot {first} twice"
            );
        }
        // A batch with one reused slot is refused whole.
        assert!(matches!(
            c.upload_split_shares(&bob, op, role, peer, 2, 2, &seal, NOW_H)
                .await,
            Err(ClientError::Refused(ErrorCode::SlotReused))
        ));
        let s = c.split_status(&bob, op, NOW_H).await.unwrap();
        assert_eq!((s.held, s.remaining), (3, 2));
        // Fresh slots are fine.
        assert!(c
            .upload_split_shares(&bob, op, role, peer, 3, 1, &seal, NOW_H)
            .await
            .is_ok());
    }
    let f = c.fetch_split_address(&h, NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, bob.address(1).ek);
    let split = c.split_served_everywhere(&bob, 0, NOW_H).await;
    assert!(split.known && split.unmatched.is_empty());
    assert_eq!(split.served, [0, 1].into());
    assert_eq!(split.high_water, 2);
}

/// Epoch subkeys, end to end: in-epoch, a sender verifies an entry signed
/// by the epoch key against the certificate the operator publishes. Bob
/// cannot release early. After the epoch, he releases the secret; the
/// operator publishes it; anyone can now forge entries for that epoch that
/// verify exactly like genuine ones, and senders reject them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_subkeys_end_to_end() {
    let net = Net::new("epoch", 2).await;
    let c = net.client();
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let e = epoch_of(NOW_H);
    let mut st = RecipientState::default();
    let p = c
        .publish_epoch_entries(&bob, &mut st, 3, 2, EXPIRY, NOW_H)
        .await
        .unwrap();
    assert_eq!(p.len(), 2);

    // In-epoch: accepted, with expiry capped at the epoch's end.
    let f = c.fetch_epoch_address(&h, NOW).await.unwrap();
    assert_eq!(f.entry.entry.expiry_hours, epoch_end(e));
    let first = p.iter().find(|x| x.server_id == f.server_id).unwrap().first;
    assert_eq!(f.entry.entry.ek, bob.address(first).ek);
    // Not a handle-key signature, so the v0 check refuses it.
    assert_eq!(f.entry.verify(&h, NOW_H), Err(EntryError::Signature));
    let op = net.entry(&f.server_id);
    let info = c.epoch_info(&op, &h.id()).await.unwrap();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].cert, bob.epoch_cert(e));
    assert!(info[0].released.is_none());

    // No early release.
    assert!(matches!(
        c.publish_epoch_cert(&bob, &op, e, true, NOW_H).await,
        Err(ClientError::Refused(ErrorCode::StaleTime))
    ));

    // After the epoch: release.
    let later = release_from(e);
    net.clock.advance(u64::from(later - NOW_H) * 3600);
    let released = c.release_epochs(&bob, e, later).await;
    assert_eq!(released.len(), 2);
    let info = c.epoch_info(&op, &h.id()).await.unwrap();
    let secret = info[0].released.expect("published");
    assert!(EpochStatus::secret_matches(&info[0].cert, &secret));

    // Anyone can now forge an epoch-e entry for an address that was never
    // Bob's; it verifies under the certified key like the genuine one.
    let fake = IntroKeys::from_seed(&[0xee; 32]).unwrap().address(0);
    let forged = sign_epoch_entry(
        &SigningKey::from_bytes(&secret),
        &info[0].cert,
        &h.id(),
        AddressEntry {
            pk: fake.pk,
            ek: fake.ek,
            expiry_hours: epoch_end(e),
        },
    )
    .unwrap();
    assert!(epoch_signature_valid(&h, &info[0].cert, &forged));
    assert!(epoch_signature_valid(&h, &info[0].cert, &f.entry));
    // Senders reject both now, and no entry of epoch e is served as valid.
    for entry in [&forged, &f.entry] {
        assert_eq!(
            verify_epoch_entry(&h, entry, &info[0], later),
            Err(EpochError::Entry(EntryError::Expired))
        );
    }
    let now = u64::from(later) * 3600;
    assert!(c.fetch_epoch_address(&h, now).await.is_err());
}

/// Handle rotation: Bob uses handle 0, rotates to 1, then to 2, with
/// senders paying on each. The old handle keeps working after a rotation.
/// Restored from the seed alone, the wallet finds all three handles (by
/// what operators report, and again with operators that remember nothing,
/// by first-contact probing) and recovers every channel; the scan stops
/// after the gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_across_two_rotations() {
    let net = Net::new("rotate", 2).await;
    let c = net.client();
    let mut rng = StdRng::seed_from_u64(9);
    let mut db = Db::default();
    let mut st = RecipientState::default();
    let mut paid: Vec<(u32, u32)> = Vec::new();

    let h0 = IntroKeys::from_seed_at(&BOB_SEED, st.handle_index).unwrap();
    c.publish(&h0, &mut st, 3, 1, EXPIRY, NOW_H).await.unwrap();
    let a = c.fetch_address(&h0.handle(), NOW).await.unwrap();
    db.pay(&a.entry.entry.ek, 100, &mut rng);
    paid.push((0, 0));
    let _unpaid = c.fetch_address(&h0.handle(), NOW).await.unwrap();

    assert_eq!(st.rotate(), 1);
    assert_eq!((st.next_index, st.ranges.len()), (0, 0));
    let h1 = IntroKeys::from_seed_at(&BOB_SEED, st.handle_index).unwrap();
    assert_ne!(h1.handle(), h0.handle());
    c.publish(&h1, &mut st, 2, 1, EXPIRY, NOW_H).await.unwrap();
    let d = c.fetch_address(&h1.handle(), NOW).await.unwrap();
    assert_eq!(d.entry.entry.ek, h1.address(0).ek);
    db.pay(&d.entry.entry.ek, 101, &mut rng);
    paid.push((1, 0));

    assert_eq!(st.rotate(), 2);
    let h2 = IntroKeys::from_seed_at(&BOB_SEED, st.handle_index).unwrap();
    c.publish(&h2, &mut st, 2, 1, EXPIRY, NOW_H).await.unwrap();
    let e = c.fetch_address(&h2.handle(), NOW).await.unwrap();
    db.pay(&e.entry.entry.ek, 102, &mut rng);
    paid.push((2, 0));
    // The retired handle 0 still serves (index 2), and its payment counts.
    let f = c.fetch_address(&h0.handle(), NOW).await.unwrap();
    assert_eq!(f.entry.entry.ek, h0.address(2).ek);
    db.pay(&f.entry.entry.ek, 103, &mut rng);
    paid.push((0, 2));

    // Restore from the seed, operators reachable.
    let used = c
        .scan_handles(
            &BOB_SEED,
            DEFAULT_HANDLE_GAP,
            DEFAULT_PROBE_INDICES,
            &db,
            NOW_H,
        )
        .await
        .unwrap();
    let idx: Vec<u32> = used.iter().map(|u| u.keys.handle_index()).collect();
    assert_eq!(idx, vec![0, 1, 2]);
    let mut channels = BTreeSet::new();
    for u in &used {
        let r = reconcile(&u.keys, u.high_water, 4, &u.served, &db);
        for ch in &r.channels {
            channels.insert((u.keys.handle_index(), ch.index));
        }
        if u.keys.handle_index() == 0 {
            assert_eq!(r.pending, vec![1]);
        }
        assert!(r.double_served.is_empty());
    }
    assert_eq!(channels, paid.iter().copied().collect());

    // Operators that remember nothing: found by first-contact probing.
    let blank = Net::new("rotate-blank", 2).await;
    let used = blank
        .client()
        .scan_handles(
            &BOB_SEED,
            DEFAULT_HANDLE_GAP,
            DEFAULT_PROBE_INDICES,
            &db,
            NOW_H,
        )
        .await
        .unwrap();
    let idx: Vec<u32> = used.iter().map(|u| u.keys.handle_index()).collect();
    assert_eq!(idx, vec![0, 1, 2]);
    // A gap of 0 is treated as 1, and with no handle known the scan ends
    // after handle 0.
    let none = blank
        .client()
        .scan_handles(&[0x01; 32], 0, DEFAULT_PROBE_INDICES, &db, NOW_H)
        .await
        .unwrap();
    assert!(none.is_empty());
}
