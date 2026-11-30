//! Test vectors for the optional modes (`vectors/public_handles.json`):
//! handle rotation (SPEC § 22), split mode (SPEC § 20) and epoch subkeys
//! (SPEC § 21). This test recomputes every vector and compares it with the
//! committed file; run with `INTRO_BLESS=1` to rewrite it.

use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use intro_core::epoch::{
    entry_epoch, epoch_end, epoch_signed_message, release_from, EpochCert, EpochStatus, EPOCH_CERT,
    EPOCH_ENTRY, EPOCH_HOURS, EPOCH_KEY, EPOCH_PUBLISH_SIG, RELEASE_DELAY_HOURS,
};
use intro_core::rotation::HANDLE_ROTATE;
use intro_core::split::{
    xor, DoubleServeEvidence, Role, Ticket, SLOT, SLOT_KEY, SPLIT_MASK, SPLIT_STATUS_SIG,
    SPLIT_UPLOAD_SIG, TICKET_SIG,
};
use intro_core::wire::Fetch;
use intro_core::wire_ext::{
    EpochPublish, ExtRequest, ExtResponse, SplitStatusInfo, SplitStatusRequest, SplitUpload,
};
use intro_core::IntroKeys;
use serde_json::{json, Value};

/// The test seed: bytes 0x00..0x1f (as in the v0 vectors).
fn seed() -> Vec<u8> {
    (0u8..32).collect()
}

fn pers(x: &[u8; 16]) -> String {
    String::from_utf8(x.to_vec()).unwrap()
}

/// Hour 500 000 is in epoch 2976, which ends at hour 500 136.
const HOUR: u32 = 500_000;
const OP1: [u8; 32] = [0x61; 32];
const SID1: [u8; 32] = [0x11; 32];
const SID2: [u8; 32] = [0x12; 32];

fn rotation() -> Value {
    let handles: Vec<Value> = [0u32, 1, 2]
        .iter()
        .map(|&h| {
            let k = IntroKeys::from_seed_at(&seed(), h).unwrap();
            let hd = k.handle();
            json!({
                "handle_index": h,
                "vk": hex::encode(hd.vk),
                "seal_secret": hex::encode(hd.seal_secret),
                "handle_id": hex::encode(hd.id()),
                "encoded": hd.encode(),
                "ek0_prefix": hex::encode(&k.address(0).ek[..32]),
            })
        })
        .collect();
    json!({
        "personalization": pers(HANDLE_ROTATE),
        "note": "handle 0 is the v0 handle of address_derivation.json",
        "handles": handles,
    })
}

fn split() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let expiry = HOUR + 24;
    let sealed = k.sealed_entry(0, expiry);
    let [s1, s2] = k.split_shares(0, &sealed);
    assert_eq!(xor(&s1, &s2), sealed);
    let op = SigningKey::from_bytes(&OP1);
    let hid = k.handle().id();
    let slot0 = k.slot(0);
    let slots: Vec<Value> = [0u32, 1, 7]
        .iter()
        .map(|&i| json!({ "index": i, "slot": hex::encode(k.slot(i)) }))
        .collect();
    let t1 = Ticket::sign(&op, SID1, SID2, hid, slot0, [0xa1; 16]);
    let t2 = Ticket::sign(&op, SID1, SID2, hid, slot0, [0xa2; 16]);
    let up2 = SplitUpload::sign(
        k.signing_key(),
        SID2,
        Role::Second,
        SID1,
        op.verifying_key().to_bytes(),
        HOUR,
        vec![(slot0, s2)],
    );
    let status = SplitStatusRequest::sign(k.signing_key(), SID2, HOUR);
    json!({
        "personalizations": {
            "mask": pers(SPLIT_MASK), "slot_key": pers(SLOT_KEY), "slot": pers(SLOT),
            "ticket": pers(TICKET_SIG),
            "split_upload": pers(SPLIT_UPLOAD_SIG), "split_status": pers(SPLIT_STATUS_SIG),
        },
        "index": 0,
        "slot_key": hex::encode(k.slot_key()),
        "slots": slots,
        "expiry_hours": expiry,
        "sealed": hex::encode(sealed),
        "share_1": hex::encode(s1),
        "share_2": hex::encode(s2),
        "operator_1": {
            "server_id": hex::encode(SID1),
            "operator_key_seed": hex::encode(OP1),
            "operator_pubkey": hex::encode(op.verifying_key().to_bytes()),
        },
        "operator_2_server_id": hex::encode(SID2),
        "ticket": {
            "signed_message": hex::encode(t1.signed_message()),
            "encoded": hex::encode(t1.to_bytes()),
        },
        "second_ticket_same_index": hex::encode(t2.to_bytes()),
        "requests": {
            "split_upload_role2": hex::encode(ExtRequest::SplitUpload(up2).encode()),
            "split_fetch": hex::encode(ExtRequest::SplitFetch(Fetch { handle_id: hid, hour: HOUR, nonce: 7 }).encode()),
            "split_redeem": hex::encode(ExtRequest::SplitRedeem(t1).encode()),
            "split_status": hex::encode(ExtRequest::SplitStatus(status).encode()),
        },
        "responses": {
            "share_1": hex::encode(ExtResponse::Share1(Box::new(s1), t1).encode()),
            "share_2": hex::encode(ExtResponse::Share2(Box::new(s2)).encode()),
            "ticket_used": hex::encode(ExtResponse::TicketUsed(t1).encode()),
            "split_status_with_evidence": hex::encode(ExtResponse::SplitStatus(SplitStatusInfo {
                role: Role::Second, held: 1, remaining: 0, served: vec![slot0],
                conflicts: vec![DoubleServeEvidence { first: t1, second: t2 }],
            }).encode()),
        },
    })
}

fn epoch() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let expiry = HOUR + 24;
    let e = entry_epoch(expiry).unwrap();
    let cert = k.epoch_cert(e);
    let entry = k.epoch_signed_entry(0, expiry).unwrap();
    let publish = EpochPublish::sign(k.signing_key(), SID1, HOUR, cert, None);
    let release = EpochPublish::sign(
        k.signing_key(),
        SID1,
        release_from(e),
        cert,
        Some(k.epoch_key(e).to_bytes()),
    );
    json!({
        "personalizations": {
            "epoch_key": pers(EPOCH_KEY), "cert": pers(EPOCH_CERT),
            "entry": pers(EPOCH_ENTRY), "publish": pers(EPOCH_PUBLISH_SIG),
        },
        "epoch_hours": EPOCH_HOURS,
        "release_delay_hours": RELEASE_DELAY_HOURS,
        "now_hours": HOUR,
        "expiry_hours": expiry,
        "epoch": e,
        "epoch_end": epoch_end(e),
        "release_from": release_from(e),
        "epoch_key_seed": hex::encode(k.epoch_key(e).to_bytes()),
        "cert": {
            "signed_message": hex::encode(EpochCert::signed_message(&k.handle().id(), e, &cert.epoch_vk)),
            "encoded": hex::encode(cert.to_bytes()),
        },
        "entry": {
            "signed_message_prefix": hex::encode(&epoch_signed_message(&k.handle().id(), e, &entry.entry)[..54]),
            "sig": hex::encode(entry.sig),
            "sealed": hex::encode(k.sealed_epoch_entry(0, expiry).unwrap()),
        },
        "requests": {
            "epoch_publish": hex::encode(ExtRequest::EpochPublish(publish).encode()),
            "epoch_release": hex::encode(ExtRequest::EpochPublish(release).encode()),
            "epoch_query": hex::encode(ExtRequest::EpochQuery(k.handle().id()).encode()),
        },
        "responses": {
            "epoch_info_released": hex::encode(ExtResponse::EpochInfo(vec![EpochStatus {
                cert, released: Some(k.epoch_key(e).to_bytes()),
            }]).encode()),
        },
    })
}

fn check(name: &str, v: Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    if std::env::var_os("INTRO_BLESS").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{} missing; run with INTRO_BLESS=1", path.display()));
    assert!(
        committed == text,
        "{name} differs from the implementation; rerun with INTRO_BLESS=1 if intended"
    );
}

/// SPEC § 20, § 21, § 22.
#[test]
fn public_handle_vectors_match() {
    check(
        "public_handles.json",
        json!({
            "description": "Optional modes for public handles: handle rotation (SPEC § 22), split mode (SPEC § 20), epoch subkeys (SPEC § 21). Seed 00..1f.",
            "seed": hex::encode(seed()),
            "rotation": rotation(),
            "split": split(),
            "epoch": epoch(),
        }),
    );
}

/// The committed requests decode and verify through the public API.
#[test]
fn public_handle_vectors_round_trip() {
    let s = split();
    let req = hex::decode(s["requests"]["split_upload_role2"].as_str().unwrap()).unwrap();
    let Some(ExtRequest::SplitUpload(u)) = ExtRequest::decode(&req) else {
        panic!()
    };
    assert!(u.verify());
    let op_pub = SigningKey::from_bytes(&OP1).verifying_key().to_bytes();
    let t = hex::decode(s["ticket"]["encoded"].as_str().unwrap()).unwrap();
    assert!(Ticket::from_bytes(&t.try_into().unwrap()).verify(&op_pub));
    let e = epoch();
    let req = hex::decode(e["requests"]["epoch_release"].as_str().unwrap()).unwrap();
    let Some(ExtRequest::EpochPublish(p)) = ExtRequest::decode(&req) else {
        panic!()
    };
    assert!(p.verify() && p.cert.verify(&p.vk));
    assert!(EpochStatus::secret_matches(&p.cert, &p.secret.unwrap()));
}
