//! Test vectors for fetch receipts (`vectors/receipts.json`, SPEC § 10).
//! This test recomputes every vector and compares it with the committed
//! file; run with `INTRO_BLESS=1` to rewrite it.

use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use intro_core::params::personalization as p;
use intro_core::receipt::{entry_digest, DoubleServeEvidence, Receipt, RECEIPT_LEN};
use intro_core::wire::{ErrorCode, Response};
use intro_core::IntroKeys;
use serde_json::{json, Value};

/// The test seed: bytes 0x00..0x1f (as in the v0 vectors).
fn seed() -> Vec<u8> {
    (0u8..32).collect()
}

fn pers(x: &[u8; 16]) -> String {
    String::from_utf8(x.to_vec()).unwrap()
}

const HOUR: u32 = 500_000;
const OPERATOR_SEED: [u8; 32] = [0x61; 32];
const SERVER_ID: [u8; 32] = [0xa1; 32];

fn receipts() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let hid = k.handle().id();
    let op = SigningKey::from_bytes(&OPERATOR_SEED);
    let sealed = k.sealed_entry(0, HOUR + 720);
    let r1 = Receipt::sign(&op, SERVER_ID, hid, HOUR, 41, &sealed);
    // The same entry served to a second fetch: a second, different receipt.
    let r2 = Receipt::sign(&op, SERVER_ID, hid, HOUR, 97, &sealed);
    let ev = DoubleServeEvidence::from_receipts(&[r1, r2]).unwrap();
    assert!(ev.verify(&op.verifying_key().to_bytes()));
    json!({
        "description": "Operator-signed fetch receipts (SPEC § 10): the entry digest, the signed message, the signature, the 172-byte receipt a sender keeps, the Address response, and a pair of receipts that is double-serve evidence. Seed 00..1f.",
        "seed": hex::encode(seed()),
        "personalizations": { "receipt": pers(p::RECEIPT_SIG), "entry_digest": pers(p::RECEIPT_DIGEST) },
        "operator": {
            "server_id": hex::encode(SERVER_ID),
            "operator_key_seed": hex::encode(OPERATOR_SEED),
            "operator_pubkey": hex::encode(op.verifying_key().to_bytes()),
        },
        "handle_id": hex::encode(hid),
        "served": {
            "note": "In v0 the bytes served are the sealed entry (index 0, expiry hour 500720).",
            "sealed": hex::encode(sealed),
            "entry_digest": hex::encode(entry_digest(&sealed)),
        },
        "receipt_len": RECEIPT_LEN,
        "receipt_1": {
            "hour": r1.hour,
            "nonce": r1.nonce,
            "signed_message": hex::encode(r1.signed_message()),
            "sig": hex::encode(r1.sig),
            "encoded": hex::encode(r1.to_bytes()),
            "address_response": hex::encode(Response::Address { sealed: Box::new(sealed), receipt_sig: r1.sig }.encode()),
        },
        "receipt_2": {
            "hour": r2.hour,
            "nonce": r2.nonce,
            "sig": hex::encode(r2.sig),
            "encoded": hex::encode(r2.to_bytes()),
        },
        "double_serve_evidence": { "receipts": ["receipt_1", "receipt_2"], "verifies": true },
        "error_responses": { "entry_reused": hex::encode(Response::Error(ErrorCode::EntryReused).encode()) },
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

/// SPEC § 10, § 19.
#[test]
fn receipt_vectors_match() {
    check("receipts.json", receipts());
}

/// The committed receipts decode, verify under the operator key, and pair up
/// as evidence; a receipt does not verify for a different operator.
#[test]
fn receipt_vectors_round_trip() {
    let v = receipts();
    let op_pub = SigningKey::from_bytes(&OPERATOR_SEED)
        .verifying_key()
        .to_bytes();
    let get = |k: &str| {
        let b = hex::decode(v[k]["encoded"].as_str().unwrap()).unwrap();
        Receipt::from_bytes(&b.try_into().unwrap())
    };
    let (r1, r2) = (get("receipt_1"), get("receipt_2"));
    assert!(r1.verify(&op_pub) && r2.verify(&op_pub));
    assert!(DoubleServeEvidence {
        first: r1,
        second: r2
    }
    .verify(&op_pub));
    let other = SigningKey::from_bytes(&[0x62; 32])
        .verifying_key()
        .to_bytes();
    assert!(!r1.verify(&other));
    let resp = hex::decode(v["receipt_1"]["address_response"].as_str().unwrap()).unwrap();
    let Some(Response::Address {
        sealed,
        receipt_sig,
    }) = Response::decode(&resp)
    else {
        panic!()
    };
    assert_eq!(receipt_sig, r1.sig);
    assert_eq!(entry_digest(&sealed[..]), r1.entry_digest);
}
