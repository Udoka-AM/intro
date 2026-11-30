//! Test vectors (`vectors/*.json`): address derivation, batch signing and
//! the fetch flow. This test recomputes every vector and compares it with
//! the committed files; run with `INTRO_BLESS=1` to rewrite them.
//! Spec: SPEC § Test vectors.

use std::path::PathBuf;

use intro_core::derive::tag0;
use intro_core::entry::{seal, signed_message};
use intro_core::handle::Handle;
use intro_core::params::{personalization as p, DEFAULT_POW_BITS, NONCE_LEN};
use intro_core::pow;
use intro_core::wire::{ErrorCode, Fetch, Request, Response, StatusInfo, StatusRequest, Upload};
use intro_core::{IntroKeys, SignedEntry};
use serde_json::{json, Value};

/// The test seed: bytes 0x00..0x1f.
fn seed() -> Vec<u8> {
    (0u8..32).collect()
}

fn pers(x: &[u8; 16]) -> String {
    String::from_utf8(x.to_vec()).unwrap()
}

fn address_derivation() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let h = k.handle();
    let addresses: Vec<Value> = [0u32, 1, 7, 0xffff_ffff]
        .iter()
        .map(|&i| {
            let s = k.kem_seed(i);
            let a = k.address(i);
            json!({
                "index": i,
                "d": hex::encode(&s[..32]),
                "z": hex::encode(&s[32..]),
                "ek": hex::encode(&a.ek[..]),
                "pk_placeholder": hex::encode(a.pk),
                "tag0": hex::encode(tag0(&a.ek)),
            })
        })
        .collect();
    json!({
        "description": "Tachyon Introduction Service v0 address derivation (SPEC § Address derivation, § Handles). ek = ML-KEM-768.KeyGen_internal(d, z) (FIPS 203). pk and tag0 use placeholder personalizations.",
        "seed": hex::encode(seed()),
        "personalizations": {
            "root": pers(p::ROOT), "ek_seed": pers(p::EK_SEED), "pk_placeholder": pers(p::PK_PLACEHOLDER),
            "tag0": pers(p::TAG0), "handle_key": pers(p::HANDLE_KEY), "seal_secret": pers(p::SEAL_SECRET),
            "seal_key": pers(p::SEAL_KEY), "handle_id": pers(p::HANDLE_ID),
        },
        "handle": {
            "vk": hex::encode(h.vk),
            "seal_secret": hex::encode(h.seal_secret),
            "handle_id": hex::encode(h.id()),
            "seal_key": hex::encode(*h.seal_key()),
            "encoded": h.encode(),
        },
        "addresses": addresses,
    })
}

fn batch_signing() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let h = k.handle();
    let expiry = 500_720u32;
    let entries: Vec<Value> = [0u32, 1]
        .iter()
        .map(|&i| {
            let e = k.signed_entry(i, expiry);
            let bytes = e.to_bytes();
            let sealed = seal(&h.seal_key(), &bytes);
            json!({
                "index": i,
                "expiry_hours": expiry,
                "signed_message": hex::encode(signed_message(&h.id(), &e.entry)),
                "sig": hex::encode(e.sig),
                "entry": hex::encode(bytes),
                "nonce": hex::encode(&sealed[..NONCE_LEN]),
                "sealed": hex::encode(sealed),
            })
        })
        .collect();
    let server_id = [0xa1u8; 32];
    let upload = Upload::sign(
        k.signing_key(),
        server_id,
        0,
        500_000,
        vec![k.sealed_entry(0, expiry), k.sealed_entry(1, expiry)],
    );
    json!({
        "description": "Batch entry signing (Ed25519, strict) and sealing (ChaCha20-Poly1305 with a synthetic nonce), and the signed Upload request carrying them (SPEC § Batch entries, § Sealing, § Upload, § Wire format).",
        "seed": hex::encode(seed()),
        "handle_id": hex::encode(h.id()),
        "entry_signature_context": pers(p::ENTRY_SIG),
        "nonce_personalization": pers(p::NONCE),
        "entries": entries,
        "upload": {
            "context": pers(p::UPLOAD_SIG),
            "server_id": hex::encode(server_id),
            "first_index": 0,
            "issued_hours": 500_000,
            "sig": hex::encode(upload.sig),
            "request": hex::encode(Request::Upload(upload).encode()),
        },
    })
}

/// Seed of the operator key that signs the receipt in the fetch flow.
const OPERATOR_SEED: [u8; 32] = [0x61; 32];

fn fetch_flow() -> Value {
    let k = IntroKeys::from_seed(&seed()).unwrap();
    let h = k.handle();
    let server_id = [0xa1u8; 32];
    let hour = 500_000u32;
    let nonce = pow::solve(&server_id, &h.id(), hour, DEFAULT_POW_BITS, 0);
    let fetch = Request::Fetch(Fetch {
        handle_id: h.id(),
        hour,
        nonce,
    });
    let sealed = k.sealed_entry(0, 500_720);
    let operator = ed25519_dalek::SigningKey::from_bytes(&OPERATOR_SEED);
    let receipt =
        intro_core::receipt::Receipt::sign(&operator, server_id, h.id(), hour, nonce, &sealed);
    let opened = SignedEntry::open(&h, &sealed, hour).unwrap();
    let status = StatusRequest::sign(k.signing_key(), server_id, hour);
    json!({
        "description": "Fetch flow (SPEC § Fetch, § Denial of service, § Refill, § Wire format): proof of work, Fetch request, Address response, the sender's checks, and Status request/response.",
        "seed": hex::encode(seed()),
        "handle": h.encode(),
        "server_id": hex::encode(server_id),
        "hour": hour,
        "pow": {
            "personalization": pers(p::POW),
            "bits": DEFAULT_POW_BITS,
            "search_start": 0,
            "nonce": nonce,
            "hash": hex::encode(pow::pow_hash(&server_id, &h.id(), hour, nonce)),
        },
        "fetch_request": hex::encode(fetch.encode()),
        "address_response": hex::encode(
            Response::Address {
                sealed: Box::new(sealed),
                receipt_sig: receipt.sig,
            }
            .encode()
        ),
        "receipt": {
            "note": "The Address response carries only the signature; the sender rebuilds the rest (see receipts.json).",
            "operator_key_seed": hex::encode(OPERATOR_SEED),
            "operator_pubkey": hex::encode(operator.verifying_key().to_bytes()),
            "receipt_sig": hex::encode(receipt.sig),
        },
        "sender_checks": {
            "opens_under_seal_key": true,
            "signature_valid": true,
            "expiry_hours": opened.entry.expiry_hours,
            "pk": hex::encode(opened.entry.pk),
            "tag0": hex::encode(tag0(&opened.entry.ek)),
        },
        "error_responses": {
            "exhausted": hex::encode(Response::Error(ErrorCode::Exhausted).encode()),
            "rate_limited": hex::encode(Response::Error(ErrorCode::RateLimited).encode()),
            "bad_pow": hex::encode(Response::Error(ErrorCode::BadPow).encode()),
        },
        "status": {
            "context": pers(p::STATUS_SIG),
            "request": hex::encode(Request::Status(status).encode()),
            "example_response": hex::encode(Response::Status(StatusInfo { next_index: 8, remaining: 6, served: vec![0, 1] }).encode()),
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

/// SPEC § Test vectors.
#[test]
fn vectors_match() {
    check("address_derivation.json", address_derivation());
    check("batch_signing.json", batch_signing());
    check("fetch_flow.json", fetch_flow());
}

/// The vectors also parse back through the public API: the handle string,
/// and the Upload request decodes and verifies.
#[test]
fn vectors_round_trip() {
    let d = address_derivation();
    assert!(Handle::parse(d["handle"]["encoded"].as_str().unwrap()).is_ok());
    let b = batch_signing();
    let req = hex::decode(b["upload"]["request"].as_str().unwrap()).unwrap();
    let Some(Request::Upload(u)) = Request::decode(&req) else {
        panic!()
    };
    assert!(u.verify());
}
