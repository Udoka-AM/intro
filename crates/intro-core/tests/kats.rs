//! Known-answer tests against independent, official sources, for the three
//! primitives the service relies on, using the same crates and the same
//! entry points as the implementation:
//!
//! - **ML-KEM-768** (FIPS 203): NIST ACVP vectors (`tests/kat/acvp_mlkem768.json`)
//!   for `KeyGen_internal(d, z)` (our derivation path), deterministic
//!   encapsulation, decapsulation including implicit rejection, and the
//!   encapsulation-key check senders run.
//! - **Ed25519** (RFC 8032 § 7.1, `tests/kat/rfc8032_ed25519.json`): signing
//!   and strict verification.
//! - **ChaCha20-Poly1305** (RFC 8439 § 2.8.2 and A.5,
//!   `tests/kat/rfc8439_chacha20poly1305.json`): seal and open.
//!
//! The JSON files were extracted from the published documents; each records
//! its source. Spec: SPEC § Test vectors.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/kat")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().unwrap()
}

/// FIPS 203 `ML-KEM.KeyGen_internal(d, z)`: the derivation this service
/// uses for every address (SPEC § Address derivation). Both `ek` and the
/// expanded `dk` must match NIST's.
#[test]
#[allow(deprecated)] // expanded dk encoding, only to compare with ACVP
fn mlkem768_keygen_acvp() {
    use ml_kem::ExpandedKeyEncoding;
    let v = load("acvp_mlkem768.json");
    let tests = v["keyGen"].as_array().unwrap();
    assert_eq!(tests.len(), 10);
    for t in tests {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&hx(&t["d"]));
        seed[32..].copy_from_slice(&hx(&t["z"]));
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed));
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            &hx(&t["ek"])[..],
            "tcId {}",
            t["tcId"]
        );
        assert_eq!(
            dk.to_expanded_bytes().as_slice(),
            &hx(&t["dk"])[..],
            "tcId {}",
            t["tcId"]
        );
    }
}

/// FIPS 203 `ML-KEM.Encaps_internal(ek, m)` and decapsulation of the result.
#[test]
#[allow(deprecated)]
fn mlkem768_encapsulation_acvp() {
    use ml_kem::ExpandedKeyEncoding;
    let v = load("acvp_mlkem768.json");
    for t in v["encapsulation"].as_array().unwrap() {
        let ek = EncapsulationKey::<MlKem768>::new(&arr::<1184>(&t["ek"]).into()).unwrap();
        let m: Array<u8, _> = arr::<32>(&t["m"]).into();
        let (c, k) = ek.encapsulate_deterministic(&m);
        assert_eq!(c.as_slice(), &hx(&t["c"])[..], "tcId {}", t["tcId"]);
        assert_eq!(k.as_slice(), &hx(&t["k"])[..], "tcId {}", t["tcId"]);
        let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(&arr::<2400>(&t["dk"]).into())
            .unwrap();
        assert_eq!(dk.decapsulate(&c).as_slice(), &hx(&t["k"])[..]);
    }
}

/// FIPS 203 decapsulation, including modified ciphertexts that must yield
/// the implicit-rejection key `J(z ‖ c)` rather than an error.
#[test]
#[allow(deprecated)]
fn mlkem768_decapsulation_acvp() {
    use ml_kem::ExpandedKeyEncoding;
    let v = load("acvp_mlkem768.json");
    let tests = v["decapsulation"].as_array().unwrap();
    assert_eq!(tests.len(), 10);
    for t in tests {
        let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(&arr::<2400>(&t["dk"]).into())
            .unwrap();
        let c: Array<u8, _> = arr::<1088>(&t["c"]).into();
        assert_eq!(
            dk.decapsulate(&c).as_slice(),
            &hx(&t["k"])[..],
            "tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
    }
}

/// FIPS 203 § 7.2 input checks on `ek`, which senders run on every fetched
/// address (SPEC § Batch entries, check 4).
///
/// The ACVP `encapsulationKeyCheck` group for ML-KEM-768 has valid 1184-byte
/// keys, which must be accepted, and invalid keys that are 1600 bytes long
/// (in every parameter set the invalid keys are 416 bytes longer than a
/// valid key). Those invalid keys are rejected by length, as our fixed-size
/// wire format and `EncapsulationKey::new` do, so they do not exercise the
/// modulus check itself. That is covered separately below, on a key
/// constructed from a valid ACVP key per FIPS 203 § 7.2 (not an ACVP vector).
#[test]
fn mlkem768_encapsulation_key_check_acvp() {
    let v = load("acvp_mlkem768.json");
    let tests = v["encapsulationKeyCheck"].as_array().unwrap();
    assert_eq!(tests.len(), 10);
    let (mut valid, mut invalid) = (0, 0);
    for t in tests {
        let ek = hx(&t["ek"]);
        let accepted = <[u8; 1184]>::try_from(ek.as_slice())
            .ok()
            .is_some_and(|ek| EncapsulationKey::<MlKem768>::new(&ek.into()).is_ok());
        assert_eq!(
            accepted,
            t["testPassed"].as_bool().unwrap(),
            "tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
        if accepted {
            valid += 1;
        } else {
            invalid += 1;
        }
    }
    assert!(valid > 0 && invalid > 0);
}

/// FIPS 203 § 7.2 modulus check: `ek` must equal
/// `ByteEncode_12(ByteDecode_12(ek))`, i.e. every 12-bit coefficient is
/// below q = 3329. Constructed from a valid ACVP key by setting the first
/// coefficient to 4095; not an ACVP vector.
#[test]
fn mlkem768_modulus_check_constructed() {
    let v = load("acvp_mlkem768.json");
    let mut ek = arr::<1184>(
        &v["encapsulationKeyCheck"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["testPassed"].as_bool().unwrap())
            .unwrap()["ek"],
    );
    assert!(EncapsulationKey::<MlKem768>::new(&ek.into()).is_ok());
    // Coefficient 0 is the low 12 bits of bytes 0..2 (little-endian packing).
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert!(EncapsulationKey::<MlKem768>::new(&ek.into()).is_err());
}

/// RFC 8032 § 7.1: Ed25519 keys and signatures, and strict verification
/// (which the service uses for entries, uploads and status requests).
#[test]
fn ed25519_rfc8032() {
    let v = load("rfc8032_ed25519.json");
    let tests = v["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 5);
    for t in tests {
        let sk = SigningKey::from_bytes(&arr::<32>(&t["secret_key"]));
        let pk = arr::<32>(&t["public_key"]);
        assert_eq!(sk.verifying_key().to_bytes(), pk, "TEST {}", t["name"]);
        let msg = hx(&t["message"]);
        let sig = sk.sign(&msg);
        assert_eq!(
            sig.to_bytes(),
            arr::<64>(&t["signature"]),
            "TEST {}",
            t["name"]
        );
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        assert!(vk
            .verify_strict(&msg, &Signature::from_bytes(&arr::<64>(&t["signature"])))
            .is_ok());
        let mut bad = arr::<64>(&t["signature"]);
        bad[0] ^= 1;
        assert!(vk
            .verify_strict(&msg, &Signature::from_bytes(&bad))
            .is_err());
    }
}

/// RFC 8439 § 2.8.2 and A.5: AEAD_CHACHA20_POLY1305 encryption and
/// decryption (the sealing AEAD, SPEC § Sealing; the service uses an empty
/// AAD, these vectors exercise AAD too).
#[test]
fn chacha20poly1305_rfc8439() {
    let v = load("rfc8439_chacha20poly1305.json");
    let tests = v["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    for t in tests {
        let key = arr::<32>(&t["key"]);
        let nonce = Nonce::from(arr::<12>(&t["nonce"]));
        let aad = hx(&t["aad"]);
        let pt = hx(&t["plaintext"]);
        let aead = ChaCha20Poly1305::new(&key.into());
        let mut buf = pt.clone();
        let tag = aead
            .encrypt_inout_detached(&nonce, &aad, (&mut buf[..]).into())
            .unwrap();
        assert_eq!(buf, hx(&t["ciphertext"]), "{}", t["name"]);
        assert_eq!(&tag[..], &hx(&t["tag"])[..], "{}", t["name"]);
        let mut ct = hx(&t["ciphertext"]);
        aead.decrypt_inout_detached(
            &nonce,
            &aad,
            (&mut ct[..]).into(),
            &Tag::from(arr::<16>(&t["tag"])),
        )
        .unwrap();
        assert_eq!(ct, pt);
        let mut bad = arr::<16>(&t["tag"]);
        bad[15] ^= 1;
        let mut ct = hx(&t["ciphertext"]);
        assert!(aead
            .decrypt_inout_detached(&nonce, &aad, (&mut ct[..]).into(), &Tag::from(bad))
            .is_err());
    }
}
