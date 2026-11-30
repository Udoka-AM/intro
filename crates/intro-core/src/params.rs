//! Sizes, versions and domain separators. SPEC § Parameters.

/// Protocol version carried in every signed message and request.
pub const VERSION: u8 = 0;

/// The only network this prototype supports: Zcash testnet. Bound into
/// every signed entry and into the handle encoding. SPEC § Parameters.
pub const NETWORK_TESTNET: u8 = 1;

/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const CT_LEN: usize = 1088;
/// Payment key `pk` length: one Pallas base-field element (32 bytes).
pub const PK_LEN: usize = 32;
/// Ed25519 signature length.
pub const SIG_LEN: usize = 64;
/// A signed entry: `pk ‖ ek ‖ expiry_hours (u32) ‖ sig`.
pub const ENTRY_LEN: usize = PK_LEN + EK_LEN + 4 + SIG_LEN;
/// Nonce length of the sealing AEAD.
pub const NONCE_LEN: usize = 12;
/// Tag length of the sealing AEAD.
pub const TAG_LEN: usize = 16;
/// A sealed entry as stored and served: `nonce ‖ ciphertext ‖ tag`.
pub const SEALED_LEN: usize = NONCE_LEN + ENTRY_LEN + TAG_LEN;
/// Most entries in one upload.
pub const MAX_BATCH: usize = 256;
/// Allowed clock difference for signed requests, in hours.
pub const MAX_SKEW_HOURS: u32 = 1;
/// Default fetch proof-of-work difficulty, in leading zero bits (about
/// 65,000 BLAKE2b evaluations). SPEC § Denial of service.
pub const DEFAULT_POW_BITS: u32 = 16;
/// How many operators a recipient spreads its batches over. SPEC § Operators.
pub const DEFAULT_REPLICAS: usize = 2;

/// BLAKE2b personalizations (16 bytes each). All are this prototype's own;
/// those marked *placeholder* stand in for values the Tachyon payment
/// protocol must define (SPEC § Open questions). Needs human crypto review.
pub mod personalization {
    /// `root = BLAKE2b-512(ROOT, seed)`.
    pub const ROOT: &[u8; 16] = b"TachyonIntroRoot";
    /// `(d ‖ z) = BLAKE2b-512(EK_SEED, root ‖ I2LEOSP_32(index))`.
    pub const EK_SEED: &[u8; 16] = b"TachyonIntro_Ek_";
    /// *Placeholder* payment key: `BLAKE2b-256(PK, root ‖ I2LEOSP_32(index))`.
    /// The real `pk` is `Poseidon("Tachyon-PkDerive", ak, nk)` for a freshly
    /// indexed `(ak, nk)`; see SPEC § Address derivation.
    pub const PK_PLACEHOLDER: &[u8; 16] = b"TachyonIntro_Pk_";
    /// *Placeholder* first-contact tag `tag_0 = H(ek)`.
    pub const TAG0: &[u8; 16] = b"TachyonIntro_Tg0";
    /// Handle signing key seed: `BLAKE2b-256(HANDLE_KEY, root)`.
    pub const HANDLE_KEY: &[u8; 16] = b"TachyonIntro_Hdl";
    /// Handle seal secret: `BLAKE2b-256(SEAL_SECRET, root)`.
    pub const SEAL_SECRET: &[u8; 16] = b"TachyonIntroSeal";
    /// Seal key from the seal secret: `BLAKE2b-256(SEAL_KEY, seal_secret)`.
    pub const SEAL_KEY: &[u8; 16] = b"TachyonIntroSKey";
    /// Synthetic sealing nonce: `BLAKE2b-256(NONCE, seal_key ‖ plaintext)[..12]`.
    pub const NONCE: &[u8; 16] = b"TachyonIntroNonc";
    /// `handle_id = BLAKE2b-256(HANDLE_ID, vk)`.
    pub const HANDLE_ID: &[u8; 16] = b"TachyonIntro_Hid";
    /// Context prefix of the entry signature message.
    pub const ENTRY_SIG: &[u8; 16] = b"TachyonIntro_Ent";
    /// Context prefix of the upload signature message.
    pub const UPLOAD_SIG: &[u8; 16] = b"TachyonIntro_Upl";
    /// Context prefix of the status signature message.
    pub const STATUS_SIG: &[u8; 16] = b"TachyonIntro_Sta";
    /// Fetch proof of work.
    pub const POW: &[u8; 16] = b"TachyonIntro_PoW";
    /// Operator selection (rendezvous over the signed Server List).
    pub const SELECT: &[u8; 16] = b"TachyonIntro_Sel";
    /// Context prefix of a fetch receipt's signed message. SPEC § 10.
    pub const RECEIPT_SIG: &[u8; 16] = b"TachyonIntro_Rct";
    /// `entry_digest = BLAKE2b-256(RECEIPT_DIGEST, bytes the operator served)`.
    pub const RECEIPT_DIGEST: &[u8; 16] = b"TachyonIntro_RcD";
}
