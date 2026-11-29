# Alignment with the Tachyon book and the shielded-protocol ZIP draft

This maps every requirement the sources place on **address distribution**
to the Tachyon Introduction Service v0 ([`SPEC.md`](../SPEC.md)). Quotes are
kept short. Terms are the book's: `pk`, `ek`, `dk`, `tag_0 = H(ek)`, `K`,
*first-contact (memo) DB*, *PKI DB*, *handshake*, *stateful sync*,
*recovery*.

Sources, pinned:

- **Book:** *A Deep Dive on Tachyon*, `book/src/revisit.md` in
  [tachyon-zcash/tachyon](https://github.com/tachyon-zcash/tachyon/blob/main/book/src/revisit.md),
  read at commit `3f594b7287` (2026-11-10). The sections used are
  "Decoupling Payment Protocol from Shielded Protocol", "Payment Protocol",
  "PIR Databases", "Full Payment Address" and "Note Discovery". Also
  `book/src/keys.md` on the payment key.
- **ZIP:** `zips/draft-tachyon-shielded-protocol.md` in
  [tachyon-zcash/zips PR #5](https://github.com/tachyon-zcash/zips/pull/5),
  head `5995e659`, sections "Keys and addresses", "Privacy and Security
  Implications" and "Non-requirements".

**There is no section titled "Open items" in the book chapter.** The open
points it raises are scattered through the text: the PKI registry's growth
and preprocessing cost, and the two "subtleties" in the
introduction-service footnote. They are collected under
[Open items in the sources](#open-items-in-the-sources) below, and our own
questions are in [SPEC § 17](../SPEC.md#17-open-questions-for-valar-and-tachyon).

Status column: **met** (the prototype does it), **met, placeholder** (the
structure is there but a value the payment protocol must fix is a
placeholder), **partial**, **out of scope** (belongs to another part of the
payment protocol; noted for completeness).

## Layering

| # | Source says | Our design | Status |
|---|---|---|---|
| L1 | ZIP, Keys and addresses: "Address management, viewing capabilities, transmission keys, note encryption, and retrieval are instead defined by higher-level payment protocols." | The introduction service is a payment-protocol component. It changes nothing in consensus and puts nothing new on chain. | met |
| L2 | ZIP, Non-requirements: "This ZIP does not prescribe payment-address formats". | The entry format (SPEC § 7) is a payment-protocol proposal, not a ZIP change. | met |
| L3 | Book, Decoupling: "Full Spend Unlinkability (attacker with ivk access) and Faerie Resistance are now the responsibilities of the payment protocol." | The service must not *add* linkability. SPEC § 13 analyses what operators, observers and senders can link. Faerie resistance is the wallet's job (book, "Note Spendability") and is untouched. | met (no new linkage beyond § 13) |

## Address

| # | Source says | Our design | Status |
|---|---|---|---|
| A1 | Book, Full Payment Address: `addr = (pk, ek)` "with two components, both minted fresh per sender". | Each entry carries one `(pk_i, ek_i)` for a fresh index `i`, and an operator serves it to at most one sender (SPEC § 10). | met |
| A2 | Book: `pk` commits "to a freshly indexed (ak, nk) pair so that payment keys from the same wallet are unlinkable". keys.md: "a receiver walks its wallet-standard derivation path to a freshly indexed (ak, nk) pair and hands the sender the pk that follows". | `pk_i` is per index. The prototype derives it as `BLAKE2b-256("TachyonIntro_Pk_", root ‖ i)`, a stand-in, because the indexed `(ak, nk)` path is a wallet standard not yet written. Real `pk` is `Poseidon("Tachyon-PkDerive", ak, nk)` (keys.md, ZIP). The book's `Com(ak, nk)` and the ZIP's Poseidon are the same role. | met, placeholder |
| A3 | Book: `ek` is "the encapsulation key of a freshly sampled ML-KEM key pair". | `ek_i` is ML-KEM-768 via the RustCrypto `ml-kem` crate (FIPS 203). | met |
| A4 | Book: "wallets invoke the derandomized `KeyGen_Internal(d, z)` with (d, z) derived from the HD-wallet master spending key, so the key pair is reproducible from the seed". | `(d ‖ z)_i = BLAKE2b-512("TachyonIntro_Ek_", root ‖ I2LEOSP_32(i))`, `root = BLAKE2b-512("TachyonIntroRoot", seed)`, then `DecapsulationKey::from_seed(d ‖ z)`, which is `KeyGen_internal(d, z)`. Index-based, so recovery knows which indices may have been handed out (SPEC § 6). Where `root` sits in ZIP 32 is an open question. | met, placeholder (hierarchy placement) |
| A5 | Book, Two freshness schedules: a "per-sender schedule for ek"; tags need "a fresh tag … for every output note". | The service implements the per-sender schedule: one `ek` per fetch. Per-note tags `tag_i = H(K, i)` are the memo layer's. | met (ek); out of scope (tags i>0) |
| A6 | Book, Payment address PKI: an `ek` "is a few kilobytes, too large for a QR code or payment URI", hence the PKI DB `H(addr) ↦ addr`. | The *handle* is short (140 characters) and fits a QR code or URI. The service returns the full `(pk, ek)`, so a first contact through the service needs no PKI DB lookup. Whether served addresses should also go into the PKI DB is an open question (SPEC § 17). | met (short handle); open (PKI DB interplay) |
| A7 | Book: the PKI registry "grows without bound", and "rerunning PIR preprocessing on every new entry is expensive". | The service's storage is bounded: a per-handle entry cap, and served blobs are erased. It does not add to the PKI DB. | met for the service; the PKI DB itself is out of scope |

## First contact

| # | Source says | Our design | Status |
|---|---|---|---|
| F1 | Book, Note Discovery: "a tentative sender makes first contact and obtains a *distinct* KEM encapsulation key ek from the recipient". | Single serving: one SQLite transaction selects the lowest unserved index, marks it served and erases it. Tested with 30 concurrent senders against 10 entries, and across a restart (SPEC § 10). | met |
| F2 | Book: the first-contact problem arises when the recipient "would rather not broadcast a private contact … or is not always online to answer handshake requests". | The recipient uploads batches in advance. Operators are always online. The recipient never talks to the sender. | met |
| F3 | Book: the simplest answer is "a dynamic URI that serves a fresh ek from a precomputed sequence on each access". | This is that idea, run by several independent operators instead of one self-hosted page (SPEC § 12). | met |
| F4 | Book, footnote: an introduction service "shares a channel with the recipient Bob, who hands it a list of fresh addresses in advance, each authenticated by a signature under a well-known public key of his". | The channel is signed Upload requests over Tor (SPEC § 8). Every entry is signed under the handle key `vk`, which is the well-known public key. | met |
| F5 | Book, footnote: "Alice then reaches the always-online service, which accepts all incoming requests." | Anyone with the handle can fetch, subject only to proof of work and the per-handle rate limit. | met |
| F6 | Book, footnote subtlety (1): "the service must vouch for the authenticity of a relayed ek, via a signature or a ZKP". | v0 uses signatures. The sender verifies with strict Ed25519 under `vk`, over `handle_id ‖ pk ‖ ek ‖ expiry`, so an operator cannot substitute or alter an address. A ZKP variant is future work (SPEC § 16). | met (signature); ZKP future |
| F7 | Book, footnote subtlety (2): it "must defend against DOS, e.g. rate-limiting through an upfront micropayment". | Per-handle token bucket and proof of work per fetch, bound to operator, handle and hour, with single-use nonces. A micropayment gate is specified as optional and not built (SPEC § 11). | partial (no micropayment yet) |
| F8 | Book: "For two payments to the same recipient to be mutually unlinkable, the sender must open a new channel". | A sender fetches again for each unlinkable payment. Each fetch is a new Tor stream, so fetches are unlinkable at the operator (SPEC § 13). | met |
| F9 | Book: "parties with an existing secure channel should still not send a randomly sampled shared secret directly". | Not affected: the service only distributes `ek`. `K` always comes from `KEM.Encaps(ek)`. | met |

## Tags

| # | Source says | Our design | Status |
|---|---|---|---|
| T1 | Book: `tag_0 = H(ek)` is the first-contact tag, so the recipient can "locate the first-contact transaction and its memo with a single PIR query". | Recovery and sync query `tag_0 = H(ek_i)` for every index handed out. `H` here is BLAKE2b-256 with a placeholder personalization, because the book leaves `H` unspecified. | met, placeholder |
| T2 | Book, rejected designs: with `tag_i = H^i(ek)`, "if ek leaks, anyone can derive the whole sequence". | The book chose `tag_0 = H(ek)`, so anyone who learns `ek` can find the first-contact transaction. That makes `ek` itself sensitive metadata. Entries are therefore **sealed**, and operators who do not know the handle cannot read `ek` or compute `tag_0` (SPEC § 9, § 13). | met |
| T3 | Book: the first-contact tag "cannot depend on K". | Unchanged. | met |

## Stateful sync

| # | Source says | Our design | Status |
|---|---|---|---|
| S1 | Book: "the recipient first settles any new handshakes by querying the first-contact memo DB at tag_0 = H(ek), for each ek it handed out in an address". | To know which `ek`s were handed out, the recipient asks each operator for its Status (signed request): served indices and `next_index` (SPEC § 14). | met |
| S2 | Book, minimal per-sender state: `(idx_ek, blk_fc, n)`. | A recovered `Channel` carries `idx_ek`, `blk_fc` and `K`. `n` belongs to the memo layer. | met |

## Recovery

| # | Source says | Our design | Status |
|---|---|---|---|
| R1 | Book: "a wallet must be recoverable from the mnemonic alone". | Every address is a function of the seed and an index. The restored wallet scans `0 .. high_water + gap` and recovers `K` for each hit by decapsulating with `dk_i` from the seed (SPEC § 15). Tested end to end. | met |
| R2 | Book: periodically "encrypt the minimal state under authenticated encryption and post the ciphertext on chain". | The high-water mark is taken as the maximum of the local state, every operator's `next_index` and the wallet-state ciphertext's value. The prototype does not build the ciphertext. SPEC § 17 asks to include the intro high-water mark in it. | partial |
| R3 | Book: recovery is "ideally accelerated by PIR servers when available". | `FirstContactDb` is the PIR lookup interface. The prototype uses an in-memory or JSON stand-in. | met (interface) |

## Privacy (ZIP)

| # | Source says | Our design | Status |
|---|---|---|---|
| P1 | ZIP: "PIR can hide which records a recipient requests from a retrieval service, but does not conceal the published ciphertexts or, by itself, all network metadata." | Every request goes over Tor, through Zunker Post's transport, one stream per request. Senders send no identifier, cookie or account. What an operator still learns is listed in SPEC § 13. | met |
| P2 | ZIP: "A valid shielded proof does not establish that the intended recipient has received or can recover the note opening." | Recovery reconciliation reports **pending** (served, not yet paid), **double-served** and **unreported** indices, so the recipient knows what it cannot yet account for. | met |

## Open items in the sources

The chapter has no "Open items" section. These are the open points it does
raise:

1. **PKI DB growth and preprocessing** ("Two concerns remain open: the
   registry grows without bound, and rerunning PIR preprocessing on every
   new entry is expensive"). The service avoids the PKI DB for first
   contact. Whether it should feed the PKI DB is SPEC § 17 Q4.
2. **Introduction-service authenticity** (footnote, subtlety 1). Signature
   v0 is built; ZKP is SPEC § 16.
3. **Introduction-service DoS** (footnote, subtlety 2). Rate limiting and
   PoW are built; the micropayment gate is SPEC § 11 and Q8.

## Discrepancies noticed

- **`pk` definition.** The book writes `pk = Com(ak, nk)`. keys.md and the
  ZIP write `pk = Poseidon(ak_x, ak_y, nk)` under `Tachyon-PkDerive`. We
  treat `pk` as an opaque 32-byte field element either way.
- **Who derives `(d, z)`.** The book says "derived from the HD-wallet master
  spending key". The ZIP and keys.md leave the derivation path to wallet
  standards. We derive from the seed with our own domain separation and ask
  where it belongs (SPEC § 17 Q3).
