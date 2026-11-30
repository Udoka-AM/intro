# Tachyon Introduction Service v0

**Status:** draft specification with a testnet prototype in this
repository. It is not part of any ZIP. **Every cryptographic choice here
needs human review.** Values marked *placeholder* stand in for parameters
the Tachyon payment protocol has not fixed yet (§ 17).

Requirement-by-requirement mapping to the Tachyon book and the
shielded-protocol ZIP draft: [`docs/alignment.md`](docs/alignment.md).

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Status and scope

Tachyon separates the shielded protocol from the payment protocol. A
payment address is `addr = (pk, ek)`, with both parts minted fresh per
sender. Before paying, a sender has to obtain such an address from the
recipient. The book calls this the **first-contact problem**. It is hard
when the recipient will not open a private channel with every sender, or
is offline.

The book sketches an **introduction service** in a footnote: the recipient
hands an always-online service a list of fresh addresses in advance, each
signed under a well-known key, and the service gives one to each sender.
The footnote names two subtleties: authenticity, and DoS. This document
specifies such a service:

- **Freshness.** Addresses are derived deterministically from the seed by
  index, and each one is served **at most once**.
- **Authenticity.** Every address is signed under the recipient's handle
  key, and senders verify it before use.
- **Privacy.** Entries are sealed, so operators cannot read the addresses
  they serve. All access goes over Tor. Requests from different senders
  are unlinkable.
- **Accountability.** Every fetch comes with an operator-signed receipt
  (§ 10), so an operator that serves one address twice leaves evidence that
  anyone can check against the signed list.
- **Availability.** Several independent operators are taken from a signed
  list, using Zunker Post's signed Server List and rendezvous selection.
  Rate limits and proof of work protect each handle.
- **Recovery.** A wallet restored from its seed alone can reconcile the
  indices it handed out with first-contact lookups at `tag_0 = H(ek)`.

Out of scope: note encryption, tags `tag_i` for `i > 0`, the memo and
tachygram PIR databases, spendability, and witness construction. Those are
the rest of the payment protocol (book, "Payment Protocol").

## 2. Known limitations

These are properties of v0 as specified, not bugs in the prototype. Each
is worth weighing before relying on the service.

**(a) A publicly posted handle lets operators read its entries.** The seal
secret is part of the handle (§ 5). Sealing only keeps entries opaque to
operators who do *not* have the handle. If Bob posts his handle publicly,
any operator that obtains it can open every entry it stores or serves for
Bob, learn each `ek`, compute `tag_0 = H(ek)`, and find each sender's
first-contact transaction in the first-contact DB. It then recognizes on
chain which first-contact payments went to Bob's handle, and when. It
still learns nothing about amounts, and nothing about senders beyond
timing. Candidate mitigations:

- keep the seal secret out of the public handle;
- an oblivious or PIR-style fetch, so operators never hold readable entries
  and cannot tell which entry they handed out;
- designated-verifier or ZK authenticity (below), so entries need not carry
  anything an operator could open and reuse.

**(b) Entry signatures are transferable proof that an address belongs to a
handle.** Whoever holds a signed entry (the sender who fetched it, or an
operator that knows the handle) can prove to anyone that `(pk, ek)` is
Bob's. With `tag_0`, they can also prove that a given first-contact
transaction went to Bob. Signatures never appear on chain, so chain data
alone links nothing (§ 13). Candidate mitigations: designated-verifier
signatures, which convince only the sender, or a zero-knowledge proof of
correct derivation that leaves no reusable evidence (§ 16).

**(c) Double-serving links two transactions.** A malicious operator that
keeps a copy of an entry and serves it to a second sender gives both
senders the same `ek`. Both first-contact transactions then carry the
**same `tag_0`**, which any chain observer can link as payments to the
same recipient. The recipient detects this only after both have paid
(§ 12, § 15), and the on-chain linkage cannot be undone. Candidate
mitigations:

- an oblivious or PIR-style fetch with single-use entries the operator
  cannot copy in readable form;
- operator-signed fetch receipts (§ 10), so double-serving to honest
  senders is provable and punishable. They make the evidence
  non-repudiable but do not prevent the linkage;
- spreading each recipient over several operators, which limits how much
  of a recipient any one operator can affect.

**(d) A receipt is evidence about the sender.** A fetch receipt (§ 10) is
signed by the operator, and shows that a sender fetched an address of this
handle at this hour. Whoever holds it can prove that to a third party.
Epoch subkeys (§ 21) do not help, because the receipt is under the
operator's key, not the handle's. A sender therefore SHOULD delete its
receipt once it has been delivered to the recipient in the first-contact
memo, or once the payment confirms, whichever comes first. A sender that
never pays has no reason to keep it. The recipient learns nothing from a
receipt that the entry did not already tell it, and holds receipts only for
double-served indices.

**Scope of (a): first contact only.** The public-handle leak affects
**first-contact payments only**. An operator that opens an entry learns
`ek`, and so `tag_0 = H(ek)`, which locates the opening transaction. Every
later payment on that channel is tagged `tag_i = H(K, i)`, where
`K = KEM.Decaps(dk, c)` is known only to the sender and the recipient. The
operator has `ek` but not `dk`, and it never sees the sender's `K`, so it
cannot compute any `tag_i` for `i > 0`. Nor can it link later payments to
the first one, or to the handle. What leaks is "handle H received a first
contact at time T", once per sender.

**Optional modes (§ 20–22).** Three opt-in modes address parts of (a)–(c).
None is needed for v0, and they can be combined.

| Mode | (a) public handle readable | (b) transferable proof | (c) double-serving |
|---|---|---|---|
| **Split mode** (§ 20) | **Fixed against any single operator**: each operator holds one XOR share. Not against two colluding operators of a pair. | Not addressed. | **Prevented** for one misbehaving operator: operator 2 serves each index once. Operator 1 issuing a second ticket yields **signed evidence** held by operator 2. Two colluding operators can still double-serve. |
| **Epoch subkeys** (§ 21) | Not addressed. | **Fixed for ended epochs** once the recipient releases the epoch secret: anyone can then forge such entries. **Not** for the live epoch, **not** against a holder who timestamped the entry during the epoch, and **not** for operator-signed fetch receipts (§ 10), which use the operator's key (§ 2 (d)). | Not addressed. |
| **Handle rotation** (§ 22) | **Limits** it: an operator that learned one handle cannot read the next one's entries. If the new handle is also posted publicly, it is readable again. | Limits it to the handle in use when the entry was fetched. | Not addressed. |

Split mode has a cost: if either operator of a pair is down, that pair
serves nothing (§ 20). Restore from seed keeps working with all three
modes (§ 20, § 22).

## 3. Terms and roles

The book's terms are used exactly:

- `pk`: payment key.
- `ek`, `dk`: ML-KEM encapsulation and decapsulation keys.
- `K`: the shared secret from `KEM.Encaps(ek)`.
- `c`: the KEM ciphertext.
- `tag_0 = H(ek)`: the first-contact tag.
- **first-contact DB**: the book's *first-contact memo DB*, `tag => KEM.c ‖ memo`.
- **PKI DB**: `H(addr) => addr`.
- **handshake**, **stateful sync**, **recovery**.

Our own terms:

- **Handle.** The recipient's long-term public identity: an Ed25519
  verification key `vk` and a 32-byte seal secret (§ 5).
- **Entry.** One signed address `(pk, ek, expiry)` (§ 7).
- **Sealed entry.** An entry encrypted under a key derived from the seal
  secret (§ 9).
- **Operator.** Someone running an introduction server, listed in the
  signed operator list (§ 12).

Roles:

- **Recipient (Bob):** derives addresses, uploads batches, refills, and
  syncs or recovers.
- **Sender (Alice):** has Bob's handle. Fetches one address and verifies it,
  then makes first contact on chain (payment protocol).
- **Operator:** stores sealed entries, serves each one once, and enforces
  rate limits.
- **Maintainers:** sign the operator list. This is the Zunker Post Server
  List design.

```text
Bob ──Upload(signed, sealed entries)──▶ operators  (Tor; top-R by rendezvous on handle_id)
Alice ──Fetch(handle_id, PoW)──▶ operator ──▶ sealed entry ──▶ Alice opens + verifies
Alice ──first-contact tx: tag_0 = H(ek), c, memo──▶ chain ──▶ first-contact DB
Bob ──Status(signed)──▶ operators: served indices, next_index
Bob ──PIR(tag_0 = H(ek_i)) for handed-out i──▶ first-contact DB ──▶ Decaps(dk_i, c) = K
```

## 4. Parameters

| Name | Value |
|---|---|
| `VERSION` | 0 |
| network | Zcash testnet only (`NETWORK_TESTNET = 1`, bound into every entry and the handle prefix) |
| KEM | ML-KEM-768 (FIPS 203): `ek` 1184 bytes, `c` 1088 bytes |
| `pk` | 32 bytes (a Pallas base-field element; placeholder derivation) |
| signature | Ed25519 with strict verification (`verify_strict`), 64 bytes |
| entry | `pk ‖ ek ‖ I2LEOSP_32(expiry_hours) ‖ sig`, 1284 bytes |
| sealed entry | `nonce[12] ‖ ChaCha20-Poly1305(entry) ‖ tag[16]`, 1312 bytes |
| `MAX_BATCH` | 256 entries per Upload |
| `MAX_SKEW_HOURS` | 1 |
| `DEFAULT_POW_BITS` | 16 |
| `DEFAULT_REPLICAS` | 2 operators per handle |
| rate limit (default) | bucket of 10 fetches per handle, refilled at 20 per hour |

All hashes are BLAKE2b with a 16-byte personalization. All of them are this
prototype's own; `TAG0` and `PK_PLACEHOLDER` are placeholders for the
payment protocol's values (§ 17).

| Personalization | Use |
|---|---|
| `TachyonIntroRoot` | `root = BLAKE2b-512(·, seed)` |
| `TachyonIntro_Ek_` | `(d ‖ z)_i = BLAKE2b-512(·, root ‖ I2LEOSP_32(i))` |
| `TachyonIntro_Pk_` | *placeholder* `pk_i = BLAKE2b-256(·, root ‖ I2LEOSP_32(i))` |
| `TachyonIntro_Tg0` | *placeholder* `tag_0 = BLAKE2b-256(·, ek)` |
| `TachyonIntro_Hdl` | handle signing key seed `BLAKE2b-256(·, root)` |
| `TachyonIntroSeal` | seal secret `BLAKE2b-256(·, root)` |
| `TachyonIntroSKey` | seal key `BLAKE2b-256(·, seal_secret)` |
| `TachyonIntroNonc` | synthetic nonce `BLAKE2b-256(·, seal_key ‖ entry)[..12]` |
| `TachyonIntro_Hid` | `handle_id = BLAKE2b-256(·, vk)` |
| `TachyonIntro_Ent` | entry signature context |
| `TachyonIntro_Upl` | Upload signature context |
| `TachyonIntro_Sta` | Status signature context |
| `TachyonIntro_PoW` | fetch proof of work |
| `TachyonIntro_Sel` | operator selection |

## 5. Handles

```text
handle_sk   = Ed25519 signing key with seed BLAKE2b-256("TachyonIntro_Hdl", root)
vk          = handle_sk's verification key
seal_secret = BLAKE2b-256("TachyonIntroSeal", root)
handle      = "tintro0test:" ‖ hex(vk ‖ seal_secret)          (140 characters)
handle_id   = BLAKE2b-256("TachyonIntro_Hid", vk)
```

The handle is what Bob publishes: on a website, as a QR code, in a profile.
It fits in a URI, unlike `ek` (book: an `ek` "is a few kilobytes, too large
for a QR code or payment URI").

Operators learn `vk` (from uploads) and `handle_id`. They never receive the
seal secret. A sender MUST reject a handle whose `vk` is not a valid
Ed25519 point. The text encoding is a placeholder; a final one would use
Bech32m with a network-specific prefix.

## 6. Address derivation

```text
root         = BLAKE2b-512("TachyonIntroRoot", seed)                  seed: 32..252 bytes (ZIP 32)
(d ‖ z)_i    = BLAKE2b-512("TachyonIntro_Ek_", root ‖ I2LEOSP_32(i))
(ek_i, dk_i) = ML-KEM-768.KeyGen_internal(d_i, z_i)                   FIPS 203, Alg. 16
pk_i         = Poseidon("Tachyon-PkDerive", ak_i, nk_i)               for the i-th indexed (ak, nk)
               (prototype placeholder: BLAKE2b-256("TachyonIntro_Pk_", root ‖ I2LEOSP_32(i)))
addr_i       = (pk_i, ek_i)
```

- **Index-based and deterministic.** This is the book's `idx_ek`. A wallet
  restored from the seed recomputes every `addr_i` and `dk_i`, so it knows
  which addresses may have been handed out: every `i` below the high-water
  mark (§ 15).
- **Fresh per sender.** Distinct indices give independent `ek` and `pk`.
  Different indices are unlinkable to anyone who does not know `root`.
- **One index, one address.** `pk_i` and `ek_i` share the index. The
  payment protocol MAY decouple them (the book notes `pk` can be refreshed
  independently), but a shared index keeps recovery to one counter.
- **Indices are never reused.** An index whose upload failed, possibly
  after partly succeeding, is burnt (§ 8).

Where `root` sits in the ZIP 32 hierarchy, and the real `(ak_i, nk_i)` path
for `pk_i`, are wallet-standard questions (§ 17 Q2, Q3).

## 7. Batch entries

```text
msg   = "TachyonIntro_Ent" ‖ VERSION ‖ NETWORK ‖ handle_id ‖ pk ‖ ek ‖ I2LEOSP_32(expiry_hours)
sig   = Ed25519.Sign(handle_sk, msg)
entry = pk ‖ ek ‖ I2LEOSP_32(expiry_hours) ‖ sig
```

`expiry_hours` is the hour, since the Unix epoch, from which senders MUST
NOT use the address. A sender MUST check all of the following before using
an entry, and discard it otherwise:

1. it opens under the handle's seal key (§ 9);
2. `sig` verifies **strictly** under the handle's `vk` over `msg`, with the
   handle's own `handle_id`;
3. `now < expiry_hours`;
4. `ek` passes FIPS 203's encapsulation-key modulus check.

Because the signature covers `handle_id`, `pk`, `ek` and expiry, an
operator cannot substitute another address, splice `pk` from one entry with
`ek` from another, move an entry to another handle, or extend its life.
Operators can only withhold entries, or serve an entry twice (§ 12).

## 8. Upload

Bob uploads consecutive indices `first .. first+count` to an operator:

```text
Upload = 0x01 ‖ VERSION ‖ vk ‖ server_id ‖ I2LEOSP_32(first_index) ‖ I2LEOSP_32(issued_hours)
         ‖ I2LEOSP_16(count) ‖ sealed[count] ‖ sig
sig    = Ed25519.Sign(handle_sk, "TachyonIntro_Upl" ‖ (Upload up to sig))
```

The operator MUST check:

- the signature, strictly, under `vk`;
- that `server_id` is its own, so an upload cannot be replayed to another
  operator;
- `|issued_hours − now| ≤ 1`;
- `1 ≤ count ≤ 256`;
- that `first_index` is at least the handle's `next_index` there. Uploads
  are **append-only**, so an index can never be uploaded twice to one
  operator, and a replayed upload is refused;
- that the handle's total stays under the operator's cap.

Entries are stored under `handle_id(vk)`, so nobody but the holder of
`handle_sk` can add entries for a handle.

**Placement.** Bob uploads to the first `R` reachable operators in his
handle's ranking (§ 12), with **disjoint** index ranges, so no index is
held by two operators. He records each range locally (§ 14). If an upload
fails, its indices are burnt and the next operator in rank gets fresh ones.

## 9. Sealing

```text
seal_key = BLAKE2b-256("TachyonIntroSKey", seal_secret)
nonce    = BLAKE2b-256("TachyonIntroNonc", seal_key ‖ entry)[..12]
sealed   = nonce ‖ ChaCha20-Poly1305.Encrypt(seal_key, nonce, aad = "", entry)
```

Why seal? Because `tag_0 = H(ek)`, anyone who learns `ek` can locate the
first-contact transaction in the first-contact DB (book: in the rejected
designs, "if ek leaks, anyone can derive the whole sequence"). An operator
that could read entries would learn, for every address it serves, when and
whether that sender made first contact. Sealing hides `ek` and `pk` from
operators that do not know the handle.

- **Synthetic nonce.** Re-sealing an identical entry gives identical bytes.
  Two different entries collide only with probability about 2⁻⁹⁶, so the
  AEAD never sees a nonce reused with a different plaintext, even if a
  wallet re-seals after a restore.
- **Limit.** The seal secret is part of the handle. If Bob publishes his
  handle openly, operators can read it too, and sealing then only stops
  operators that do not look. § 13 discusses this; § 17 Q7 asks how handles
  should be distributed.

## 10. Fetch and single serving

### Fetch

```text
Fetch    = 0x02 ‖ VERSION ‖ handle_id ‖ I2LEOSP_32(hour) ‖ I2LEOSP_64(nonce)
Address  = 0x11 ‖ sealed ‖ receipt_sig
```

Alice ranks the operators for `handle_id` (§ 12) and tries them in order.
She skips an operator whose entry in the signed list has no operator key
(a legacy entry, all-zero `operator_pubkey`), because it cannot sign a
receipt. For each of the others, she solves the proof of work (§ 11) from a
random starting nonce, sends Fetch on a fresh Tor stream, and on Address
checks the receipt (below), then runs the checks of § 7. She moves on to
the next operator if:

- the operator is unreachable;
- it refuses (Exhausted, RateLimited, UnknownHandle, BadPow);
- its receipt does not verify; or
- it serves an entry that fails any check.

The first entry that passes every check is her address. She then makes
first contact in the payment protocol: `KEM.Encaps(ek) → (K, c)`, and an
opening transaction carrying `tag_0 = H(ek)`, `c` and the memo.

### Single serving

An operator MUST serve each entry at most once. The prototype does this in
one SQLite transaction, under a mutex: select the lowest unserved index for
the handle, mark it served with a sequence number, and erase its blob. A
served entry cannot be served again, including after a restart, because the
blob is gone. Tested with 30 concurrent senders against 10 entries: exactly
10 distinct addresses, 20 Exhausted. Also tested across a restart on the
same database.

An honest operator cannot double-serve. A malicious one can, by keeping a
copy. § 12 covers detection, and the receipts below make it provable.

### Fetch receipts

Each Address carries a receipt signature. The operator signs under the
Ed25519 `operator_pubkey` that its entry in the signed Server List already
carries (committed to by `server_id`), so the list format does not change:

```text
entry_digest = BLAKE2b-256("TachyonIntro_RcD", the bytes this operator served)
msg          = "TachyonIntro_Rct" ‖ VERSION ‖ NETWORK ‖ server_id ‖ handle_id
               ‖ I2LEOSP_32(hour) ‖ I2LEOSP_64(nonce) ‖ entry_digest
receipt_sig  = Ed25519.Sign(operator_sk, msg)
```

`hour` and `nonce` are those of the Fetch. In v0 the bytes served are the
sealed entry. The sender already knows every field except the signature, so
only the 64-byte signature travels (Address grows by 64 bytes). The receipt
the sender keeps is 172 bytes: `server_id ‖ handle_id ‖ hour ‖ nonce ‖
entry_digest ‖ receipt_sig`. A receipt is unique per fetch: PoW nonces are
single-use (§ 11), so an operator cannot hand two senders the same receipt,
and one sender fetching twice does not look like double-serving. It names
no index, so a sender does not learn how many addresses the handle has
handed out.

**Operator.** An operator MUST sign a receipt for every Address. One
without an operator key cannot, so it MUST refuse Fetch (Internal) before
consuming the proof of work or an entry. The operator also keeps the digest
of every entry it stores, after the entry has been served and its blob
erased. It MUST refuse an upload that repeats a digest it holds for the
handle, or repeats one within the upload, with **EntryReused** (11), and the
whole upload is refused. Otherwise a recipient could frame an operator by
uploading one entry at two indices. With the rule, two valid receipts from
one `server_id` over one `entry_digest` with different `(hour, nonce)` can
only mean that the operator broke the single-serving MUST. The digest
table is bounded by the per-handle entry cap. A database written before
digests were kept gets the digests of its unserved entries on opening;
served entries lost theirs with their blobs.

**Sender.** Alice verifies the receipt against the `operator_pubkey` in the
signed list before using the entry. An Address without a valid receipt
counts as operator misbehaviour (§ 12): she fails over, and reports the
operator to the maintainers. She keeps the receipt until it has been
delivered to the recipient, and SHOULD hand it over inside the first-contact
memo; she SHOULD then delete it (§ 2 (d)).

**Recipient.** For a double-served index (§ 15) the recipient takes the
receipts out of the memos it has decrypted. Two receipts that name the same
`server_id`, `handle_id` and `entry_digest` and differ in `(hour, nonce)`
form `DoubleServeEvidence`. It verifies against the operator's
`operator_pubkey` from the signed list and nothing else: no database, no
wallet state and no word from the recipient. Presenting it reveals the
`handle_id` to whoever checks it, so the recipient chooses whether to
report.

**Split mode (§ 20).** `entry_digest` is defined over the bytes *this
operator served*, so the same receipt format applies to each operator's
share unchanged. v0's Fetch is the only request that returns a receipt in
this version; adding one to `Share1` and `Share2` is a follow-up.

**What receipts do not solve.**

- An operator colluding with a sender. The colluding sender can leave its
  receipt out of the memo, so the index still shows as double-served but is
  unattributed. Receipts catch double-serving to honest senders.
- Delivery depends on the memo, which is the payment protocol's call
  (§ 17 Q15). If the memo cannot carry 172 bytes, receipts fall back to the
  sender's out-of-band report.
- Status responses are not signed, so a receipt for an index the operator
  does not list as served is suggestive but not third-party proof. Signing
  StatusOK is a follow-up.
- A receipt does not prevent the on-chain linkage of § 12; it makes the
  operator accountable for it.
- The sender's receipt is evidence about the sender (§ 2 (d)).

## 11. Denial of service

Two attacks matter:

- **Exhaustion:** fetch every entry so real senders find none.
- **Burning:** make Bob mint many indices, which raises his recovery cost
  (§ 15).

Defenses:

- **Per-handle rate limit.** A token bucket per `handle_id`, by default 10
  fetches and refilled at 20 per hour. This bounds how fast anyone can
  drain a handle at one operator. The trade-off: an attacker who spends the
  tokens can make honest fetches wait. Senders then fail over to the next
  operator.
- **Proof of work.** Each Fetch carries a nonce such that
  `BLAKE2b-256("TachyonIntro_PoW", server_id ‖ handle_id ‖ I2LEOSP_32(hour) ‖ I2LEOSP_64(nonce))`
  starts with `pow_bits` zero bits (default 16, about 65,000 hashes, well
  under a second on a phone).
  - Binding `server_id` and `handle_id` stops a solution from being used
    elsewhere.
  - `hour` must be within one hour of the operator's clock.
  - The operator records `(handle_id, hour, nonce)` before the rate-limit
    check and refuses reuse, so a refused request cannot be replayed.
  - Senders start from a random nonce, so honest senders do not collide.
- **Optional payment gate.** Specified, not built. An operator MAY require
  a small shielded payment, or a prepaid token, per fetch or per handle.
  The book suggests "an upfront micropayment". Open design points are in
  § 17 Q8: paying for a first contact needs an address of its own, and
  must not link the payer.
- **Order of checks.** Decode, then hour and PoW (cheap and stateless),
  then whether the handle is known, then record the nonce, then the rate
  limit, then consume an entry. A request refused before the last step
  never consumes an entry.
- **Batch exhaustion.** When a handle has no unserved entry, the operator
  answers Exhausted and the sender tries the next operator. Entries are
  never re-served to fill the gap. If every operator is exhausted, the
  fetch fails and the sender has to wait or use another channel.
- **Refill.** Bob checks Status (§ 14) and uploads `count` new indices to
  any operator below a low-water mark. `intro-cli refill` does this; a
  wallet would do it whenever it is online.

## 12. Operators

**Operator set.** Operators are listed in a signed list in **Zunker Post's
signed Server List format**: canonical encoding, t-of-n maintainer
signatures, monotonic versions, expiry, and last-good-list storage with
rollback protection. The code is reused through a git dependency on
`zunkerlabs/post`, not copied: `zunker_core::signed_list` and
`zunker_client::signed_list::ListStore`. Each entry gives a `server_id` and
onion addresses. The prototype accepts testnet lists only.

**Selection.** Operators are ranked for a handle by rendezvous hashing,
again reused from Zunker Post (`zunker_core::server_select::rank_by_key`):

```text
weight(op) = BLAKE2b-256("TachyonIntro_Sel", server_id ‖ handle_id)      ascending
```

Bob uploads to the first `R = 2` reachable operators, with disjoint ranges.
Senders try every operator in the same order. Adding or removing an
operator moves only the handles it wins or held. No single operator
controls a recipient: each holds only part of Bob's addresses, and any of
the `R` can serve him.

**Misbehaviour:**

| Behaviour | Effect | Detection and response |
|---|---|---|
| Down | Its entries are unavailable. | Senders fail over, and so does Bob's publish. Bob's Status fails and he uploads elsewhere. |
| Withholding: refuses, claims Exhausted or UnknownHandle, or drops requests | Same as down, for some or all senders. | Senders fail over. Bob compares Status (`remaining > 0`) with his own test fetches through Tor (which cost one entry each). Persistent withholding is reported to maintainers. |
| Forging or altering entries | None: senders reject them (§ 7). | Rejected and reported, as in the `authenticity_failure` test. |
| Serving an expired entry | None: senders reject it. | |
| **Double-serving**: keeping a copy and serving it again | Two senders hold the same `ek`. Both first-contact transactions carry the **same `tag_0`**, so anyone can link those two transactions on chain as going to the same recipient. The two senders can also recognize each other's first contact. | Recovery or sync finds **two or more first-contact records under one `tag_0`** (`double_served`). The index identifies the operator, because ranges are disjoint. An index that has a hit but that no operator reports as served (`unreported`) also points at a lying or broken operator. Bob drops the operator and reports to maintainers. With the senders' fetch receipts (§ 10) the report is **signed evidence** that anyone can check against the signed list; without them, it rests on the index range assignment and the two on-chain transactions. |
| Serving without a valid receipt | None: senders reject the Address. | The sender fails over and reports the operator. |
| Linking requests | Limited to timing and per-handle volume (§ 13). | |

Double-serving is detected only after both senders have paid. The on-chain
linkage it causes cannot be undone. Operator-signed fetch receipts (§ 10)
make the evidence non-repudiable, but only when the senders deliver them
(§ 10, "What receipts do not solve"). Who admits operators, and what
happens to one that is proven to double-serve, remain open (§ 17 Q10).

## 13. Privacy and linkability

**Transport.** Every request goes over Tor, through Zunker Post's
`Transport`, with one stream per request. Senders send nothing but
`handle_id`, the hour and a PoW nonce: no account, cookie or sender key.
Two fetches, whether by the same sender or by different senders, look
alike to an operator except for their timing.

**What an operator learns**, which is unavoidable:

- that handle `handle_id` (with `vk`) uses it;
- when entries are fetched, and how many;
- which index it served when;
- Bob's upload and status timing.

It does *not* learn who fetched, and, while the handle is not public to it,
neither `ek` nor `pk`, so it cannot compute `tag_0` or find first contacts.

**What an on-chain observer learns.** A first-contact transaction carries
`tag_0`, `c` and the memo, and its output commits to `pk`. No signature,
`vk`, `handle_id` or seal output ever appears on chain. With distinct `pk`
and `ek` per entry, two addresses of the same recipient are unlinkable on
chain. The one exception is the double-serving case of § 12.

**Linkability through the signature.** The handle signature is what makes
an address authentic, and it is also transferable evidence:

- Anyone holding a signed entry (the sender who fetched it, or an operator
  that knows the handle) can show a third party that `(pk, ek)` belongs to
  handle `vk`. With `tag_0 = H(ek)`, they can also show that this handle
  received that first-contact transaction. For the sender this adds
  little, since the sender made the transaction, but it is now provable,
  not just claimed.
- The signature does **not** let an observer link one address to another,
  or to the handle, from chain data alone. It is never published. Linking
  needs the entry itself.
- Colluding senders learn nothing new: each already knew it was paying the
  handle it looked up, and each got a different address.

Avoiding transferable evidence needs deniable or designated-verifier
authentication, or a zero-knowledge proof that reveals nothing reusable.
That is future work (§ 16).

**Linkability through the receipt.** A fetch receipt (§ 10) is signed by
the operator and shows that a sender fetched an address of this handle at
this hour. It names no index and no `ek`, and it never appears on chain.
The sender holds it until it has been delivered in the first-contact memo,
and SHOULD then delete it (§ 2 (d)). The recipient holds receipts only for
double-served indices, and gains from them nothing beyond what the entry
already says.

**If the handle is public**, an operator can open every entry it serves,
learn `ek`, and look up `tag_0` in the first-contact DB. It then learns,
per served address, whether and when the sender made first contact. It
still learns nothing about amounts or the sender's identity. Recipients who
care SHOULD share handles with the people who will pay them rather than
post them publicly. § 17 Q7 asks whether the seal secret should be split
from the public identity.

**Quantum.** `ek` is ML-KEM, so note confidentiality is post-quantum. The
handle signature is Ed25519: a future quantum attacker could recover
`handle_sk` from `vk`, then forge entries for future senders and upload
under Bob's handle. Harvested entries reveal nothing more than they do
today. A post-quantum signature (ML-DSA-44 is about 2.4 KB per signature;
SLH-DSA is larger) would roughly double or triple entry size (§ 17 Q6).

## 14. Refill and status

```text
Status   = 0x03 ‖ VERSION ‖ vk ‖ server_id ‖ I2LEOSP_32(issued_hours) ‖ sig
sig      = Ed25519.Sign(handle_sk, "TachyonIntro_Sta" ‖ (Status up to sig))
StatusOK = 0x12 ‖ I2LEOSP_32(next_index) ‖ I2LEOSP_32(remaining) ‖ I2LEOSP_32(n) ‖ served[n]
```

Status gives Bob, and only Bob (it is signed, bound to the operator and
fresh), three things: the highest index he ever uploaded there, plus one;
how many entries are unserved; and which indices were served, in serving
order. A refill uploads new indices after `max(local next_index,
operator's next_index)` to every operator below the low-water mark. Bob
SHOULD refill whenever he is online, and before entries expire.

Bob keeps a **local record** (`recipient-state.json` in the CLI) of
`next_index` and each `(operator, first, count)`. Recovery does not need it
(§ 15).

## 15. Recovery

A wallet restored from the mnemonic alone does the following:

1. **High-water mark.** `hw = max(local record, every operator's
   next_index, the value in the wallet-state ciphertext)`. The wallet-state
   ciphertext is the book's periodic on-chain backup of the minimal state.
   This spec asks for the intro high-water mark to be included in it
   (§ 17 Q12).
2. **Served set.** It sends a Status request to every operator in the list
   and takes the union of served indices. Unreachable operators are
   reported: their served indices are unknown, but their indices are still
   below `hw`, or covered by the gap.
3. **Scan.** For every `i` in `0 .. hw + gap`, it computes `ek_i` and
   queries the first-contact DB at `tag_0 = H(ek_i)` (by PIR in
   production). The gap (default 64) covers indices handed out after the
   last known high-water mark, for example by an operator that is now gone.
4. **Classify** each index:

| Hits under `tag_0` | Reported served? | Category | Action |
|---|---|---|---|
| 1 | yes | **channel** | `K = Decaps(dk_i, c)`; record `(idx_ek, blk_fc)`; continue stateful sync with `tag_j = H(K, j)` |
| 0 | yes | **pending** | The sender has not paid yet. Keep querying until the entry expires (plus a grace period). |
| ≥ 2 | any | **double-served** | Open every channel; flag the operator holding `i` (§ 12). If two of the memos carry receipts for one operator and entry, keep them as `DoubleServeEvidence` (§ 10). |
| ≥ 1 | no | **unreported** | Open the channel. The operator lost its records or lies, or the address went out of band. |
| 0 | no | unused | Nothing. |

ML-KEM rejects implicitly, so a wrong `c` gives an unrelated `K`. The
memo's AEAD, which belongs to the payment protocol, is what confirms a
channel.

**Cost.** Recovery takes one first-contact DB query per index up to
`hw + gap`. Indices burnt by an exhaustion attacker raise this. Bounded
batch sizes, rate limits and expiry keep it bounded. Batched PIR over many
`tag_0`s would help (§ 17 Q9).

Tested end to end (`recovery_reconciliation`): five fetches, four first
contacts, and one entry handed to a second sender. The restored wallet
recovers every `K`, the pending index and the double-served index. With
receipts (`double_serving_is_provable`), the double-served index also comes
with evidence that verifies under the operator's listed key, and
`colluding_sender_leaves_it_unattributed` covers a second sender that leaves
its receipt out.

## 16. Future work: zero-knowledge authenticity

The book allows the service to vouch for `ek` "via a signature or a ZKP".
A ZK variant would replace the per-entry signature with a proof that `ek`
(and `pk`) were derived from a key committed in the handle, for example
that `ek = KeyGen_internal(PRF(root, i))` for some hidden `i`, or
membership in a committed batch, verifiable against the handle alone. Its
advantages:

- **No transferable evidence.** A designated-verifier or
  zero-knowledge-of-index proof does not let the sender prove the link to
  third parties (§ 13).
- **Operators need no `vk`.** Uploads could be authorized by a separate
  key, unlinking the upload identity from the handle.
- **Post-quantum authenticity**, with a hash-based proof system.

Costs: proving ML-KEM key generation in a circuit is heavy, and
batch-membership proofs need a commitment scheme and per-entry openings.
This is not specified in v0.

## 17. Open questions for Valar and Tachyon

1. **`H` in `tag_0 = H(ek)`.** Which hash and personalization? Is the input
   the full 1184-byte `ek`, or `H(addr)`, the PKI DB key? The service and
   recovery depend on it. The prototype uses a placeholder.
2. **`pk` derivation per index.** What is the wallet-standard path to the
   `i`-th `(ak, nk)`? The book writes `Com(ak, nk)`, while keys.md and the
   ZIP write `Poseidon("Tachyon-PkDerive", ak, nk)`. Should `pk` and `ek`
   share an index, as here, or follow separate counters?
3. **Where `(d, z)` comes from.** Which node in the ZIP 32 hierarchy, and
   which domain separators? The book says "derived from the HD-wallet master
   spending key". We derive from the seed with our own personalizations.
4. **PKI DB interplay.** Should a fetched address be delivered whole, as
   here, or as `H(addr)` for a PKI DB lookup? Should served addresses be
   published to the PKI DB? That would let anyone map `H(addr) → addr`. Can
   the service carry first contact so that the PKI DB need not grow without
   bound?
5. **Is the signature-based v0 acceptable?** Is transferable provenance
   (§ 13) acceptable, or is a ZK or designated-verifier scheme required
   (§ 16)?
6. **Post-quantum handle signatures.** ML-DSA-44 or SLH-DSA, and what entry
   size budget is acceptable?
7. **Handles.** Format (Bech32m, prefix), and relation to the wallet's other
   identities. Should the seal secret be separate from the public handle, so
   a published handle does not let operators read entries? And how do
   senders obtain it in Valar's flow (payment link, QR)?
8. **Payment gate.** How should a micropayment to an operator work without
   needing an introduction itself, and without linking the payer? Is
   prepaid, blind-signed tokens acceptable? What PoW cost suits mobile
   wallets?
9. **Recovery cost.** What PIR query budget per restore is acceptable? Is
   batched PIR for many `tag_0` lookups planned? How should first-contact DB
   chunking relate to address expiry? A wallet can stop querying
   `tag_0(ek_i)` after the entry's expiry plus a grace period.
10. **Operator accountability.** Fetch receipts (§ 10) make double-serving
    non-repudiable. Who admits operators, and what is done to one that is
    proven to double-serve? Should operators share the Zunker Post
    maintainer set and Server List, or have their own?
11. **Expiry semantics.** Should a recipient refuse, or ignore, a first
    contact to an expired `ek`? What maximum validity is sensible?
12. **Wallet-state ciphertext.** Can it carry the intro high-water mark and
    the operator list version, so recovery never depends on operators being
    reachable?
13. **Multi-device recipients.** Devices sharing a seed must not hand out
    the same index through different operators. Append-only uploads stop
    duplicates *at one operator*; across operators, devices need to
    coordinate (or partition the index space by device).
14. **Ledger indistinguishability.** The service adds nothing on chain.
    Please confirm that nothing in the first-contact transaction format
    should carry service metadata, such as an operator hint.
15. **Receipts in the memo.** Can the first-contact memo carry a 172-byte
    fetch receipt (§ 10)? If it cannot, how else does a sender hand it to
    the recipient without linking itself?

## 18. Wire format

Each request and each response is one frame (`u32` little-endian length
prefix, using Zunker Post's `zunker_wire::{read_frame, write_frame}`), on
its own Tor stream. Integers are little-endian.

```text
Upload    = 0x01 ‖ version ‖ vk[32] ‖ server_id[32] ‖ first_index u32 ‖ issued_hours u32
            ‖ count u16 ‖ sealed[count][1312] ‖ sig[64]
Fetch     = 0x02 ‖ version ‖ handle_id[32] ‖ hour u32 ‖ nonce u64
Status    = 0x03 ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ sig[64]

Uploaded  = 0x10 ‖ remaining u32
Address   = 0x11 ‖ sealed[1312] ‖ receipt_sig[64]
StatusOK  = 0x12 ‖ next_index u32 ‖ remaining u32 ‖ n u32 ‖ served[n] u32
Error     = 0x1f ‖ code u8
```

| Code | Meaning |
|---:|---|
| 1 | Exhausted: no unserved entry for the handle |
| 2 | RateLimited |
| 3 | BadPow: missing, wrong, reused, or stale hour |
| 4 | UnknownHandle |
| 5 | BadSignature: also covers a wrong `server_id` |
| 6 | BadRequest |
| 7 | StaleTime |
| 8 | IndexOverlap: the upload is not append-only |
| 9 | TooMany: the per-handle cap |
| 10 | Internal: also an operator without an operator key refusing Fetch |
| 11 | EntryReused: the upload repeats an entry held or served for the handle |

Frames that are truncated, carry trailing bytes, or have an unknown
version are refused.

## 19. Test vectors

[`vectors/`](vectors) holds JSON vectors generated from the seed
`00 01 … 1f`:

- `address_derivation.json`: `root`-based `d`, `z`, `ek`, placeholder
  `pk` and `tag_0` for indices 0, 1, 7 and 2³²−1; the handle (`vk`, seal
  secret, `handle_id`, seal key, encoding).
- `batch_signing.json`: signed messages, signatures, entries, nonces and
  sealed entries for two indices; a complete signed Upload request.
- `fetch_flow.json`: proof of work (16 bits from nonce 0), the Fetch
  request, the Address response, the sender's checks, error responses, and
  Status request and response.

- `receipts.json`: the entry digest, the signed receipt message, the
  signature, the 172-byte receipt, the Address response that carries it, a
  second receipt for the same entry, and the EntryReused error. `fetch_flow.json`
  also carries the receipt signature of its Address response.

`cargo test -p intro-core --test vectors --test vectors_receipts` recomputes every vector and
fails on any difference. `INTRO_BLESS=1` rewrites them. All the
BLAKE2b-derived values (`d`, `z`, `pk`, `tag_0`, seal secret, `handle_id`,
seal key, PoW hash, nonces) were also checked independently with Python's
`hashlib`.

**Independent known-answer tests** (`cargo test -p intro-core --test kats`)
run the primitives through the same crates and entry points the service
uses, against official vectors stored in `crates/intro-core/tests/kat/`
with their sources:

- **ML-KEM-768**: NIST ACVP (usnistgov/ACVP-Server `gen-val/json-files`,
  commit `15c0f3de`).
  - `KeyGen_internal(d, z)`, the service's derivation path: `ek` and the
    expanded `dk`, for 10 cases.
  - Deterministic encapsulation: `c` and `K`, for 10 cases.
  - Decapsulation, including implicit rejection, for 10 cases.
  - The encapsulation-key check, for 10 cases. ACVP's invalid keys here
    are wrong-length, so the FIPS 203 § 7.2 modulus check gets one extra
    constructed case.
- **Ed25519**: RFC 8032 § 7.1, all 5 Ed25519 tests: key derivation,
  signatures and strict verification.
- **ChaCha20-Poly1305**: RFC 8439 § 2.8.2 and Appendix A.5, encryption and
  decryption.

## 20. Optional: split mode for public handles

*Proposed by Phantom (Udoka-AM) on the
[forum thread](https://forum.zcashcommunity.com/t/59759). Opt-in, for
handles that are posted publicly (donation pages and the like). Code:
`intro_core::split`, `intro_core::wire_ext`, `intro-server` `server/ext.rs`
and `store/ext.rs`, `intro-client` `client/split.rs`. Testnet only; needs
human crypto review.*

### Shares

The recipient splits each sealed entry (§ 9) into two XOR shares and
uploads one to each of the two operators of a **pair**:

```text
mask_i  = first 1312 bytes of  BLAKE2b-512("TachyonIntroSplM", root ‖ I2LEOSP_32(i) ‖ I2LEOSP_32(j)),  j = 0, 1, …, 20
share_1 = mask_i                        → operator 1
share_2 = sealed_i ⊕ mask_i             → operator 2
sealed_i = share_1 ⊕ share_2
```

`mask_i` is derived from `root` (the per-handle root of § 22), so a
restored wallet re-derives the same shares. Each share alone is uniformly
distributed to anyone without `root`. An operator that knows the public
handle, and so the seal key, still cannot open its share: it needs the
other operator's share as well.

### Slots

Operators never see indices. Each index's shares are stored under an
opaque **slot**:

```text
slot_key = BLAKE2b-256("TachyonIntroSlKy", root)
slot_i   = BLAKE2b-256("TachyonIntroSlot", slot_key ‖ I2LEOSP_32(i))
```

Uploads, tickets, status and evidence all carry slots, never indices. A
slot is pseudorandom to anyone without `slot_key`, so a sender who sees a
ticket learns nothing about how many addresses have been handed out, and
operators cannot tell which of Bob's indices a share belongs to. Operator 1
serves shares in **upload order**, so serving order still follows Bob's
index order. Only the recipient maps slots back to indices: it recomputes
`slot_i` for every index below its known high-water mark, then continues
until every reported slot is found or `DEFAULT_SLOT_GAP` (4096) indices in
a row match none (`IntroKeys::locate_slots`). Recovery (§ 15) is otherwise
unchanged: it works on the indices the slots map to.

**Masks are never reused.** Both operators MUST refuse a split upload that
contains a slot they already hold for the handle, whether served or not,
or a slot repeated within the upload. They answer SlotReused (error code
12) and store nothing from that upload. The reason: two second shares
under one mask, `sealed ⊕ mask` and `sealed' ⊕ mask`, XOR to
`sealed ⊕ sealed'`, and the mask cancels out. Operator 2 would then hold
two sealed entries XORed together, and with the public handle it could
start to separate them. One share under one mask is a one-time pad; two are
not. Slot uploads are therefore **append-only per slot**. A wallet that
lost its state and re-uploads an index is refused, not silently accepted.

### Coordination: tickets

Without coordination, the two operators would each serve "the next
unserved share", and a sender who fetched from operator 1 only would push
the operators out of step. Every later sender would then get mismatched
halves. Operator 1 therefore names the slot, in a **ticket** signed under
its `operator_pubkey` from the signed Server List:

```text
msg    = "TachyonIntro_Tkt" ‖ VERSION ‖ NETWORK ‖ issuer ‖ redeemer ‖ handle_id ‖ slot[32] ‖ nonce[16]
ticket = issuer[32] ‖ redeemer[32] ‖ handle_id[32] ‖ slot[32] ‖ nonce[16] ‖ sig[64]      (208 bytes)
```

`issuer` is operator 1's `server_id` and `redeemer` is operator 2's.
`nonce` is fresh randomness per ticket.

**Fetch:**

1. Alice ranks the operators for `handle_id` (§ 12) and sends `SplitFetch`
   to them in order. `SplitFetch` carries the same proof of work as Fetch
   (§ 11), bound to that operator.
2. The operator that is operator 1 for the handle runs the checks of § 11
   in the same order. Then, in one transaction, it takes the oldest unserved
   slot (upload order), erases `share_1`, keeps the ticket, and answers `Share1`:
   `share_1 ‖ ticket`. An operator that is not operator 1 for the handle
   answers UnknownHandle, and Alice tries the next one.
3. Alice sends `SplitRedeem(ticket)` to the operator named by `redeemer`.
   Operator 2 MUST check that the ticket names it, that it holds `slot`
   for `handle_id`, that `issuer` is the peer the recipient registered for
   that slot, and that `sig` verifies strictly under the `peer_pubkey`
   registered in the upload. It then serves `share_2` for that slot **at
   most once**, in one transaction, and keeps the ticket.
4. Alice computes `sealed = share_1 ⊕ share_2` and runs the checks of § 7,
   or of § 21 for an epoch-signed entry.

Operator 2 needs no proof of work, because every valid ticket already cost
one at operator 1.

**Redeemed slot.** Operator 2 MUST NOT serve a slot twice, **even for
the identical ticket**. Otherwise operator 1 could replay a sender's
ticket and read that sender's entry without leaving evidence. It answers
`TicketUsed(earlier_ticket)`. The cost is that a sender whose connection
drops after operator 2 commits loses that entry.

**Double-serve evidence.** If a ticket arrives for an already-redeemed
slot and it **differs** from the stored one, operator 2 MUST keep the
pair. Two valid tickets from one issuer for one `(handle_id, slot)` with
different signed messages are **signed evidence** that operator 1 issued
two tickets for one slot, which it MUST NOT do. Anyone with the issuer's
`operator_pubkey` from the signed list can check them
(`DoubleServeEvidence::verify`). Operator 2 returns stored evidence to the
recipient in `SplitStatusOK`. Neither the recipient nor operator 2 can
frame operator 1: they cannot forge its signature, and uploads are
append-only per slot, so one slot never holds two shares at operator 1. If a dishonest operator 1 reuses the *same* nonce for both
senders, the second sender is still refused, so the double-serve is still
prevented, but the conflict cannot be pinned on operator 1 rather than
operator 2.

**What one misbehaving operator can do:**

| Who | Can | Cannot |
|---|---|---|
| Operator 1 alone (knows the public handle) | Read an entry by redeeming its own ticket. That burns the entry: no honest sender ever uses it, so there is no first contact to recognize. If it then serves the same slot to a sender, that sender is refused and operator 2 holds evidence. Withhold, as in v0. | Read an entry that an honest sender uses. Hand two senders the same address. |
| Operator 2 alone | Withhold, which burns the entries operator 1 has already served. | Read anything: it holds only `share_2`. Serve without a ticket. |
| Both, colluding | Everything a v0 operator with a public handle can: read entries, double-serve. | Forge entries (§ 7). |

**Griefing senders.** A sender that fetches `share_1` and never redeems
burns one slot per proof of work and rate-limit token, exactly like a v0
fetch (§ 11). It cannot get `share_2` without a ticket, cannot alter or
forge a ticket, cannot redeem one twice, and cannot desynchronize the two
operators, because operator 2 serves only the named slot. Its activity
never creates evidence against operator 1. A late redemption of a genuine
ticket still works, once.

### Placement and availability

Pairs are formed in rank order (§ 12). Operator 1 is the next operator
whose list entry has a real `operator_pubkey`: a legacy entry cannot sign
tickets, and an operator without a configured operator key refuses role 1.
Operator 2 is the next operator after it. The recipient uploads to
operator 2 **first**, so operator 1 never serves a share whose other half
is missing. Then it uploads to operator 1. Several pairs MAY be used, with
disjoint index ranges. A failed upload burns its indices (§ 8). A handle has
one role per operator.

**Availability trade-off.** A pair serves an entry only if **both** its
operators are up:

- if operator 1 is down, the pair serves nothing, and senders move on;
- if operator 2 is down, every sender that reaches operator 1 burns one
  slot there before failing over.

With `P` pairs whose operators are each up with probability `p`, a sender
succeeds with probability `1 − (1 − p²)^P`, against `1 − (1 − p)^R` for v0
with `R` single operators. Recipients SHOULD use at least two pairs, and
SHOULD watch `SplitStatus` at operator 1 for served slots that operator 2
never redeemed (burnt by an outage or by griefing).

### Alternative: 2-of-3 Shamir

Splitting each sealed entry 2-of-3 (Shamir over GF(2⁸), byte by byte, so
each share is 1312 bytes) across three operators:

- **Availability.** Survives any one operator down: a pair-equivalent
  succeeds with probability `p³ + 3p²(1 − p)`, against `p²` for XOR.
- **Confidentiality.** **Any two** of the three can collude to read every
  entry and to double-serve. That is three collusion pairs instead of one,
  so the trust assumption is strictly weaker. A public-handle recipient
  then depends on no two of three operators colluding, instead of on one
  named pair.
- **Coordination.** It still needs tickets. The first operator to serve
  issues a ticket redeemable at either of the other two. Each slot must be
  served at most once *across* the other two, so they must share redemption
  state, or the ticket must name exactly one redeemer, in which case the
  third operator only adds availability for operator 1's role. Evidence
  works as here.
- **Cost.** 50% more storage, and one more operator per handle.

This prototype implements XOR 2-of-2. It is the simpler scheme, and its
collusion set is one named pair. 2-of-3 is the better choice if
availability matters more than collusion resistance (open question 20.2).

### Recovery and receipts

`SplitStatus` (signed by the handle key, bound to the operator and fresh,
like § 14) returns the role, `held` (shares ever uploaded), `remaining`,
the served **slots** in serving order, and at operator 2 the stored
evidence. The recipient maps the slots to indices (§ 20, Slots). Those
indices share the address index space with v0, so recovery (§ 15) takes
the union of v0 and split-mode served indices
(`Client::split_served_everywhere`). Split mode contributes one past the
highest served index to the high-water mark. Unserved split indices need
no lookup: no sender holds them.

**Fetch receipts** (§ 10) compose per share: each operator signs a receipt
over the digest of the bytes *it* served (`share_1` or `share_2`), so the
receipt format applies unchanged to `Share1` and `Share2`. This version
adds the receipt to v0's Address only. Tickets and receipts are separate statements: a ticket proves
issuance of a slot, a receipt proves service to one fetch.

### Wire

Same framing as § 18. Requests `0x08–0x0b` and responses `0x18–0x1b`;
`0x10` (Uploaded) and `0x1f` (Error) are shared with v0. Error codes are
v0's, plus **12 SlotReused**: the upload repeats a slot already held, or a
slot twice.

```text
SplitUpload   = 0x08 ‖ version ‖ vk[32] ‖ server_id[32] ‖ role u8 ‖ peer_id[32] ‖ peer_pubkey[32]
                ‖ issued_hours u32 ‖ count u16 ‖ (slot[32] ‖ share[1312])[count] ‖ sig[64]
                sig = Ed25519.Sign(handle_sk, "TachyonIntro_SpU" ‖ (SplitUpload up to sig))
SplitFetch    = 0x09 ‖ version ‖ handle_id[32] ‖ hour u32 ‖ nonce u64           (PoW as § 11)
SplitRedeem   = 0x0a ‖ version ‖ ticket[208]
SplitStatus   = 0x0b ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ sig[64]
                sig = Ed25519.Sign(handle_sk, "TachyonIntro_SpS" ‖ (SplitStatus up to sig))

Share1        = 0x18 ‖ share[1312] ‖ ticket[208]
Share2        = 0x19 ‖ share[1312]
TicketUsed    = 0x1a ‖ earlier_ticket[208]
SplitStatusOK = 0x1b ‖ role u8 ‖ held u32 ‖ remaining u32 ‖ n u32 ‖ served_slot[n][32]
                ‖ m u16 ‖ (first_ticket[208] ‖ second_ticket[208])[m]
```

`role` is 1 for `share_1` and 2 for `share_2`. `peer_id` and `peer_pubkey`
name the other operator of the pair. Operator 2 uses `peer_pubkey` to check
tickets; it is the key the recipient read from the signed list. Operator
refusals:

- a role-1 upload without an operator key, a peer equal to itself, or a
  role change: BadRequest;
- a ticket not naming this operator, from an unregistered issuer, or with
  a bad signature: BadSignature;
- a ticket for a slot this operator does not hold: BadRequest;
- a slot already held, or repeated within the upload: SlotReused, and the
  whole upload is refused;
- `SplitFetch` at an operator that is not operator 1 for the handle, or
  `SplitRedeem` at one that is not operator 2: UnknownHandle.

Tested end to end in `crates/intro-client/tests/public_handles.rs`:

- `split_honest_flow`
- `split_double_serve_detected`, with both orders, plus a replay that is
  not counted as evidence
- `split_griefing_sender`
- `split_one_operator_down`, with two pairs
- `split_slot_reuse_refused`: at each operator, served and unserved slots
  and a mixed batch are refused, and recovery maps served slots back to
  indices

Vectors: `vectors/public_handles.json` (`split`).

### Open questions for Valar

- **20.1** Is "a single operator can't read a public handle's entries; a
  colluding pair can" an acceptable bar for public handles, or should
  public handles wait for an oblivious fetch or ZK authenticity (§ 16)?
- **20.2** XOR 2-of-2 or Shamir 2-of-3: which matters more for donation
  pages, availability or a single named collusion pair?
- **20.3** Is mapping slots back to indices by search acceptable for
  recovery (two BLAKE2b evaluations per index, bounded by the high-water
  mark plus a gap of 4096), or should the wallet-state ciphertext carry the
  split ranges?

## 21. Optional: epoch subkeys for deniability

*Proposed by Phantom (Udoka-AM) on the forum thread, after OTR's published
MAC keys. Opt-in. Code: `intro_core::epoch`, `intro_core::wire_ext`,
`intro-server` `server/ext.rs`, `intro-client` `client/epoch.rs`. Testnet
only; needs human crypto review.*

### Keys and entries

```text
EPOCH_HOURS  = 168 (one week)                    epoch(h) = h / EPOCH_HOURS      end(e) = (e + 1) · EPOCH_HOURS
epoch_sk_e   = Ed25519 key with seed BLAKE2b-256("TachyonIntro_EpK", root ‖ I2LEOSP_32(e))
cert_e       = Ed25519.Sign(handle_sk, "TachyonIntro_EpC" ‖ VERSION ‖ NETWORK ‖ handle_id ‖ I2LEOSP_32(e) ‖ epoch_vk_e)
entry epoch  = e = epoch(expiry_hours − 1)
entry sig    = Ed25519.Sign(epoch_sk_e, "TachyonIntro_EpE" ‖ VERSION ‖ NETWORK ‖ handle_id ‖ I2LEOSP_32(e)
                                         ‖ pk ‖ ek ‖ I2LEOSP_32(expiry_hours))
```

The entry layout of § 7 is unchanged (1284 bytes, sealed to 1312). Only
the signer and the signed message differ, and the distinct context
`TachyonIntro_EpE` keeps the two kinds of signature apart. An entry's epoch
is **defined by its expiry**: it is the epoch containing the entry's last
valid hour. So **an entry's expiry never exceeds its epoch's end**
(`expiry_hours ≤ end(e)`), by construction. A recipient who wants entries
to outlive the epoch signs them under the next epoch's key, whose
certificate must already be published. `Client::publish_epoch_entries`
caps expiry at the current epoch's end.

### Sender checks

A sender MUST verify **within the epoch**, and MUST check all of the
following (`verify_epoch_entry`):

1. `now < expiry_hours`, which with the rule above gives `now < end(e)`;
2. a certificate for `e` exists and verifies strictly under the handle's
   `vk`;
3. the operator does not report `e`'s secret as released;
4. the entry signature verifies strictly under the certified `epoch_vk`;
5. the `ek` modulus check of § 7.

The sender gets the certificate from the operator that served the entry
(`EpochQuery`). An operator cannot forge a certificate. If it lies that an
epoch is released, that is withholding. If it hides a release, nothing
changes, because by then every entry of the epoch has expired for senders.

### Release: where secrets are published

After the epoch, the recipient sends `EpochPublish` with the epoch secret.
Operators MUST refuse it before `end(e) + RELEASE_DELAY_HOURS`
(`RELEASE_DELAY_HOURS = 2`, more than the allowed clock skew of one hour),
and MUST check that the secret derives the certified key. From then on,
**operators expose released secrets with the epoch's status** through
`EpochQuery`, which is public and needs no signature. `EpochInfo` lists, for
each of the handle's most recent 64 epochs, the certificate and a
`released` flag, followed by the secret when the flag is set. Anyone can
fetch it, so anyone can then forge entries for that epoch.

Operators cannot release early on the recipient's behalf. Handing them a
secret ahead of time would let them forge live entries. So **release waits
for the recipient to come online**: deniability for an epoch starts when
the recipient next runs `Client::release_epochs`, not at the epoch's end.
Operators also refuse certificates more than four epochs ahead, and a
second, different certificate for a stored epoch (IndexOverlap).

### What it does and does not give

- **Old entries stop being evidence.** After release, a forged entry for
  epoch `e` verifies exactly like a genuine one, so a signed entry no longer
  proves that `(pk, ek)` was the handle's (§ 2 (b), § 13). Senders are not
  fooled by forgeries: every epoch-`e` entry has expired for them by
  release time.
- **Not the live epoch.** Until release, an entry is transferable proof,
  as in v0.
- **Not against timestamping.** A holder that commits to the entry
  during the epoch (for example by posting its hash publicly) can later
  show it existed before release. This is the standard OTR limitation.
- **Not operator-signed fetch receipts** (§ 10). They are signed by the
  operator's key, not by an epoch key, so they remain evidence that a sender
  fetched an address of the handle at a given hour.
- **Certificates stay public.** `cert_e` only says "this epoch key was the
  handle's". Once the secret is released, that links nothing.
- **Cost.** One public `EpochQuery` per fetch, one certificate upload per
  operator per epoch, a release per epoch, and entries that live at most
  one epoch, which means more frequent refills.

### Wire

```text
EpochPublish  = 0x0c ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ cert[100]
                ‖ has_secret u8 ‖ [epoch_secret[32]] ‖ sig[64]
                cert = I2LEOSP_32(epoch) ‖ epoch_vk[32] ‖ cert_sig[64]
                sig  = Ed25519.Sign(handle_sk, "TachyonIntro_EpP" ‖ (EpochPublish up to sig))
EpochQuery    = 0x0d ‖ version ‖ handle_id[32]

EpochInfo     = 0x1c ‖ n u16 ‖ (cert[100] ‖ released u8 ‖ [epoch_secret[32]])[n]      oldest first, n ≤ 64
EpochAccepted = 0x1d ‖ released u8
```

Operator refusals:

- a bad certificate, signature or secret: BadSignature;
- an early release: StaleTime;
- a certificate too far ahead: BadRequest;
- a conflicting certificate: IndexOverlap;
- no epochs for the handle: UnknownHandle.

Epoch mode composes with split mode: the shares are of the epoch-signed
sealed entry, and the sender checks it against the certificate held by
either operator of the pair.

Tested in `intro_core::epoch` (`verification_in_epoch`,
`forgery_after_release`), in `intro-server` (`epoch_publish_rules`), and end
to end (`epoch_subkeys_end_to_end`). Vectors: `vectors/public_handles.json`
(`epoch`).

### Open questions for Valar

- **21.1** Is deniability for *ended* epochs worth the cost before ZK or
  designated-verifier authenticity (§ 16), given the timestamping caveat?
- **21.2** What epoch length? A shorter epoch means a smaller live window
  but more frequent refills and releases. One week is a guess.
- **21.3** Can the wallet-state ciphertext, or the payment protocol, carry
  a "release pending" marker, so a restored wallet releases ended epochs
  promptly?

## 22. Optional: handle rotation

*In answer to ZEC.Guide's question on the forum thread: is the public-handle
problem only about the first payment, and would rotating the handle be
enough for v0 without breaking restore from seed? Code: `IntroKeys::from_seed_at`,
`intro_core::rotation`, `RecipientState::rotate`, `Client::scan_handles`.
Testnet only; needs human crypto review.*

**First payment only.** Yes: see § 2. An operator that reads a public
handle's entries learns `tag_0` for each first contact, never `tag_i` for
later payments, because those depend on `K`.

### Derivation

Handles are derived from the seed by a **handle index** `h`:

```text
root_0 = root                                                    (§ 6: every v0 handle is handle 0)
root_h = BLAKE2b-512("TachyonIntroHRot", root ‖ I2LEOSP_32(h))    for h ≥ 1
```

Everything in § 5, § 6, § 20 and § 21 is then derived from `root_h` in
place of `root`: the handle key, the seal secret, address indices from 0,
the split masks and the epoch keys. Each handle has its **own address index
space**, so its addresses and `tag_0`s are unrelated to the other handles'.
Handle 0 is unchanged from v0, so existing handles, state and vectors stay
valid.

**Rotating** means moving to handle `h + 1`: a new `vk`, `handle_id` and
seal secret, starting at index 0. Operators see an unrelated `handle_id`.
The old handle is **not revoked**: its uploaded entries stay fetchable until
they are served or expire. The recipient MAY keep refilling it during a
transition, and stops when it is retired. `RecipientState` records
`handle_index`.

### Restore: gap-limited scan

A wallet restored from the seed scans handle indices `h = 0, 1, 2, …` and
**stops after `gap` consecutive unused handles** (default 3), the way BIP 44
wallets scan accounts (`HandleScan`). Handle `h` counts as used if either:

- any operator knows it: `Status` or `SplitStatus` signed by
  `handle_sk_h` is answered with anything but UnknownHandle; or
- one of its first `probe` addresses (default 8) has a first-contact
  record, for when operators have forgotten the handle.

Each used handle is then recovered exactly as in § 15, in its own index
space. A recipient who skips more than `gap` handle indices in a row makes
the later ones invisible to a default restore. Wallets MUST rotate one
index at a time. The wallet-state ciphertext SHOULD carry the highest
handle index (open question 22.2).

**Cost.** Each probed handle costs one Status and one SplitStatus per
operator, plus up to `probe` first-contact lookups for unused handles, so
`(used + gap)` handles in all.

### Is rotation enough for v0?

- **It limits the leak; it does not close it.** If the new handle is also
  posted publicly, operators read it too. Rotation then splits the
  operator's view into per-handle periods that are unlinkable from the
  service side. The public page itself still links them.
- It bounds the damage of a handle that leaked, and caps how many first
  contacts can be tied to one handle.
- Combined with split mode, it is the cheapest complete answer for
  donation pages: split mode stops a single operator reading, and rotation
  limits a colluding pair to one period.
- It does not break restore from seed: the scan above.

Tested in `intro_core::rotation` (`derivation`, `gap_limit`) and end to end
in `restore_across_two_rotations`:

- handles 0 → 1 → 2, with payments on each;
- the retired handle 0 keeps serving after the rotation;
- restore finds all three handles and every channel, both through
  operators and, with blank operators, through first-contact probing.

Vectors: `vectors/public_handles.json` (`rotation`).

### Open questions for Valar

- **22.1** Where does the handle index sit in ZIP 32? Is a per-handle
  `root_h` the right shape, or should handles be ZIP 32 accounts?
- **22.2** Can the wallet-state ciphertext carry the highest handle index,
  so restore never depends on the gap?
- **22.3** Is a gap of 3 handles and a probe of 8 addresses an acceptable
  PIR budget per restore?
