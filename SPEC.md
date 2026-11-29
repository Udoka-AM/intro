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
- operator-signed fetch receipts, so double-serving is provable and
  punishable;
- spreading each recipient over several operators, which limits how much
  of a recipient any one operator can affect.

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
Address  = 0x11 ‖ sealed
```

Alice ranks the operators for `handle_id` (§ 12) and tries them in order.
For each, she solves the proof of work (§ 11) from a random starting nonce,
sends Fetch on a fresh Tor stream, and on Address runs the checks of § 7.
She moves on to the next operator if:

- the operator is unreachable;
- it refuses (Exhausted, RateLimited, UnknownHandle, BadPow); or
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
copy. § 12 covers detection.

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
| **Double-serving**: keeping a copy and serving it again | Two senders hold the same `ek`. Both first-contact transactions carry the **same `tag_0`**, so anyone can link those two transactions on chain as going to the same recipient. The two senders can also recognize each other's first contact. | Recovery or sync finds **two or more first-contact records under one `tag_0`** (`double_served`). The index identifies the operator, because ranges are disjoint. An index that has a hit but that no operator reports as served (`unreported`) also points at a lying or broken operator. Bob drops the operator and reports to maintainers, with the index range assignment and the two on-chain transactions as evidence. |
| Linking requests | Limited to timing and per-handle volume (§ 13). | |

Double-serving is detected only after both senders have paid. The on-chain
linkage it causes cannot be undone. Operator-signed fetch receipts, which
would make the evidence non-repudiable, are an open question (§ 17 Q10).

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
| ≥ 2 | any | **double-served** | Open every channel; flag the operator holding `i` (§ 12). |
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
recovers every `K`, the pending index and the double-served index.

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
10. **Operator accountability.** Signed fetch receipts as non-repudiable
    double-serving evidence? Who admits operators? Should they share the
    Zunker Post maintainer set and Server List, or have their own?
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
Address   = 0x11 ‖ sealed[1312]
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
| 10 | Internal |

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

`cargo test -p intro-core --test vectors` recomputes every vector and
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
