# Tachyon Introduction Service (prototype)

A specification and testnet prototype of the **introduction service** from
the payment-protocol chapter of the Tachyon book: an always-online service
that hands each tentative sender a *fresh*, authenticated Tachyon payment
address `(pk, ek)` from a batch the recipient uploaded in advance.

- **Specification:** [`SPEC.md`](SPEC.md) (Tachyon Introduction Service v0)
- **Alignment with the Tachyon book and the shielded-protocol ZIP draft:**
  [`docs/alignment.md`](docs/alignment.md)
- **Test vectors:** [`vectors/`](vectors)

> **Known limitations (SPEC § 2):** a publicly posted handle lets operators read its entries and recognise first-contact payments to it on chain; entry signatures are transferable proof that an address belongs to a handle; and an operator that double-serves an entry links two transactions on chain.
> Candidate mitigations are designated-verifier or ZK authenticity, and oblivious (PIR-style) fetch.
> Optional modes address parts of this (SPEC § 2, § 20–22): **split mode** (no single operator can read a public handle's entries or double-serve them), **epoch subkeys** (entries from ended epochs stop being proof), and **handle rotation** (restore scans handle indices). The leak concerns first-contact payments only: later payments use `tag_i = H(K, i)`, which an operator cannot compute.

> **Status: testnet prototype.** Nothing here has been reviewed. Every
> cryptographic choice is marked for human review, and some values are
> placeholders for parameters the Tachyon payment protocol has not fixed
> (`tag_0`'s hash, the `pk` derivation). Do not use it with real funds.

## Where it fits

Tachyon splits the **shielded protocol** (note ownership, spend
authorization) from the **payment protocol** (addresses, note transmission,
discovery). The leading Tachyon payment protocol is Valar's. In it, a
payment address is `addr = (pk, ek)`, with a fresh payment key `pk` and a
fresh ML-KEM encapsulation key `ek`, both minted per sender.

A first payment works like this:

1. **Handshake.** The sender obtains a fresh `addr` from the recipient.
2. **First contact.** The sender runs `KEM.Encaps(ek) → (K, c)` and
   publishes an opening transaction tagged `tag_0 = H(ek)`. Later notes on
   the channel use `tag_i = H(K, i)`.
3. **Discovery.** The recipient finds the opening transaction by querying
   the first-contact DB at `tag_0` (by PIR) and decapsulates `K`.

Step 1 is the **first-contact problem**: the recipient may be offline, or
unwilling to open a private channel with every sender. A self-hosted page
serving a fresh `ek` on each click is the simplest answer. The book's
footnote sketches a fancier one, and that is what this repository builds:

```text
Bob (recipient)                   operators (Tor onion services)              Alice (sender)
  derive addr_i = (pk_i, ek_i) from seed, index i
  sign each under handle key, seal under handle secret
  ── Upload (signed) ─────────────▶ store sealed entries
                                    serve each at most once  ◀── Fetch(handle_id, PoW) ──
                                                             ── sealed entry ──────────▶ open, verify signature
                                                                                         first contact on chain:
                                                                                         tag_0 = H(ek), c, memo
  ── Status (signed) ─────────────▶ served indices
  PIR: first-contact DB at tag_0 = H(ek_i) for handed-out i → Decaps(dk_i, c) = K
```

What it adds to a self-hosted page:

- **Authenticity.** Every address is signed under the recipient's handle
  key, and senders verify it before use. Operators cannot substitute
  addresses.
- **Single serving.** Each address goes to one sender.
- **Sealed entries.** Operators that don't know the handle cannot read the
  addresses they serve, so they can't find first contacts on chain.
- **Several operators.** The operator set is a signed list, and operators
  are chosen by rendezvous hashing on the handle. When one is down or
  withholding, senders fail over. Double-serving shows up at recovery as
  two first contacts under one `tag_0`.
- **Receipts.** Every fetch comes with an operator-signed receipt that the
  sender verifies against the signed list. An operator that serves one entry
  to two honest senders leaves two receipts that anyone can check, so
  double-serving is provable, not just inferred (SPEC § 10).
- **DoS limits.** A per-handle rate limit and a proof of work on every
  fetch.
- **Recovery from the seed alone.** Addresses are index-based, so a
  restored wallet knows which `tag_0`s to look up.

## Reuse of Zunker Post

The signed operator list, rendezvous selection, Tor transport, wire framing
and server clock come from
[zunkerlabs/post](https://github.com/zunkerlabs/post) as **git
dependencies**, not copies:

- `zunker_core::signed_list` and `zunker_client::signed_list::ListStore`:
  signed Server List format, maintainer threshold, rollback protection,
  last good list;
- `zunker_core::server_select::rank_by_key`: rendezvous ranking;
- `zunker_client::Transport`: arti, or a local tor's SOCKS port, with no
  direct fallback;
- `zunker_wire::{read_frame, write_frame}` and `zunker_server::Clock`.

They are pinned to post `main` at `375fe2d`, the merge of
zunkerlabs/post#37, which exposed the generic ranking.

## Layout

| Crate | What |
|---|---|
| `crates/intro-core` | Derivation, handles, entry signing and sealing, wire format, PoW, operator ranking, recovery reconciliation |
| `crates/intro-server` | `intro-server`: SQLite store with atomic single serving, rate limiter, request handling |
| `crates/intro-client` | Wallet side: operator list, publish, refill, status, fetch with failover |
| `crates/intro-cli` | `intro-cli publish-batch \| fetch-address \| refill \| verify`, plus `keygen`, `handle`, `status`, `first-contact`, `recover`, `dev-list` |

## Run it locally

You need Rust 1.92 or later. Then:

```sh
scripts/local-demo.sh
```

The script:

1. starts two `intro-server`s on loopback;
2. writes a signed testnet operator list, with each operator's key (the
   operators sign a receipt for every fetch);
3. has Bob generate a seed and publish a batch, which goes to both
   operators with disjoint index ranges;
4. has Alice and Carol each fetch and verify a fresh address;
5. records Alice's first contact in a simulated first-contact DB;
6. restores Bob from his seed and reconciles (one channel, one pending).

It uses `--insecure-loopback` to skip Tor. That flag is for local testing
only.

By hand, against real onion services (drop `--insecure-loopback`, and
`intro-cli` goes through Tor):

```sh
cargo build --release
# Operator
target/release/intro-server --config server.toml      # listen, server_id, database, pow_bits, rate_*, operator_key
# Recipient
intro-cli keygen --out bob.seed
intro-cli handle --seed-file bob.seed                 # publish this
intro-cli publish-batch --seed-file bob.seed --operators ops.json --maintainers maint.json --count 32
intro-cli refill --seed-file bob.seed --operators ops.json --maintainers maint.json --low-water 8
# Sender
intro-cli fetch-address --handle tintro0test:... --operators ops.json --maintainers maint.json --out addr.json
intro-cli verify --handle tintro0test:... --address addr.json
```

## Tests

```sh
cargo test --workspace
```

- **Unit tests:** derivation, handle encoding, entry authenticity (forged,
  tampered, relabelled, wrongly sealed, expired), sealing, wire round trips
  and signature binding, PoW, ranking, recovery categories, upload rules,
  rate limit and PoW at the server.
- **End to end** (`crates/intro-client/tests/service.rs`, with real servers
  on loopback and a real signed list):
  - `single_serve_under_concurrency`
  - `authenticity_failure`
  - `rate_limit`
  - `operator_failover`
  - `refill_tops_up`
  - `recovery_reconciliation`
- **Fetch receipts, end to end** (`crates/intro-client/tests/receipts.rs`):
  - `honest_fetch_is_receipted`
  - `double_serving_is_provable`
  - `colluding_sender_leaves_it_unattributed`
  - `senders_reject_bad_receipts`
  - `recipient_cannot_frame_an_operator`
- **Optional modes, end to end** (`crates/intro-client/tests/public_handles.rs`):
  - `split_honest_flow`
  - `split_double_serve_detected`
  - `split_griefing_sender`
  - `split_one_operator_down`
  - `epoch_subkeys_end_to_end`
  - `restore_across_two_rotations`
- **Vectors:** `cargo test -p intro-core --test vectors` and
  `--test vectors_public_handles` and `--test vectors_receipts` check
  `vectors/*.json`.
- **Independent known-answer tests:** `cargo test -p intro-core --test kats`
  runs the exact crates the service uses against official vectors:
  - ML-KEM-768 against NIST ACVP (FIPS 203): key generation from `(d, z)`,
    encapsulation, decapsulation with implicit rejection, and the
    encapsulation-key check;
  - Ed25519 against RFC 8032 § 7.1;
  - ChaCha20-Poly1305 against RFC 8439 § 2.8.2 and A.5.

  The vectors and their sources are in `crates/intro-core/tests/kat/`.

## Optional modes for public handles

Opt-in, and they combine. See SPEC § 20–22.

- **Split mode** (§ 20): each sealed entry is XOR-split over a pair of
  operators. Operator 1 serves its share with a ticket it signs. Operator 2
  serves the other share once per ticketed index. A second ticket for one
  index is signed evidence of double-serving. Trade-off: either operator
  down means no entry from that pair. 2-of-3 Shamir is analysed as an
  alternative.
- **Epoch subkeys** (§ 21): entries are signed by a weekly subkey that the
  handle key certifies. After the epoch, the recipient releases the
  subkey's secret, and operators publish it through a public `EpochQuery`.
  Old entries then stop being transferable proof.
- **Handle rotation** (§ 22): handles are derived from the seed by handle
  index. Rotating moves to the next one, and restore scans handle indices
  with a gap limit.

End-to-end tests are in `crates/intro-client/tests/public_handles.rs`.
Vectors are in `vectors/public_handles.json`.

## Credits

- **Phantom (Udoka-AM)** proposed split mode and epoch subkeys on the
  [forum thread](https://forum.zcashcommunity.com/t/59759), and is
  specified operator-signed fetch receipts (issue #2, § 10).
- **ZEC.Guide** asked whether rotating a published handle would be enough
  without breaking restore from seed, which led to handle rotation (§ 22)
  and the first-contact-only answer in § 2.

## License

MIT, see [`LICENSE`](LICENSE).
