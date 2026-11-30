#!/usr/bin/env bash
# Runs the introduction service locally, end to end, without Tor:
# two intro-servers on loopback, a signed operator list, a recipient (Bob)
# publishing a batch, two senders fetching and verifying fresh addresses,
# their first contacts recorded in a simulated first-contact DB, and Bob
# restoring from his seed and reconciling.
#
#   scripts/local-demo.sh
#
# Testnet prototype. --insecure-loopback is for local testing only; real
# use goes over Tor (drop the flag).

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/intro-demo.XXXXXX")
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$WORK"' EXIT

cargo build --quiet --manifest-path "$ROOT/Cargo.toml" --bins
BIN=${CARGO_TARGET_DIR:-$ROOT/target}/debug
CLI="$BIN/intro-cli"

ONION_A=pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:7878
ONION_B=vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:7878
ID_A=$(printf 'a1%.0s' {1..32})
ID_B=$(printf 'b2%.0s' {1..32})
# Operator keys: each operator signs a receipt for every fetch (SPEC § 10).
KEY_A=$(printf '61%.0s' {1..32})
KEY_B=$(printf '62%.0s' {1..32})
PORT_A=17871
PORT_B=17872

for n in A B; do
    id_var=ID_$n port_var=PORT_$n key_var=KEY_$n
    cat > "$WORK/server-$n.toml" <<TOML
listen = "127.0.0.1:${!port_var}"
server_id = "${!id_var}"
database = "$WORK/server-$n.sqlite"
pow_bits = 8
operator_key = "${!key_var}"
TOML
    "$BIN/intro-server" --config "$WORK/server-$n.toml" 2>"$WORK/server-$n.log" &
done
sleep 1

NET=(--operators "$WORK/operators.json" --maintainers "$WORK/maintainers.json"
     --insecure-loopback "$ONION_A=127.0.0.1:$PORT_A"
     --insecure-loopback "$ONION_B=127.0.0.1:$PORT_B" --pow-bits 8)

echo "== operator list"
"$CLI" dev-list --out "$WORK/operators.json" --maintainers-out "$WORK/maintainers.json" \
    --server "$ID_A=$ONION_A=$KEY_A" --server "$ID_B=$ONION_B=$KEY_B"

echo "== Bob: seed, handle, publish"
"$CLI" --data-dir "$WORK/bob" keygen --out "$WORK/bob.seed"
HANDLE=$("$CLI" --data-dir "$WORK/bob" handle --seed-file "$WORK/bob.seed")
echo "handle: ${HANDLE:0:40}..."
"$CLI" --data-dir "$WORK/bob" publish-batch --seed-file "$WORK/bob.seed" "${NET[@]}" --count 4 2>/dev/null

echo "== Alice and Carol: fetch, verify, first contact"
for s in alice carol; do
    "$CLI" --data-dir "$WORK/$s" fetch-address --handle "$HANDLE" "${NET[@]}" --out "$WORK/$s.addr.json" 2>/dev/null
    "$CLI" verify --handle "$HANDLE" --address "$WORK/$s.addr.json"
done
"$CLI" first-contact --address "$WORK/alice.addr.json" --db "$WORK/chain.json" --height 3100000

echo "== Bob: status, then restore from seed and reconcile"
"$CLI" --data-dir "$WORK/bob" status --seed-file "$WORK/bob.seed" "${NET[@]}" 2>/dev/null
"$CLI" --data-dir "$WORK/bob-restored" recover --seed-file "$WORK/bob.seed" "${NET[@]}" \
    --db "$WORK/chain.json" --gap 8 2>/dev/null
