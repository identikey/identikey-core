#!/usr/bin/env bash
# The group journey (identikey-core-rd3.6): one run of a governed group on
# this machine, end to end, against a throwaway identikey-server and the
# `ikey` binary from the sibling identikey-protocol repository.
#
#   1. found a group whose owner seat holds a managed key (a hosted account's)
#      and a self-held key from an ikey wallet; the managed key signs the
#      founding entry through /group-approval
#   2. add a member
#   3. issue a grant (proposed by the new member, open until an owner signs)
#   4. approve the grant with the managed key through /group-approval (dev
#      stand-in) and post the signature to the registrar
#   5. the independence test: independent for this group
#   6. leave the witness by the exit path, with self-held keys only, and have
#      a second operator's witness admit the group
#   7. a second group whose policy rule only a managed key can meet: dependent
#   8. ikey group verify accepts, with a fresh head from the new witness
#
# Every server, database, wallet and key here is made for this run and
# removed at exit. Nothing touches identikey-local, identikey-core-sqlx,
# identikey-core-test, .env or .identikey-dev-data/.
#
# Needs: a local Postgres where $PGUSER (default $USER) may CREATE DATABASE,
# with fsync and full_page_writes on; cargo; curl; jq; python3; openssl.
#
# Environment:
#   IDENTIKEY_PROTOCOL  the identikey-protocol checkout (default ../identikey-protocol)
#   JOURNEY_NO_BUILD=1  do not run cargo; use the binaries below as they are
#   SERVER_BIN, IKEY_BIN  binaries (default target/debug/{identikey-server,ikey})
#   JOURNEY_KEEP=1      keep the temporary directory (logs, wallet, files)

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROTOCOL=${IDENTIKEY_PROTOCOL:-$(cd "$ROOT/.." && pwd)/identikey-protocol}
SERVER=${SERVER_BIN:-$ROOT/target/debug/identikey-server}
IKEY=${IKEY_BIN:-$ROOT/target/debug/ikey}
HELPER=(python3 -I "$ROOT/scripts/group-journey.py")
PGUSER=${PGUSER:-$USER}
export PGUSER

for tool in curl jq python3 openssl createdb dropdb psql; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool not found" >&2; exit 1; }
done

STEP=0
step() { STEP=$((STEP + 1)); printf '\n== %s. %s\n' "$STEP" "$*"; }
say() { printf '   %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }

# --- build ------------------------------------------------------------------

if [ "${JOURNEY_NO_BUILD:-}" != 1 ]; then
  printf '== building identikey-server and ikey (reusing %s/target)\n' "$ROOT"
  (cd "$ROOT" && SQLX_OFFLINE=true cargo build -q -p identikey-server)
  [ -f "$PROTOCOL/Cargo.toml" ] || fail "no identikey-protocol checkout at $PROTOCOL (set IDENTIKEY_PROTOCOL)"
  CARGO_TARGET_DIR="$ROOT/target" cargo build -q --manifest-path "$PROTOCOL/Cargo.toml" -p ikey
fi
[ -x "$SERVER" ] || fail "no server binary at $SERVER"
[ -x "$IKEY" ] || fail "no ikey binary at $IKEY"

# --- throwaway world --------------------------------------------------------

TMPBASE=${TMPDIR:-/tmp}
TMP=$(mktemp -d "${TMPBASE%/}/group-journey.XXXXXX")
DB_A="identikey-journey-$$-a"
DB_B="identikey-journey-$$-b"
PIDS=()

cleanup() {
  local code=$?
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
  dropdb -h localhost --if-exists --force "$DB_A" 2>/dev/null || true
  dropdb -h localhost --if-exists --force "$DB_B" 2>/dev/null || true
  if [ "${JOURNEY_KEEP:-}" = 1 ]; then
    echo "kept $TMP" >&2
  else
    rm -rf "$TMP"
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# start_server NAME DB PORT FLAGS... : a server on 127.0.0.1:PORT with its own
# database (created here, migrated by the server's own migrator at boot), its
# own data directory, and a throwaway wrap key. FLAGS are extra VAR=VALUE.
start_server() {
  local name=$1 db=$2 port=$3
  shift 3
  local dir="$TMP/$name"
  mkdir -p "$dir/data"
  createdb -h localhost "$db"
  env -i PATH="$PATH" HOME="$HOME" USER="$USER" \
    DATABASE_URL="postgres://$PGUSER@localhost:5432/$db" \
    IDENTIKEY_BIND="127.0.0.1:$port" \
    IDENTIKEY_ISSUER="http://127.0.0.1:$port" \
    WEBAUTHN_RP_ID=localhost \
    WEBAUTHN_EXPECTED_ORIGIN="http://localhost:$port" \
    IDENTIKEY_MANAGED_WRAP_KEY="$(openssl rand -hex 32)" \
    IDENTIKEY_DATA_DIR="$dir/data" \
    RUST_LOG=warn \
    "$@" "$SERVER" >"$dir/server.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  for _ in $(seq 1 120); do
    if curl -sf "http://127.0.0.1:$port/health" >/dev/null; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || { cat "$dir/server.log" >&2; fail "$name exited during boot"; }
    sleep 0.25
  done
  cat "$dir/server.log" >&2
  fail "$name did not answer /health"
}

# operator NAME DB COMMAND... : an identikey-server operator command against
# that server's database and data directory.
operator() {
  local name=$1 db=$2
  shift 2
  env -i PATH="$PATH" HOME="$HOME" USER="$USER" \
    DATABASE_URL="postgres://$PGUSER@localhost:5432/$db" \
    IDENTIKEY_DATA_DIR="$TMP/$name/data" \
    "$SERVER" "$@"
}

WALLET="$TMP/wallet.ikey"
IDENTIKEY_WALLET_PASSWORD="journey-$(openssl rand -hex 8)"
export IDENTIKEY_WALLET_PASSWORD
export IDENTIKEY_NO_KEYCHAIN=1
export IKEY_GROUP_HOME="$TMP/ikey-home"
unset IKEY_OPERATOR IDENTIKEY_WALLET

ikey() { "$IKEY" --wallet "$WALLET" "$@"; }

# g ARGS... : `ikey group --json --yes ARGS`; fails the run unless it exits 0.
# The JSON object is in $OUT.
g() {
  local code=0
  OUT=$(ikey group --json --yes "$@" 2>"$TMP/ikey.err") || code=$?
  if [ "$code" != 0 ]; then
    printf '   ikey group %s\n   exit %s\n   stdout: %s\n   stderr: %s\n' \
      "$*" "$code" "$OUT" "$(cat "$TMP/ikey.err")" >&2
    fail "ikey group $1 exited $code"
  fi
}
j() { jq -r "$1" <<<"$OUT"; }
expect() { # expect WHAT ACTUAL WANTED
  [ "$2" = "$3" ] || fail "$1: got '$2', wanted '$3' (last output: $OUT)"
  say "$1: $2"
}

# post_signature GROUP ENTRY FILE : POST a profile Signature to the registrar.
post_signature() {
  local code
  code=$(curl -sS -o "$TMP/sig-answer.cbor" -w '%{http_code}' -X POST \
    -H 'content-type: application/cbor' --data-binary "@$3" \
    "$REGISTRAR/groups/$1/proposals/$2/signatures")
  [ "$code" = 200 ] || fail "registrar refused the signature: HTTP $code"
  say "registrar: POST $REGISTRAR/groups/$1/proposals/$2/signatures -> 200"
}

PORT_A=$("${HELPER[@]}" free-port)
PORT_B=$("${HELPER[@]}" free-port)
while [ "$PORT_B" = "$PORT_A" ]; do PORT_B=$("${HELPER[@]}" free-port); done
OP="http://127.0.0.1:$PORT_A"
REGISTRAR="$OP/group-registrar"
WITNESS="$OP/group-witness"
NEXT_WITNESS="http://127.0.0.1:$PORT_B/group-witness"
export IKEY_REGISTRAR="$REGISTRAR" IKEY_WITNESS="$WITNESS"

printf '== setup\n'
start_server op "$DB_A" "$PORT_A" \
  IDENTIKEY_GROUP_REGISTRAR=1 IDENTIKEY_GROUP_WITNESS=1 \
  IDENTIKEY_GROUP_APPROVAL=1 IDENTIKEY_DEV_LOGIN=1
say "operator A (OP, registrar, witness, managed approval, dev stand-in): $OP, database $DB_A"
start_server next "$DB_B" "$PORT_B" IDENTIKEY_GROUP_WITNESS=1
say "operator B (a second witness only): http://127.0.0.1:$PORT_B, database $DB_B"

ACCOUNT=$(curl -sSf -X POST -H 'content-type: application/json' -d '{}' "$OP/signup" | jq -r .xid)
[ -n "$ACCOUNT" ] && [ "$ACCOUNT" != null ] || fail "signup returned no XID"
MANAGED=$(curl -sSf "$OP/group-approval/key/$ACCOUNT" | jq -r .key)
say "hosted account $ACCOUNT (POST /signup; operator A holds its key)"
say "its managed key: $MANAGED"

for name in owner exit bob; do
  ikey identity new --name "$name" --no-pq >/dev/null || fail "ikey identity new --name $name"
done
say "ikey wallet $WALLET with identities: owner (the account holder's self-held key), exit (the exit key, also self-held), bob"
BOB=$("${HELPER[@]}" random-xid)
say "bob's XID: $BOB"

# --- 1 ----------------------------------------------------------------------

step "Found group A: one owner seat (the hosted account) with the managed key and the self-held key"
say "policy 1/owner, roster 1/owner, delegate 1/owner, revoke 1/owner; exit key: wallet identity 'exit'"
g found --policy 1/owner --roster 1/owner --delegate 1/owner --revoke 1/owner \
  --member "$ACCOUNT:owner:$MANAGED,@owner" \
  --exit-key @exit --as owner --out "$TMP/found-a.cbor"
GROUP_A=$(j .xid)
ENTRY=$(j .entry)
say "group A: $GROUP_A"
say "founding entry $ENTRY, signed by the self-held key; every roster key must sign a founding entry"
g submit "$GROUP_A" --in "$TMP/found-a.cbor"
expect "registrar holds the founding proposal" "$(j .status)" open
say "the managed key signs the founding entry through /group-approval:"
"${HELPER[@]}" approve --op "$OP" --account "$ACCOUNT" --group "$GROUP_A" \
  --proposal "$TMP/found-a.cbor" \
  --signature-out "$TMP/found-a.sig.cbor" --proposal-out "$TMP/found-a.merged.cbor"
post_signature "$GROUP_A" "$ENTRY" "$TMP/found-a.sig.cbor"
g settle "$GROUP_A" "$ENTRY"
expect "witness A settled the founding entry; verdict" "$(j .verdict.verdict)" accept

# --- 2 ----------------------------------------------------------------------

step "Add a member: bob, role 'member' (his key consents; the owner's self-held key approves)"
g propose roster "$GROUP_A" --set "$BOB:member:@bob" --as owner --sign-with bob
expect "roster entry" "$(j .status)" approved
expect "settled; verdict" "$(j .verdict.verdict)" accept

# --- 3 ----------------------------------------------------------------------

GRANT=$("${HELPER[@]}" random-xid)
step "Issue a grant: bob proposes delegating grant digest $GRANT"
g propose grant "$GROUP_A" --digest "$GRANT" --as bob --out "$TMP/grant.cbor"
GRANT_ENTRY=$(j .entry)
expect "bob's signature alone" "$(j .check)" "open:rule-not-met"
g submit "$GROUP_A" --in "$TMP/grant.cbor"
expect "registrar holds the grant proposal $GRANT_ENTRY" "$(j .status)" open

# --- 4 ----------------------------------------------------------------------

step "Approve the grant with the managed key through /group-approval (dev stand-in), post it to the registrar"
curl -sSf "$REGISTRAR/groups/$GROUP_A/log" -o "$TMP/log-a.cbor"
say "the caller hands the OP the proposal and the group's log ($(wc -c <"$TMP/log-a.cbor" | tr -d ' ') bytes from the registrar)"
"${HELPER[@]}" approve --op "$OP" --account "$ACCOUNT" --group "$GROUP_A" \
  --proposal "$TMP/grant.cbor" --bundle "$TMP/log-a.cbor" \
  --signature-out "$TMP/grant.sig.cbor" --proposal-out "$TMP/grant.merged.cbor"
post_signature "$GROUP_A" "$GRANT_ENTRY" "$TMP/grant.sig.cbor"
g settle "$GROUP_A" "$GRANT_ENTRY"
expect "witness A settled the grant; verdict" "$(j .verdict.verdict)" accept
g show "$GROUP_A"
expect "standing grant in the verified state" "$(j '.state.grants[0]')" "$GRANT"

# --- 5 ----------------------------------------------------------------------

step "Independence test for group A: can the policy rule be met without operator A?"
g independence "$GROUP_A"
OPERATOR_A=$(j .operator)
say "operator A's id (its witness key): $OPERATOR_A"
say "before the person says which keys are theirs: $(j .independence.result), exit $(j .independence.exit)"
g --operator "$OPERATOR_A" keys own owner
g --operator "$OPERATOR_A" keys own exit
g --operator "$OPERATOR_A" keys list
jq -e --arg k "$MANAGED" '.held | index($k)' <<<"$OUT" >/dev/null \
  || fail "operator A's custody answer did not list the managed key: $OUT"
say "custody: operator A says it holds the managed key $MANAGED"
say "the person states 'owner' and 'exit' are their own keys, outside operator A"
g independence "$GROUP_A"
expect "group A" "$(j .independence.result)" independent
expect "exit line" "$(j .independence.exit)" outside

# --- 6 ----------------------------------------------------------------------

NEXT_KEY=$(operator next "$DB_B" group-witness status | awk '$1 == "key" {print $2}')
[ -n "$NEXT_KEY" ] || fail "operator B's witness has no key"
step "Leave witness A by the exit path, self-held keys only, for operator B's witness $NEXT_KEY"
g propose policy "$GROUP_A" --witness-key "$NEXT_KEY" --as owner --no-settle
REPLACE=$(j .entry)
expect "witness-only replacement $REPLACE, signed by the self-held owner key" "$(j .status)" approved
g exit "$GROUP_A" "$REPLACE" --with exit --out "$TMP/exit.cbor"
expect "the exit key settled it; registrar verdict" "$(j .verdict.verdict)" accept
EXIT_SEQ=$(j .tip.seq)
EXIT_ENTRY=$(j .tip.entry)
say "delivered to the registrar and to witness A; tip $EXIT_SEQ $EXIT_ENTRY"
SIGNED=$(psql -h localhost -d "$DB_A" -Atc \
  "select coalesce(string_agg(kind, ',' order by iat, kind), '') from group_approval_attempts where state = 'signed'")
expect "every managed approval operator A has made (none for the exit)" "$SIGNED" "group.found,group.delegate"
say "operator B admits the group from the owners' log and tip:"
operator next "$DB_B" group-witness admit --xid "$GROUP_A" \
  --bundle "$IKEY_GROUP_HOME/groups/$GROUP_A/bundle.cbor" \
  --tip-seq "$EXIT_SEQ" --tip-entry "$EXIT_ENTRY" | sed 's/^/   operator B: /'

# --- 7 ----------------------------------------------------------------------

step "Group B: the only owner seat holds the managed key alone (bob proposes, as a plain member)"
g found --policy 1/owner --roster 1/owner \
  --member "$ACCOUNT:owner:$MANAGED" --member "$BOB:member:@bob" \
  --no-exit --as bob --out "$TMP/found-b.cbor"
GROUP_B=$(j .xid)
ENTRY_B=$(j .entry)
say "group B: $GROUP_B; at founding the test said: $(j .independence.result), exit $(j .independence.exit)"
g submit "$GROUP_B" --in "$TMP/found-b.cbor"
"${HELPER[@]}" approve --op "$OP" --account "$ACCOUNT" --group "$GROUP_B" \
  --proposal "$TMP/found-b.cbor" \
  --signature-out "$TMP/found-b.sig.cbor" --proposal-out "$TMP/found-b.merged.cbor"
post_signature "$GROUP_B" "$ENTRY_B" "$TMP/found-b.sig.cbor"
g settle "$GROUP_B" "$ENTRY_B"
expect "witness A settled group B's founding; verdict" "$(j .verdict.verdict)" accept
g independence "$GROUP_B"
expect "group B" "$(j .independence.result)" dependent
expect "exit line" "$(j .independence.exit)" none

# --- 8 ----------------------------------------------------------------------

step "ikey group verify, group A, with a fresh head from operator B's witness"
g verify "$GROUP_A" --witness "$NEXT_WITNESS"
expect "verdict" "$(j .verdict.verdict)" accept
expect "stored tip" "$(j .stored_tip.seq) $(j .stored_tip.entry)" "$EXIT_SEQ $EXIT_ENTRY"
expect "current head" "$(j .current_head)" true
g show "$GROUP_A" --no-custody
expect "the state's witness" "$(j .state.witness)" "$NEXT_KEY"
expect "the grant still stands" "$(j '.state.grants[0]')" "$GRANT"

printf '\nPASS: group journey green (group A %s, group B %s)\n' "$GROUP_A" "$GROUP_B"
