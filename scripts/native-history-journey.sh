#!/usr/bin/env bash
# Native history journey, stage 1: the part that runs without the desktop
# client (bead identikey-core-quf.7, design section 10).
#
# Starts three hosts in the alone mode, each with its own new database,
# its own base and its own certificate signed by a certificate authority
# made here, and replays the protocol vectors against them over TLS. It
# drops the databases and the directory on exit and exits non-zero on any
# failure.
#
# This is three processes on one machine run by one person. It shows the
# network boundary and nothing about who operates a host.
#
# Needs: a local Postgres that the current user may create databases in,
# openssl, curl, python3, and the identikey-protocol checkout beside this
# one (or IDENTIKEY_PROTOCOL).
#
#   scripts/native-history-journey.sh
#
# NHJ_PG       server part of the database URL
#              (default postgres://$PGUSER-or-$USER@localhost:5432)
# NHJ_KEEP=1   keep the work directory and the databases
#
# STAGE 2, the wallet runs. After the checks above the script starts a
# fourth host and runs the desktop client's journey tests against the four
# hosts over TLS: the ignored `journey_*` tests of identikey-desktop
# `src-tauri/src/native_resolution.rs`. Each is the same scenario the
# client runs against an in-memory host in its unit tests: setup and
# publish, the mark, a host down, the threshold, a stale host and a stale
# backup, disagreement and evidence publication, relocation, a withheld
# document, and the former-host runs. The client's wallet is in a
# temporary directory. Faults (a host down, a dropped POST, a changed
# reply) are made at the client's network boundary.
#
# NHJ_WALLET=0        skip the wallet runs
# NHJ_TRACE=1         print every request of the wallet runs into wallet.log
# IDENTIKEY_DESKTOP   the identikey-desktop checkout (default: beside this one)
#
# THE PROVIDER RUN. The fifth process is the OP itself, on its own new
# database and an unused port, with the native approval and native history
# flags set to 1. It claims the loopback issuer (http://127.0.0.1:8070) as
# its name and does not listen there: nothing here touches that port or
# the database `identikey-local`. The desktop test `journey_provider` runs
# the real approval engine and the real issuer-sync against it and plays
# the browser over HTTP (create, claim, attach, complete): provider behind
# (`stale-state`, `synced`, approved after one resend), same head, ahead,
# diverged, frozen. The OP is prepared for the last three with its own
# debug command `native-approval load-history`.
#
# NHJ_PROVIDER=0      skip the provider run
# NHJ_ONLY=<name>     run only the journey tests whose name contains this

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROTOCOL="${IDENTIKEY_PROTOCOL:-$ROOT/../identikey-protocol}"
VECTORS="$PROTOCOL/docs/standards/vectors/native-history-service-v1/native-history-service-v1.json"
PG="${NHJ_PG:-postgres://${PGUSER:-$USER}@localhost:5432}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/native-history-journey.XXXXXX")"
RUN="nhj_$$"
HOSTS=(a b c d)
PIDS=()
PASSED=0

say() { printf '%s\n' "$*"; }
fail() { say "FAIL: $*"; exit 1; }
pass() { PASSED=$((PASSED + 1)); say "ok   $*"; }

cleanup() {
  local code=$?
  for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  [ "$code" = 0 ] || say "native-history-journey: failed (exit $code)"
  if [ "${NHJ_KEEP:-}" = 1 ]; then
    say "kept: $WORK and databases ${RUN}_{a,b,c}"
  else
    for h in "${HOSTS[@]}" op; do dropdb --if-exists "${RUN}_$h" 2>/dev/null || true; done
    rm -rf "$WORK"
  fi
  exit "$code"
}
trap cleanup EXIT

[ -f "$VECTORS" ] || fail "no vectors at $VECTORS"
for tool in openssl curl python3 createdb dropdb; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done

say "building identikey-server"
(cd "$ROOT" && cargo build -q -p identikey-server)
BIN="$ROOT/target/debug/identikey-server"

# The vectors, as files: bodies as bytes, expected answers as "status" and bytes.
python3 - "$VECTORS" "$WORK" <<'PY'
import json, os, sys
v = json.load(open(sys.argv[1])); out = sys.argv[2]
def put(name, hexed):
    with open(os.path.join(out, name), "wb") as f: f.write(bytes.fromhex(hexed))
def rows(prefix, rows, skip=lambda r: False):
    names = []
    for i, r in enumerate(rows):
        if skip(r): continue
        put(f"{prefix}.{i}.req", r["request"])
        put(f"{prefix}.{i}.want", r["answer"]["body"])
        open(os.path.join(out, f"{prefix}.{i}.status"), "w").write(str(r["answer"]["status"]))
        open(os.path.join(out, f"{prefix}.{i}.name"), "w").write(r["name"])
        names.append(str(i))
    open(os.path.join(out, f"{prefix}.rows"), "w").write(" ".join(names))
open(os.path.join(out, "xid"), "w").write(v["identity"]["xid_base58"])
open(os.path.join(out, "hosts"), "w").write(" ".join(v["identity"]["hosts"]) + "\n")
seed = [r for r in v["seeds"]["rows"] if r["name"] == "accepted"][0]
put("seed.req", seed["request"]); put("seed.want", seed["answer"]["body"])
again = [r for r in v["seeds"]["rows"] if r["name"] == "accepted-again"][0]
put("seed-again.want", again["answer"]["body"])
for name, b in v["bundles"].items(): put(f"bundle.{name}", b["bytes"])
# The service description of each host, encoded here by hand: a map of two
# pairs, "base" before "service" (the order of their encoded keys).
service = b"identikey-native-history-service-v1"
for letter, base in zip("abc", v["identity"]["hosts"]):
    raw = base.encode()
    assert 24 <= len(raw) < 256 and len(service) == 35
    put(f"describe.{letter}", (b"\xa2\x64base\x78" + bytes([len(raw)]) + raw + b"\x67service\x78\x23" + service).hex())
assert bytes.fromhex(v["host"]["service_description"]) == open(os.path.join(out, "describe.a"), "rb").read()
# The superseded row runs against a second identity whose seed is not in the file.
rows("publish", v["publish"]["rows"], lambda r: r["name"].startswith("superseded"))
ns = v["not_served"]
rows("probe", [{"name": r["name"], "request": r["request"], "answer": ns["answer"]} for r in ns["requests"]])
PY

XID="$(cat "$WORK/xid")"
read -r -a BASES <"$WORK/hosts"

say "making a certificate authority and three certificates"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/ca.key" 2>/dev/null
openssl req -x509 -new -key "$WORK/ca.key" -days 2 -subj "/CN=native-history-journey CA" \
  -addext "basicConstraints=critical,CA:TRUE" -out "$WORK/ca.pem" 2>/dev/null

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

declare -a NAME PORT
start_host() {
  local i=$1 h=${HOSTS[$1]}
  # A clean environment: the host gets its database, its base, and nothing
  # else. No wrap key, signing key, salt, or any other setting of the OP.
  env -i PATH="$PATH" IDENTIKEY_NATIVE_HISTORY_BASE="${BASES[$i]}" DATABASE_URL="$PG/${RUN}_$h" \
    ${HOST_LIMITS:+IDENTIKEY_NATIVE_HISTORY_LIMITS="$HOST_LIMITS"} \
    "$BIN" native-history serve --bind "127.0.0.1:${PORT[$i]}" \
    --tls-cert "$WORK/$h.pem" --tls-key "$WORK/$h.key" >>"$WORK/$h.log" 2>&1 &
  PIDS[$i]=$!
}

# curl to host i by its declared name. Writes the body to $WORK/got and prints the status.
http() {
  local i=$1 method=$2 path=$3 body=${4:-}
  local args=(-sS --cacert "$WORK/ca.pem" --connect-to "${NAME[$i]}:443:127.0.0.1:${PORT[$i]}"
    -o "$WORK/got" -D "$WORK/got.headers" -w '%{http_code}' -X "$method")
  [ -n "$body" ] && args+=(-H 'content-type: application/cbor' --data-binary "@$body")
  curl "${args[@]}" "https://${NAME[$i]}$path"
}

# As http, and waits out 429 and 503 as a client must.
http_patient() {
  local status
  for _ in $(seq 1 30); do
    status="$(http "$@")"
    case "$status" in
      429 | 503)
        local wait
        wait="$(awk 'tolower($1)=="retry-after:" {print $2+0}' "$WORK/got.headers")"
        sleep "${wait:-1}"
        ;;
      *) printf '%s' "$status"; return ;;
    esac
  done
  printf '%s' "$status"
}

# The header lines of a response, lower-cased, without the line ends.
# Headers are ASCII; this does not depend on the caller's locale.
header_names() { LC_ALL=C tr -d '\r' <"$1" | LC_ALL=C tr 'A-Z' 'a-z'; }

wait_ready() {
  local i=$1
  for _ in $(seq 1 100); do
    http "$i" GET /native-history/v1 >/dev/null 2>&1 && return
    kill -0 "${PIDS[$i]}" 2>/dev/null || { cat "$WORK/${HOSTS[$i]}.log"; fail "host ${HOSTS[$i]} exited"; }
    sleep 0.1
  done
  fail "host ${HOSTS[$i]} did not come up"
}

BASES[3]="https://host-d.native-history.test"
HOST_LIMITS=""
make_host() {
  local i=$1 h=${HOSTS[$1]}
  NAME[$i]="${BASES[$i]#https://}"
  PORT[$i]="$(free_port)"
  createdb "${RUN}_$h"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/$h.key" 2>/dev/null
  openssl req -new -key "$WORK/$h.key" -subj "/CN=${NAME[$i]}" -out "$WORK/$h.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\n' "${NAME[$i]}" >"$WORK/$h.ext"
  openssl x509 -req -in "$WORK/$h.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 2 -extfile "$WORK/$h.ext" -out "$WORK/$h.pem" 2>/dev/null
  start_host "$i"
}
for i in 0 1 2; do make_host "$i"; done
for i in 0 1 2; do wait_ready "$i"; done

expect() { # name, wanted status, got status, wanted body file
  [ "$3" = "$2" ] || fail "$1: status $3, wanted $2"
  cmp -s "$WORK/got" "$4" || fail "$1: body differs"
}

# 1. Each host answers under its declared name with its own base.
for i in 0 1 2; do
  status="$(http "$i" GET /native-history/v1)"
  [ "$status" = 200 ] || fail "service description on ${HOSTS[$i]}: $status"
  # The body is CBOR. It is compared as bytes, never searched as text.
  cmp -s "$WORK/got" "$WORK/describe.${HOSTS[$i]}" || fail "host ${HOSTS[$i]} does not state its base"
done
pass "three hosts answer over TLS under their declared names and state their bases"

# 2. Nothing is served before a seed, and a probe learns nothing.
: >"$WORK/empty"
for i in 0 1 2; do
  expect "GET before the seed on ${HOSTS[$i]}" 404 "$(http "$i" GET "/native-history/v1/$XID")" "$WORK/empty"
done
for n in $(cat "$WORK/probe.rows"); do
  expect "probe: $(cat "$WORK/probe.$n.name")" "$(cat "$WORK/probe.$n.status")" \
    "$(http_patient 0 POST "/native-history/v1/$XID/records" "$WORK/probe.$n.req")" "$WORK/probe.$n.want"
done
pass "not served: GET is 404 and the five POST probes get the one answer of the vectors"

# 3. The seed, to each host directly. Each then serves the same bytes.
for i in 0 1 2; do
  expect "seed on ${HOSTS[$i]}" 200 "$(http_patient "$i" PUT "/native-history/v1/$XID" "$WORK/seed.req")" "$WORK/seed.want"
  expect "GET after the seed on ${HOSTS[$i]}" 200 "$(http "$i" GET "/native-history/v1/$XID")" "$WORK/bundle.four-records"
  header_names "$WORK/got.headers" >"$WORK/got.names"
  grep -qx 'cache-control: no-store' "$WORK/got.names" || fail "no-store is missing"
  if grep -qE '^(etag|last-modified|access-control-[a-z-]*|vary):' "$WORK/got.names"; then
    fail "a header the standard forbids"
  fi
done
expect "the same seed again on a" 200 "$(http_patient 0 PUT "/native-history/v1/$XID" "$WORK/seed.req")" "$WORK/seed-again.want"
pass "seeded three hosts; each serves the four-record bundle byte for byte; a repeated seed stores nothing"

# 4. The publish rows of the vectors against host a, in order.
for n in $(cat "$WORK/publish.rows"); do
  expect "publish: $(cat "$WORK/publish.$n.name")" "$(cat "$WORK/publish.$n.status")" \
    "$(http_patient 0 POST "/native-history/v1/$XID/records" "$WORK/publish.$n.req")" "$WORK/publish.$n.want"
done
expect "GET on a after the rivals" 200 "$(http 0 GET "/native-history/v1/$XID")" "$WORK/bundle.rivals-in-other"
pass "host a gives the vectors' answer for every publish row and now serves the conflict bundle"

# 5. Hosts share nothing: b and c are where the seed left them.
for i in 1 2; do
  expect "GET on ${HOSTS[$i]} after a changed" 200 "$(http "$i" GET "/native-history/v1/$XID")" "$WORK/bundle.four-records"
done
pass "hosts b and c are unchanged: a reader of a, b and c sees a fork and two shorter chains"

# 6. A restart loses nothing.
kill "${PIDS[0]}"; wait "${PIDS[0]}" 2>/dev/null || true
start_host 0; wait_ready 0
expect "GET on a after a restart" 200 "$(http 0 GET "/native-history/v1/$XID")" "$WORK/bundle.rivals-in-other"
pass "host a serves the same bytes after a restart"

# 7. The alone mode has no issuer-sync and no other route.
for path in /native-history/v1/issuer-sync /health /.well-known/openid-configuration; do
  status="$(http 0 POST "$path" "$WORK/seed.req")"
  [ "$status" = 404 ] || [ "$status" = 405 ] || fail "$path on the alone host: $status"
done
[ "$(http 0 POST /native-history/v1/issuer-sync "$WORK/seed.req")" = 404 ] || fail "issuer-sync must be 404 on the alone host"
pass "the alone host has no issuer-sync and no provider route"

# 8. The host's own log never holds a source address.
if LC_ALL=C grep -ahE '127\.0\.0\.1:[0-9]+' "$WORK"/?.log | LC_ALL=C grep -av 'listening' | LC_ALL=C grep -aq .; then
  fail "a host log line holds a source address"
fi
pass "no host log line holds a source address"

# 9. Settings are taken as written. Each of these must stop the boot, in
# the alone mode and on the provider, before anything is served.
must_not_boot() { # name, wanted text in the error, then the command
  local name=$1 want=$2
  shift 2
  if "$@" >"$WORK/boot.log" 2>&1; then
    fail "$name: the process started"
  fi
  LC_ALL=C grep -aq "$want" "$WORK/boot.log" || { cat "$WORK/boot.log"; fail "$name: stopped for another reason"; }
}
ALONE=("$BIN" native-history serve --bind 127.0.0.1:0)
DB="DATABASE_URL=$PG/${RUN}_a"
must_not_boot "an empty base" "not a valid declared host" env -i PATH="$PATH" "$DB" IDENTIKEY_NATIVE_HISTORY_BASE= "${ALONE[@]}"
must_not_boot "a padded base" "not a valid declared host" env -i PATH="$PATH" "$DB" "IDENTIKEY_NATIVE_HISTORY_BASE= ${BASES[0]}" "${ALONE[@]}"
must_not_boot "an http base" "not a valid declared host" env -i PATH="$PATH" "$DB" IDENTIKEY_NATIVE_HISTORY_BASE=http://host-a.native-history.test "${ALONE[@]}"
must_not_boot "an address as base" "not a valid declared host" env -i PATH="$PATH" "$DB" IDENTIKEY_NATIVE_HISTORY_BASE=https://127.0.0.1 "${ALONE[@]}"
must_not_boot "an unknown limit" "unknown limit" env -i PATH="$PATH" "$DB" "IDENTIKEY_NATIVE_HISTORY_BASE=${BASES[0]}" IDENTIKEY_NATIVE_HISTORY_LIMITS=nope=1 "${ALONE[@]}"
must_not_boot "an empty limits setting" "IDENTIKEY_NATIVE_HISTORY_LIMITS" env -i PATH="$PATH" "$DB" "IDENTIKEY_NATIVE_HISTORY_BASE=${BASES[0]}" IDENTIKEY_NATIVE_HISTORY_LIMITS= "${ALONE[@]}"
# What a provider reads before it reaches this flag. The wrap key is a
# throwaway made here; no database is opened before the flag is judged.
OP=(WEBAUTHN_RP_ID=localhost WEBAUTHN_EXPECTED_ORIGIN=http://127.0.0.1:8080
  "IDENTIKEY_MANAGED_WRAP_KEY=$(openssl rand -hex 32)")
for value in "" " " " 1" "1 " "true" "0"; do
  must_not_boot "the flag set to '$value' on the provider" "must be unset or exactly 1" \
    env -i PATH="$PATH" "$DB" "${OP[@]}" "IDENTIKEY_NATIVE_HISTORY=$value" "$BIN"
done
# The same provider settings with the flag unset get past the flag: the
# refusals above are the flag's and nothing else's. It then stops at the
# next thing a provider needs, which this script does not give it.
if env -i PATH="$PATH" DATABASE_URL=postgres://nobody@127.0.0.1:1/none "${OP[@]}" "$BIN" >"$WORK/boot.log" 2>&1; then
  fail "a provider with no database started"
fi
LC_ALL=C grep -aq "must be unset or exactly 1" "$WORK/boot.log" && fail "an unset flag was refused"
pass "an empty, padded or invalid base, limit or flag stops the boot (12 cases); an unset flag does not"

# 10. Stage 2: the desktop client against four hosts.
if [ "${NHJ_WALLET:-1}" = 1 ]; then
  DESKTOP="${IDENTIKEY_DESKTOP:-$ROOT/../identikey-desktop}"
  [ -f "$DESKTOP/src-tauri/Cargo.toml" ] || fail "no identikey-desktop at $DESKTOP (set IDENTIKEY_DESKTOP, or NHJ_WALLET=0 to skip)"
  # Every run comes from one source address and makes new identities, so
  # the per-source and new-identity allowances are raised here. They are
  # kept in memory, so the hosts start again with new counters. The least
  # space between two writes for one identity stays at its default, so
  # the client still has to wait out `refused:xid-busy` as the standard
  # says. The factor on the last store call is set to 1: on a loaded
  # machine 20 times a slow store is a wait of a minute for every record.
  HOST_LIMITS="seeds_per_hour=3600,seeds_burst=100,writes_per_minute=6000,writes_burst=1000,reads_per_minute=60000,new_xids_per_hour=100000,new_xids_burst=10000,spacing_factor=1"
  for i in 0 1 2; do kill "${PIDS[$i]}"; wait "${PIDS[$i]}" 2>/dev/null || true; start_host "$i"; done
  make_host 3
  for i in 0 1 2 3; do wait_ready "$i"; done
  ADDRS=""
  for i in 0 1 2 3; do ADDRS="$ADDRS 127.0.0.1:${PORT[$i]}"; done
  SKIP=""
  OP_ENV=()
  if [ "${NHJ_PROVIDER:-1}" = 1 ]; then
    OP_PORT="$(free_port)"
    createdb "${RUN}_op"
    mkdir -p "$WORK/op"
    # The provider's sync and ticket allowances are for one source an
    # hour; five sign-ins from one address need more than the default two.
    env -i PATH="$PATH" DATABASE_URL="$PG/${RUN}_op" IDENTIKEY_BIND="127.0.0.1:$OP_PORT" \
      IDENTIKEY_ISSUER=http://127.0.0.1:8070 IDENTIKEY_DATA_DIR="$WORK/op" \
      IDENTIKEY_NATIVE_APPROVAL=1 IDENTIKEY_NATIVE_HISTORY=1 \
      IDENTIKEY_NATIVE_HISTORY_LIMITS="seeds_per_hour=3600,seeds_burst=100" \
      WEBAUTHN_RP_ID=localhost WEBAUTHN_EXPECTED_ORIGIN=http://127.0.0.1:8070 \
      "IDENTIKEY_MANAGED_WRAP_KEY=$(openssl rand -hex 32)" \
      "$BIN" >>"$WORK/op.log" 2>&1 &
    PIDS[4]=$!
    for _ in $(seq 1 300); do
      curl -fsS "http://127.0.0.1:$OP_PORT/health" >/dev/null 2>&1 && break
      kill -0 "${PIDS[4]}" 2>/dev/null || { LC_ALL=C tail -n 30 "$WORK/op.log"; fail "the provider exited"; }
      sleep 0.2
    done
    curl -fsS "http://127.0.0.1:$OP_PORT/health" >/dev/null || fail "the provider did not come up"
    OP_ENV=(NHJ_OP="127.0.0.1:$OP_PORT" NHJ_OP_BIN="$BIN" NHJ_OP_DB="$PG/${RUN}_op")
    say "the provider is up on 127.0.0.1:$OP_PORT as issuer http://127.0.0.1:8070, on its own database"
  else
    SKIP="--skip journey_provider"
  fi
  say "running the desktop client's journey tests against four hosts"
  # shellcheck disable=SC2086
  (cd "$DESKTOP/src-tauri" && env NHJ_BASES="${BASES[*]}" NHJ_ADDRS="$ADDRS" NHJ_CA="$WORK/ca.pem" ${OP_ENV[@]+"${OP_ENV[@]}"} \
    cargo test --lib "${NHJ_ONLY:-journey_}" -- $SKIP --ignored --test-threads=1 ${NHJ_TRACE:+--nocapture}) >"$WORK/wallet.log" 2>&1 || {
    LC_ALL=C tail -n 60 "$WORK/wallet.log"
    fail "the wallet runs"
  }
  # The runner's own count is the result. With NHJ_TRACE the test lines
  # carry the trace, so the names are read apart from the verdict.
  RAN="$(LC_ALL=C sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed; 0 failed.*/\1/p' "$WORK/wallet.log" | tail -n 1)"
  [ -n "$RAN" ] && [ "$RAN" -ge 1 ] || { LC_ALL=C tail -n 20 "$WORK/wallet.log"; fail "no wallet run was found"; }
  LC_ALL=C sed -n 's/^test native_resolution::tests::journey_\([a-z_]*\) .*/ok   wallet: \1/p' "$WORK/wallet.log"
  PASSED=$((PASSED + RAN))
  if LC_ALL=C grep -ahE '127\.0\.0\.1:[0-9]+' "$WORK"/?.log | LC_ALL=C grep -av 'listening' | LC_ALL=C grep -aq .; then
    fail "a host log line holds a source address after the wallet runs"
  fi
  pass "no host log line holds a source address after the wallet runs"
fi

say
say "$PASSED checks passed."
[ "${NHJ_WALLET:-1}" = 1 ] || say "The wallet runs were skipped (NHJ_WALLET=0)."
[ "${NHJ_WALLET:-1}" = 1 ] && [ "${NHJ_PROVIDER:-1}" = 1 ] || say "The provider run was skipped."
