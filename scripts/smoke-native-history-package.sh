#!/usr/bin/env bash
# Use a disposable, empty DATABASE_URL. The binary applies migrations.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: smoke-native-history-package.sh <archive>' >&2; exit 2; }
: "${DATABASE_URL:?Set DATABASE_URL to a disposable PostgreSQL database}"
archive=$(realpath "$1")
stage=$(mktemp -d)
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$stage"
}
trap cleanup EXIT
tar -xzf "$archive" -C "$stage"
binary=$(find "$stage" -name identikey-server -type f)
[[ -x "$binary" ]]
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=history.example.test -addext subjectAltName=DNS:history.example.test \
  -keyout "$stage/key.pem" -out "$stage/cert.pem" >/dev/null 2>&1
export IDENTIKEY_NATIVE_HISTORY_BASE=https://history.example.test:18443
"$binary" native-history serve --bind 127.0.0.1:18443 \
  --tls-cert "$stage/cert.pem" --tls-key "$stage/key.pem" > "$stage/server.log" 2>&1 &
pid=$!
curl_args=(--silent --show-error --noproxy '*' --connect-timeout 2 --max-time 5
  --cacert "$stage/cert.pem" --resolve history.example.test:18443:127.0.0.1)
ready=false
for ((attempt=0; attempt<60; attempt++)); do
  if curl "${curl_args[@]}" --fail "$IDENTIKEY_NATIVE_HISTORY_BASE/native-history/v1" -o "$stage/description.cbor" 2>/dev/null; then
    ready=true
    break
  fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 1
done
if [[ $ready != true ]]; then cat "$stage/server.log" >&2; exit 1; fi
python3 - "$stage/description.cbor" <<'PY'
import pathlib, sys
body = pathlib.Path(sys.argv[1]).read_bytes()
assert b'identikey-native-history-service-v1' in body, body
assert b'https://history.example.test:18443' in body, body
PY
for path in /authorize /signup /native-history/v1/11111111111111111111111111111111; do
  status=$(curl "${curl_args[@]}" -o /dev/null -w '%{http_code}' "$IDENTIKEY_NATIVE_HISTORY_BASE$path")
  [[ $status == 404 ]] || { echo "unexpected status $status at $path" >&2; exit 1; }
done
echo 'Packaged binary: database migration, verified HTTPS discovery, unknown identity and absent login routes passed.'
