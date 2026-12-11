#!/usr/bin/env bash
# Package an already-built native Linux binary. Run from a clean tagged checkout.
set -euo pipefail
if [[ $# != 3 ]]; then
  echo 'usage: package-native-history.sh <version> <target> <binary>' >&2
  exit 2
fi
version=$1
target=$2
binary=$(realpath "$3")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || exit 2
case "$target" in
  x86_64-unknown-linux-gnu) machine='Advanced Micro Devices X86-64' ;;
  aarch64-unknown-linux-gnu) machine='AArch64' ;;
  *) echo "unsupported target: $target" >&2; exit 2 ;;
esac
readelf -h "$binary" | grep -F "$machine" >/dev/null
root=$(git rev-parse --show-toplevel)
cd "$root"
name="identikey-history-${version}-${target}"
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
install -m 0755 "$binary" "$stage/$name/identikey-server"
cp packaging/native-history/{INSTALL.md,host.env.example,identikey-history.service} "$stage/$name/"
cp crates/identikey-server/docs/native-history-host.md LICENSE LICENSE-AGPL LICENSE-COMMERCIAL.md LICENSE-EXCEPTIONS.md "$stage/$name/"
{
  printf 'Package: %s\nTarget: %s\nSource: https://github.com/identikey/identikey-core\n' "$version" "$target"
  printf 'Revision: %s\n' "$(git rev-parse HEAD)"
  rustc --version
  cargo --version
} > "$stage/$name/BUILD-INFO.txt"
ldd "$binary" > "$stage/$name/runtime-libraries.txt"
if grep -F 'not found' "$stage/$name/runtime-libraries.txt"; then
  echo 'missing runtime library' >&2
  exit 1
fi
tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
printf '%s\n' "dist/$name.tar.gz"
