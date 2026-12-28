#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-arm64}" in
  arm64) arch=aarch64_generic; target=arm64 ;;
  amd64) arch=x86_64; target=amd64 ;;
  *) echo 'Usage: sh tools/build-apk.sh [arm64|amd64]' >&2; exit 2 ;;
esac
version=0.2.21-r1
output=${OUT_DIR:-$PWD/dist/current/$arch}
export LC_ALL=C SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1798156800}
image=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
stage=$(mktemp -d "${TMPDIR:-/tmp}/cm-apk.XXXXXXXX")
lmo_tmp=
cleanup() {
  [ -z "$lmo_tmp" ] || rm -f "$lmo_tmp" 2>/dev/null || :
  rm -rf "$stage" 2>/dev/null || :
}
trap cleanup EXIT INT TERM
mkdir -p "$stage/src" "$output"
if [ -n "${PO2LMO:-}" ]; then
  lmo_tool=$PO2LMO
elif command -v po2lmo >/dev/null 2>&1; then
  lmo_tool=po2lmo
else
  lmo_tmp=$(mktemp /tmp/cm-po2lmo.XXXXXXXX)
  "${CC:-cc}" -O2 -Itools/po2lmo tools/po2lmo/po2lmo.c tools/po2lmo/lib/lmo.c tools/po2lmo/lib/plural_formula.c -o "$lmo_tmp"
  lmo_tool="$lmo_tmp"
fi
for source in capture-manager/src/*.go; do
  case "$source" in *_test.go) continue ;; esac
  cp "$source" "$stage/src/"
done
cp capture-manager/src/go.mod capture-manager/src/go.sum "$stage/src/"
(
  cd "$stage/src"
  GOOS=linux GOARCH="$target" CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o ../service .
)
cp -R capture-manager/files luci-app-capture-manager/root luci-app-capture-manager/htdocs "$stage/"
cp tools/pack.sh "$stage/"
"$lmo_tool" luci-app-capture-manager/po/zh_Hans/capture-manager.po "$stage/capture-manager.zh-cn.lmo"
export COPYFILE_DISABLE=1
tar -C "$stage" -cf - pack.sh service files root htdocs capture-manager.zh-cn.lmo | \
  ${DOCKER:-docker} run --rm --network none -e SOURCE_DATE_EPOCH -i "$image" sh -ec 'mkdir /build; cd /build; tar xf -; sh pack.sh "$1"' pack "$arch" > "$stage/result.tar"
tar -xf "$stage/result.tar" -C "$output"
(
  cd "$output"
  set -- capture-manager-0.2.21-r1.apk luci-app-capture-manager-0.2.21-r1.apk luci-i18n-capture-manager-zh-cn-0.2.21-r1.apk
  wc -c "$@"
  shasum -a 256 "$@" > SHA256SUMS
  cat SHA256SUMS
)
