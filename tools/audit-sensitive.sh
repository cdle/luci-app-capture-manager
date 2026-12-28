#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
LC_ALL=C sh -c '
for pattern in \
  "192\\.168\\.[0-9]+\\.[0-9]+" \
  "02:00:00:00:00:0([1-9a-f])" \
  "selected\\.example\\.com" \
  "pinned\\.example\\.com" \
  "BEGIN (RSA |EC )?PRIVATE KEY"; do
  if grep -RInE --exclude-dir=.git --exclude-dir=dist --exclude-dir=evidence \
    --exclude="go.sum" --exclude="package-lock.json" --exclude="*_test.go" --exclude="chain-e2e.sh" "$pattern" . >/tmp/capture-audit.$$; then
    echo "Sensitive or production-like value found: $pattern" >&2
    cat /tmp/capture-audit.$$ >&2
    rm -f /tmp/capture-audit.$$
    exit 1
  fi
  rm -f /tmp/capture-audit.$$
done
'
echo 'PASS sensitive-value audit'
