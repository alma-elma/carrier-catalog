#!/bin/sh
# SPDX-License-Identifier: MIT
# Test scripts/sign and scripts/check-signature with a throwaway key.
# The key is made in a temporary folder for this run only and then deleted.
# It is never the production key, and it is never committed.
#
# Usage: tests/test-signing.sh   (set OPENSSL if openssl is not OpenSSL 3+)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
openssl=${OPENSSL:-openssl}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key="$work/TEST-ONLY-throwaway-ed25519-private.pem"
pub="$work/TEST-ONLY-throwaway-ed25519-public.pem"
other="$work/TEST-ONLY-other-ed25519-private.pem"
otherpub="$work/TEST-ONLY-other-ed25519-public.pem"
"$openssl" genpkey -algorithm ed25519 -out "$key"
"$openssl" pkey -in "$key" -pubout -out "$pub"
"$openssl" genpkey -algorithm ed25519 -out "$other"
"$openssl" pkey -in "$other" -pubout -out "$otherpub"

printf '{"schema":1,"sequence":1}\n' > "$work/catalog.json"
fails=0
expect_ok() {
  if "$@" >/dev/null 2>&1; then echo "ok: $*"; else echo "FAIL (expected success): $*"; fails=$((fails + 1)); fi
}
expect_fail() {
  if "$@" >/dev/null 2>&1; then echo "FAIL (expected failure): $*"; fails=$((fails + 1)); else echo "ok (refused): $*"; fi
}

expect_ok "$root/scripts/sign" "$key" "$pub" "$work/catalog.json"
expect_ok "$root/scripts/check-signature" "$pub" "$work/catalog.json"
size=$(wc -c < "$work/catalog.json.sig" | tr -d ' ')
if [ "$size" = 64 ]; then echo "ok: signature is 64 bytes"; else echo "FAIL: signature is $size bytes"; fails=$((fails + 1)); fi

# The wrong public key.
expect_fail "$root/scripts/check-signature" "$otherpub" "$work/catalog.json"
# sign refuses when the private key does not match the public key.
expect_fail "$root/scripts/sign" "$other" "$pub" "$work/catalog.json"
# A changed catalog.
cp "$work/catalog.json" "$work/catalog.good"
printf '{"schema":1,"sequence":2}\n' > "$work/catalog.json"
expect_fail "$root/scripts/check-signature" "$pub" "$work/catalog.json"
cp "$work/catalog.good" "$work/catalog.json"
expect_ok "$root/scripts/check-signature" "$pub" "$work/catalog.json"
# A truncated signature.
head -c 63 "$work/catalog.json.sig" > "$work/short.sig"
expect_fail "$root/scripts/check-signature" "$pub" "$work/catalog.json" "$work/short.sig"
# A missing signature.
expect_fail "$root/scripts/check-signature" "$pub" "$work/catalog.json" "$work/none.sig"
# A key that is not Ed25519.
"$openssl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/TEST-ONLY-ec.pem" 2>/dev/null
"$openssl" pkey -in "$work/TEST-ONLY-ec.pem" -pubout -out "$work/TEST-ONLY-ec.pub.pem"
expect_fail "$root/scripts/check-signature" "$work/TEST-ONLY-ec.pub.pem" "$work/catalog.json"

if [ "$fails" -ne 0 ]; then
  echo "$fails signing tests failed"
  exit 1
fi
echo "all signing tests passed"
