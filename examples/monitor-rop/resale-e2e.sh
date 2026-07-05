#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# End-to-end resale trust pipeline (#8 / thesis chapter 4):
#   prev-owner  ->  vendor  ->  marketplace  ->  buyer
#
# Ties the three vendor-cert protocols (CreateVendorSignedCertificate,
# VerifyCertificate, CFlogReMeasurement) into a single four-party flow,
# with the marketplace holding replay state (a used-serial store) and
# binding each certificate to a listing id.
#
# Two device-dependent stages need a hardware-signed report (evidence E)
# from the QEMU run (examples/untrusted-rop/run-from-host.sh):
#   - vendor "create"     needs the prev-owner's report.json
#   - buyer  "remeasure"  needs a fresh report' from the purchased device
# The marketplace stages (verify / ctx binding / freshness / replay) run
# against the issued certificate alone and need no device, so they can be
# exercised on any host.
#
# Usage:
#   Full pipeline (device present):
#     REPORT=report.json REPORT2=report2.json CFG=vuln-server.cfg.json \
#     BIN=vuln-server ./resale-e2e.sh
#   Marketplace/buyer demo against an already-issued cert (no device):
#     CERT=cert.json VK=vk_V.hex ./resale-e2e.sh
#
# Env:
#   VENDOR_CERT  path to the vendor-cert binary   (default: ./vendor-cert)
#   WORK         scratch dir for keys/certs/db    (default: ./e2e-work)
#   LISTING      marketplace listing id           (default: listing-4821)
#   NONCE,NONCE2 32-byte hex challenges issued by vendor/buyer
set -u

VC="${VENDOR_CERT:-./vendor-cert}"
WORK="${WORK:-./e2e-work}"
LISTING="${LISTING:-listing-4821}"
MAX_AGE="${MAX_AGE:-86400}"                 # 1 day freshness window
NONCE="${NONCE:-$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
NONCE2="${NONCE2:-$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

mkdir -p "$WORK"
DB="$WORK/marketplace.db"
: > "$DB"                                    # fresh used-serial store

pass=0; fail=0
step() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
expect() { # <desc> <expected-rc> <actual-rc>
  if [ "$2" = "$3" ]; then printf '  [PASS] %s (rc=%s)\n' "$1" "$3"; pass=$((pass+1))
  else printf '  [FAIL] %s (expected rc=%s, got %s)\n' "$1" "$2" "$3"; fail=$((fail+1)); fi
}

if [ ! -x "$VC" ]; then echo "vendor-cert not found at $VC (set VENDOR_CERT=)"; exit 2; fi

# ── Vendor: key material ───────────────────────────────────────────────
step "Vendor: generate signing keypair (sigma_V root)"
if [ -n "${VK:-}" ] && [ -n "${SK:-}" ]; then
  cp "$SK" "$WORK/sk_V.hex"; cp "$VK" "$WORK/vk_V.hex"
  echo "  using provided vendor keys"
else
  "$VC" keygen "$WORK/sk_V.hex" "$WORK/vk_V.hex" >/dev/null && echo "  vendor keypair -> $WORK/{sk_V,vk_V}.hex"
fi

# ── Certificate: either issue from a device report, or use a given one ──
CERT_OUT="$WORK/cert.json"
if [ -n "${REPORT:-}" ]; then
  : "${CFG:?set CFG=cfg.json}"; : "${BIN:?set BIN=daemon-elf}"
  step "Prev-owner -> Vendor: submit evidence E (report.json)"
  echo "  evidence: $REPORT   nonce(issued by vendor): ${NONCE:0:16}..."
  step "Vendor: CreateVendorSignedCertificate (bind listing=$LISTING)"
  "$VC" create "$REPORT" "$CFG" "$BIN" "$WORK/sk_V.hex" \
        -o "$CERT_OUT" --ctx "$LISTING" --expect-nonce "$NONCE"
  expect "vendor issues cert (b=True on clean device)" 0 $?
elif [ -n "${CERT:-}" ]; then
  step "Vendor cert supplied directly (marketplace/buyer demo, no device)"
  cp "$CERT" "$CERT_OUT"
  [ -n "${VK:-}" ] && cp "$VK" "$WORK/vk_V.hex"
  echo "  using $CERT with vk $WORK/vk_V.hex"
else
  echo "Neither REPORT= nor CERT= supplied; nothing to sell."
  echo "See the usage header for the two modes."; exit 2
fi

# ── Marketplace: verify the listing certificate ────────────────────────
step "Marketplace: VerifyCertificate (listing=$LISTING, replay store=$DB)"
"$VC" verify "$CERT_OUT" "$WORK/vk_V.hex" \
      --expect-ctx "$LISTING" --max-age "$MAX_AGE" --serial-store "$DB"
expect "marketplace accepts a valid, listing-bound cert" 0 $?

step "Marketplace: reject replay of the same cert (serial already used)"
"$VC" verify "$CERT_OUT" "$WORK/vk_V.hex" \
      --expect-ctx "$LISTING" --max-age "$MAX_AGE" --serial-store "$DB" >/dev/null 2>&1
expect "second submission of same serial rejected" 6 $?

step "Marketplace: reject the cert relisted under a DIFFERENT listing"
"$VC" verify "$CERT_OUT" "$WORK/vk_V.hex" \
      --expect-ctx "other-listing-9999" --max-age "$MAX_AGE" >/dev/null 2>&1
expect "ctx mismatch (relisting) rejected" 6 $?

step "Marketplace: freshness upper bound (informational)"
echo "  A cert whose age exceeds --max-age is rejected (rc=6).  The demo"
echo "  cert is freshly issued (age 0), so it cannot exceed a window here;"
echo "  expiry rejection is covered by the aged-cert case in the unit test."

# ── Buyer: independent re-measurement of the purchased device ──────────
if [ -n "${REPORT2:-}" ]; then
  step "Buyer: CFlogReMeasurement on the received device (fresh nonce)"
  echo "  fresh evidence: $REPORT2   nonce': ${NONCE2:0:16}..."
  "$VC" remeasure "$CERT_OUT" "$REPORT2" "$CFG" "$BIN" "$WORK/vk_V.hex" \
        --expect-nonce "$NONCE2"
  expect "buyer re-measurement PASS on unchanged device" 0 $?
else
  step "Buyer: CFlogReMeasurement SKIPPED (set REPORT2= from the device to run)"
fi

printf '\n\033[1m== E2E summary: %d passed, %d failed ==\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
