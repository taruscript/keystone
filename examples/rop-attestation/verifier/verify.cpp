/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Standalone third-party verifier for ROP attestation reports.
 *
 * Usage:
 *   rop-verify <report.json> <dev-pubkey-hex>
 *              [--expected-enclave <hash-hex>]
 *              [--expected-sm <hash-hex>]
 *
 * The verifier has NO access to the enclave binary or the running hardware.
 * It only needs:
 *   - The JSON attestation report produced by the host runner.
 *   - The device public key (manufacturer root of trust, public knowledge).
 *
 * Verification chain:
 *   device_pubkey → Ed25519(sm.signature, sm.hash || sm.pubkey)
 *               → Ed25519(enclave.signature, enclave.hash || data_len || data)
 *
 * If both signatures are valid, then the rop_attest_data in the data section
 * was genuinely produced by the SM on the attested device for the attested
 * enclave binary — proving the vendor policy claim to any third party.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "verifier/Report.hpp"
#include "verifier/test_dev_key.h"
#include "shared/rop_policy.h"

/* ── Hex helpers ─────────────────────────────────────────────────────── */

static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    unsigned v = 0;
    std::istringstream ss(hex.substr(i, 2));
    ss >> std::hex >> v;
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

/* ── ROP evidence interpretation ─────────────────────────────────────── */

static int interpret_rop(Report& report) {
  const void* data  = report.getDataSection();
  size_t      dsize = report.getDataSize();

  if (dsize < sizeof(struct rop_attest_data)) {
    printf("  [!] Data section (%zu B) too small for rop_attest_data — "
           "was the enclave built with ROP attestation support?\n", dsize);
    return 1;
  }

  const auto* rd = static_cast<const struct rop_attest_data*>(data);

  if (rd->magic != ROP_ATTEST_MAGIC) {
    printf("  [!] Magic 0x%08x does not match ROP_ATTEST_MAGIC — "
           "this is a regular attestation report, not an ROP report.\n",
           rd->magic);
    return 1;
  }

  printf("\n=== ROP Attestation Evidence (version %u) ===\n", rd->version);
  printf("Nonce (echoed) : ");
  for (int i = 0; i < 32; i++) printf("%02x", rd->nonce[i]);
  printf("\n");

  printf("Flags          : 0x%08x", rd->flags);
  if (rd->flags & ROP_DETECTED_FLAG)  printf("  ← ROP DETECTED");
  if (rd->flags & ROP_CTR_EMPTY_FLAG) printf("  ← CTR buffer empty");
  printf("\n");

  printf("ret / call     : %u / %u\n", rd->ret_count, rd->call_count);
  printf("short gadgets  : %u\n",  rd->gadget_count);
  printf("CTR entries    : %u\n",  rd->entry_count);

  if (rd->entry_count > 0) {
    uint32_t show = rd->entry_count < (uint32_t)MAX_ROP_ENTRIES
                    ? rd->entry_count : (uint32_t)MAX_ROP_ENTRIES;
    printf("\n  Branch trace captured by SM:\n");
    printf("  %-4s  %-14s  %-18s  %-18s  %s\n",
           "idx", "type", "from", "to", "misp");
    printf("  %s\n", std::string(70, '-').c_str());
    for (uint32_t i = 0; i < show; i++) {
      const auto& e = rd->entries[i];
      printf("  %-4u  %-14s  0x%016lx  0x%016lx  %s\n",
             i,
             rop_branch_type_str(e.type),
             (unsigned long)e.from,
             (unsigned long)e.to,
             e.flags ? "yes" : "no");
    }
  }

  return 0;
}

/* ── Main ─────────────────────────────────────────────────────────────── */

int main(int argc, char* argv[]) {
  if (argc < 2) {
    fprintf(stderr,
            "Usage: %s <report.json> [<dev-pubkey-hex>]\n"
            "       <dev-pubkey-hex> defaults to the test device key.\n",
            argv[0]);
    return 1;
  }

  /* ── Load report JSON ──────────────────────────────────────────────── */
  std::ifstream f(argv[1]);
  if (!f) { perror(argv[1]); return 1; }
  std::string json((std::istreambuf_iterator<char>(f)),
                    std::istreambuf_iterator<char>());

  Report report;
  report.fromJson(json);

  /* ── Resolve device public key ─────────────────────────────────────── */
  const byte* dev_pubkey = _sanctum_dev_public_key;
  std::vector<uint8_t> custom_key;
  if (argc >= 3) {
    custom_key = hex_to_bytes(argv[2]);
    if (custom_key.size() != PUBLIC_KEY_SIZE) {
      fprintf(stderr, "dev-pubkey must be %d bytes (%d hex chars)\n",
              PUBLIC_KEY_SIZE, PUBLIC_KEY_SIZE * 2);
      return 1;
    }
    dev_pubkey = custom_key.data();
  }

  /* ── Step 1: Verify signature chain ───────────────────────────────── */
  printf("=== Third-Party Attestation Verification ===\n\n");
  printf("Verifying Ed25519 signature chain...\n");

  bool sigs_ok = report.checkSignaturesOnly(dev_pubkey) != 0;
  if (sigs_ok) {
    printf("  [OK] device_key → SM signature: VALID\n");
    printf("  [OK] SM_key     → enclave signature: VALID\n");
  } else {
    printf("  [FAIL] Signature verification FAILED\n");
    printf("  The report may have been tampered with, or the wrong device "
           "key was supplied.\n");
    return 2;
  }

  /* ── Step 2: Report enclave and SM identity ────────────────────────── */
  printf("\nEnclave measurement (SHA3-512):\n  ");
  byte* ehash = report.getEnclaveHash();
  for (int i = 0; i < MDSIZE; i++) printf("%02x", ehash[i]);
  printf("\n");

  printf("SM measurement (SHA3-512):\n  ");
  byte* shash = report.getSmHash();
  for (int i = 0; i < MDSIZE; i++) printf("%02x", shash[i]);
  printf("\n");

  /* ── Step 3: Interpret ROP evidence ───────────────────────────────── */
  int rop_err = interpret_rop(report);
  if (rop_err) return rop_err;

  /* ── Step 4: Vendor policy conclusion ─────────────────────────────── */
  const auto* rd = static_cast<const struct rop_attest_data*>(
                       report.getDataSection());
  printf("\n=== Vendor Policy Conclusion ===\n");
  if (rd->flags & ROP_DETECTED_FLAG) {
    printf(
      "RESULT: UNINTENDED USE CONFIRMED\n"
      "  The SM detected a Return-Oriented Programming attack pattern\n"
      "  inside enclave [above hash] on this device.\n"
      "  This constitutes a policy violation as defined by the vendor.\n"
      "  The evidence is cryptographically signed by the device's Security\n"
      "  Monitor and can be presented to any party holding the device\n"
      "  public key for independent verification.\n");
  } else if (rd->flags & ROP_CTR_EMPTY_FLAG) {
    printf(
      "RESULT: INCONCLUSIVE — CTR hardware not active\n"
      "  The SM found no CTR entries.  Rebuild with KEYSTONE_ENABLE_CTR.\n");
  } else {
    printf("RESULT: No ROP attack detected — operation appears normal.\n");
  }

  return 0;
}
