/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Standalone third-party verifier for monitor-rop attestation reports.
 *
 * Usage:
 *   monitor-verify <report.json> [<dev-pubkey-hex>]
 *
 * Verifies the Ed25519 signature chain, then parses the monitor_report
 * struct from the signed data section and prints the verdict.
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

static int interpret_monitor(Report& report) {
  const void* data  = report.getDataSection();
  size_t      dsize = report.getDataSize();

  if (dsize < sizeof(struct monitor_report)) {
    printf("  [!] Data section (%zu B) too small for monitor_report.\n", dsize);
    return 1;
  }

  const auto* mr = static_cast<const struct monitor_report*>(data);

  if (mr->magic != MONITOR_REPORT_MAGIC) {
    printf("  [!] Magic 0x%08x does not match MONITOR_REPORT_MAGIC.\n",
           mr->magic);
    return 1;
  }

  printf("\n=== Monitor Evidence (version %u) ===\n", mr->version);
  printf("Nonce (echoed) : ");
  for (int i = 0; i < 32; i++) printf("%02x", mr->nonce[i]);
  printf("\n");
  printf("Snapshot mtime : %lu\n", (unsigned long)mr->mtime);
  printf("Snapshot satp  : 0x%016lx\n", (unsigned long)mr->satp);
  printf("CTR depth      : %u\n", mr->depth);
  printf("WRPTR (HW)     : %u\n", mr->snapshot_wrptr);
  printf("Alert flags    : 0x%08x", mr->alert_flags);
  if (mr->alert_flags & CTR_ALERT_MSTATEEN_DRIFT)  printf("  ← MSTATEEN drift");
  if (mr->alert_flags & CTR_ALERT_SCTRCTL_DRIFT)   printf("  ← SCTRCTL drift");
  if (mr->alert_flags & CTR_ALERT_SCTRDEPTH_DRIFT) printf("  ← SCTRDEPTH drift");
  printf("\n");
  printf("ret / call     : %u / %u  (informational, not used for verdict)\n",
         mr->ret_count, mr->call_count);
  printf("short gadgets  : %u\n",  mr->gadget_count);
  printf("evidence count : %u (of MAX_ROP_ENTRIES=%u)\n",
         mr->entry_count, MAX_ROP_ENTRIES);
  {
    int hash_zero = 1;
    for (int i = 0; i < 32; i++) {
      if (mr->expected_binary_hash[i] != 0) { hash_zero = 0; break; }
    }
    printf("Binary hash    : ");
    if (hash_zero) {
      printf("(zero — host did not supply binary measurement)\n");
    } else {
      for (int i = 0; i < 32; i++) printf("%02x", mr->expected_binary_hash[i]);
      printf("\n");
    }
  }
  printf("verdict        : %u (%s)\n", mr->verdict,
         mr->verdict == MONITOR_VERDICT_ROP     ? "ROP"
       : mr->verdict == MONITOR_VERDICT_NORMAL  ? "normal"
       : mr->verdict == MONITOR_VERDICT_UNKNOWN ? "UNKNOWN — pending CFG check"
       : "?");

  if (mr->entry_count > 0) {
    uint32_t show = mr->entry_count < (uint32_t)MAX_ROP_ENTRIES
                    ? mr->entry_count : (uint32_t)MAX_ROP_ENTRIES;
    printf("\n  Branch trace captured by the SM:\n");
    printf("  %-4s  %-14s  %-18s  %-18s  %s\n",
           "idx", "type", "from", "to", "misp");
    printf("  %s\n", std::string(70, '-').c_str());
    for (uint32_t i = 0; i < show; i++) {
      const auto& e = mr->entries[i];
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

int main(int argc, char* argv[]) {
  if (argc < 2) {
    fprintf(stderr,
            "Usage: %s <report.json> [<dev-pubkey-hex>]\n"
            "       <dev-pubkey-hex> defaults to the test device key.\n",
            argv[0]);
    return 1;
  }

  std::ifstream f(argv[1]);
  if (!f) { perror(argv[1]); return 1; }
  std::string json((std::istreambuf_iterator<char>(f)),
                    std::istreambuf_iterator<char>());

  Report report;
  report.fromJson(json);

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

  printf("=== Third-Party Monitor Attestation Verification ===\n\n");
  printf("Verifying Ed25519 signature chain...\n");

  bool sigs_ok = report.checkSignaturesOnly(dev_pubkey) != 0;
  if (sigs_ok) {
    printf("  [OK] device_key → SM signature: VALID\n");
    printf("  [OK] SM_key     → enclave signature: VALID\n");
  } else {
    printf("  [FAIL] Signature verification FAILED\n");
    return 2;
  }

  printf("\nEnclave measurement (SHA3-512):\n  ");
  byte* ehash = report.getEnclaveHash();
  for (int i = 0; i < MDSIZE; i++) printf("%02x", ehash[i]);
  printf("\n");

  printf("SM measurement (SHA3-512):\n  ");
  byte* shash = report.getSmHash();
  for (int i = 0; i < MDSIZE; i++) printf("%02x", shash[i]);
  printf("\n");

  int err = interpret_monitor(report);
  if (err) return err;

  const auto* mr = static_cast<const struct monitor_report*>(
                       report.getDataSection());
  printf("\n=== Conclusion ===\n");
  if (mr->alert_flags) {
    printf(
      "RESULT: TAMPER ALERT — CTR config drift detected at sample time\n"
      "  Inspect alert_flags above; the SM observed that mstateen0 /\n"
      "  sctrctl / sctrdepth deviated from the Phase-1 baseline.\n");
  } else if (mr->verdict == MONITOR_VERDICT_UNKNOWN) {
    printf(
      "RESULT: RAW EVIDENCE SIGNED — verdict pending CFG verification\n"
      "  Phase 4: this build ships the trace + WRPTR + (zeroed for now)\n"
      "  binary hash to a verifier that will run CFG-based path checking\n"
      "  against the vendor's control-flow description.  Pass --cfg and\n"
      "  --binary in Phase 6+ to actually validate the trace.\n");
  } else if (mr->verdict == MONITOR_VERDICT_ROP) {
    printf(
      "RESULT: UNINTENDED USE CONFIRMED (legacy in-enclave heuristic)\n"
      "  This is a Phase 1-3+D era report.  The enclave's old heuristic\n"
      "  flagged a ROP-like pattern at mtime %lu.\n",
      (unsigned long)mr->mtime);
  } else {
    printf("RESULT: No anomaly observed at the time of this snapshot.\n");
  }

  return 0;
}
