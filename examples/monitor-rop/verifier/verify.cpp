/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Standalone third-party verifier for monitor-rop attestation reports.
 *
 * Usage:
 *   monitor-verify <report.json> [<dev-pubkey-hex>]
 *                                [--cfg <cfg.json>]
 *                                [--binary <elf>]
 *
 * Verifies the Ed25519 signature chain, prints the parsed monitor
 * evidence, and -- when both --cfg and --binary are supplied -- runs
 * CFG-based path checking against the vendor's control-flow description
 * (Phase 6 of the CFA migration).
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

#include "cfg_check.hpp"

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
            "       %*s [--cfg <cfg.json>] [--binary <elf>]\n"
            "       <dev-pubkey-hex> defaults to the test device key.\n",
            argv[0], (int)strlen(argv[0]), "");
    return 1;
  }

  const char* report_path = argv[1];
  const char* cfg_path    = nullptr;
  const char* binary_path = nullptr;
  std::string dev_pubkey_hex;

  /* Positional arg #2 (if present and not a flag) is the dev pubkey. */
  int i = 2;
  if (i < argc && argv[i][0] != '-') {
    dev_pubkey_hex = argv[i];
    i++;
  }
  for (; i < argc; i++) {
    if (std::strcmp(argv[i], "--cfg") == 0 && i + 1 < argc) {
      cfg_path = argv[++i];
    } else if (std::strcmp(argv[i], "--binary") == 0 && i + 1 < argc) {
      binary_path = argv[++i];
    } else {
      fprintf(stderr, "unrecognised argument: %s\n", argv[i]);
      return 1;
    }
  }

  std::ifstream f(report_path);
  if (!f) { perror(report_path); return 1; }
  std::string json((std::istreambuf_iterator<char>(f)),
                    std::istreambuf_iterator<char>());

  Report report;
  report.fromJson(json);

  const byte* dev_pubkey = _sanctum_dev_public_key;
  std::vector<uint8_t> custom_key;
  if (!dev_pubkey_hex.empty()) {
    custom_key = hex_to_bytes(dev_pubkey_hex);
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

  /* ── CFG verification (Phase 6) ─────────────────────────────────────
   * Only fires when the caller supplied both --cfg and --binary; without
   * either we fall through to the Phase-4 display-only behaviour. */
  bool cfg_run    = false;
  bool cfg_passed = false;
  if (cfg_path && binary_path) {
    Cfg cfg;
    std::string cfg_err;
    if (!load_cfg(cfg_path, cfg, cfg_err)) {
      fprintf(stderr, "[!] failed to load CFG: %s\n", cfg_err.c_str());
      return 3;
    }
    std::ifstream bf(binary_path, std::ios::binary);
    if (!bf) { perror(binary_path); return 1; }
    std::vector<uint8_t> binary(
        (std::istreambuf_iterator<char>(bf)),
         std::istreambuf_iterator<char>());

    auto res = check_trace(*mr, cfg, binary);
    cfg_run = true;
    cfg_passed = res.valid;

    printf("\n=== CFA Verification ===\n");
    printf("Binary measurement (SHA3-256) : %s\n",
           res.binary_hash_status.c_str());
    printf("Trace entries checked         : %u\n", res.entries_checked);
    printf("Trace entries skipped (out of .text): %u\n", res.entries_skipped);
    printf("Violations                    : %zu\n", res.violations.size());

    if (!res.violations.empty()) {
      printf("\n  Detail (first 16 of %zu):\n", res.violations.size());
      size_t cap = res.violations.size() < 16 ? res.violations.size() : 16;
      for (size_t i = 0; i < cap; i++) {
        printf("    [%2u] %s\n",
               res.violations[i].entry_idx,
               res.violations[i].detail.c_str());
      }
    }
  } else if (!cfg_path && !binary_path) {
    /* fine -- legacy display mode */
  } else {
    fprintf(stderr,
        "[!] --cfg and --binary must be passed together (got only one).\n");
    return 1;
  }

  printf("\n=== Conclusion ===\n");
  if (mr->alert_flags) {
    printf(
      "RESULT: TAMPER ALERT — CTR config drift detected at sample time\n"
      "  Inspect alert_flags above; the SM observed that mstateen0 /\n"
      "  sctrctl / sctrdepth deviated from the Phase-1 baseline.\n");
  } else if (cfg_run) {
    if (cfg_passed) {
      printf(
        "RESULT: TRACE VALID — every observed branch matches the CFG.\n"
        "  No control-flow integrity violation detected at mtime %lu.\n",
        (unsigned long)mr->mtime);
    } else {
      printf(
        "RESULT: *** CONTROL-FLOW INTEGRITY VIOLATION DETECTED ***\n"
        "  The signed trace contains branches that do not lie on any\n"
        "  edge of the vendor-supplied static CFG.  This is the textbook\n"
        "  signature of an attacker-controlled return target -- e.g. a\n"
        "  ROP gadget chain entered via an overwritten saved RA.\n");
    }
  } else if (mr->verdict == MONITOR_VERDICT_UNKNOWN) {
    printf(
      "RESULT: RAW EVIDENCE SIGNED — verdict pending CFG verification\n"
      "  Pass --cfg <cfg.json> --binary <elf> to validate the trace\n"
      "  against the vendor's control-flow description.\n");
  } else if (mr->verdict == MONITOR_VERDICT_ROP) {
    printf(
      "RESULT: UNINTENDED USE CONFIRMED (legacy in-enclave heuristic)\n"
      "  This is a Phase 1-3+D era report.  The enclave's old heuristic\n"
      "  flagged a ROP-like pattern at mtime %lu.\n",
      (unsigned long)mr->mtime);
  } else {
    printf("RESULT: No anomaly observed at the time of this snapshot.\n");
  }

  if (cfg_run && !cfg_passed) return 4;
  return 0;
}
