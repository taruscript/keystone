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

static bool hash_in_list(const std::vector<std::vector<uint8_t>>& list,
                         const byte* h, size_t n) {
  for (const auto& e : list)
    if (e.size() == n && std::memcmp(e.data(), h, n) == 0) return true;
  return false;
}

static void print_frame(const struct monitor_frame& f, uint32_t f_idx) {
  printf("\n  --- Frame %u/%u ---\n", f_idx + 1, MONITOR_FRAMES_MAX);
  printf("  mtime        : %lu\n", (unsigned long)f.mtime);
  printf("  satp         : 0x%016lx\n", (unsigned long)f.satp);
  printf("  CTR depth    : %u\n", f.depth);
  printf("  WRPTR (HW)   : %u\n", f.wrptr);
  printf("  Alert flags  : 0x%08x", f.alert_flags);
  if (f.alert_flags & CTR_ALERT_MSTATEEN_DRIFT)  printf("  ← MSTATEEN drift");
  if (f.alert_flags & CTR_ALERT_SCTRCTL_DRIFT)   printf("  ← SCTRCTL drift");
  if (f.alert_flags & CTR_ALERT_SCTRDEPTH_DRIFT) printf("  ← SCTRDEPTH drift");
  if (f.alert_flags & CTR_ALERT_TVM_DRIFT)       printf("  ← TVM drift");
  printf("\n");
  printf("  evidence     : %u entries\n", f.entry_count);

  if (f.entry_count > 0) {
    uint32_t show = f.entry_count < (uint32_t)MAX_ROP_ENTRIES
                    ? f.entry_count : (uint32_t)MAX_ROP_ENTRIES;
    printf("    %-4s  %-14s  %-18s  %-18s  %s\n",
           "idx", "type", "from", "to", "misp");
    printf("    %s\n", std::string(70, '-').c_str());
    for (uint32_t i = 0; i < show; i++) {
      const auto& e = f.entries[i];
      printf("    %-4u  %-14s  0x%016lx  0x%016lx  %s\n",
             i,
             rop_branch_type_str(e.type),
             (unsigned long)e.from,
             (unsigned long)e.to,
             e.flags ? "yes" : "no");
    }
  }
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
  printf("frame count    : %u (of MONITOR_FRAMES_MAX=%u)\n",
         mr->frame_count, MONITOR_FRAMES_MAX);

  printf("SM code measure (Phase B #2): ");
  if (mr->sm_code_flags & SM_CODE_MEASURED) {
    printf("satp=0x%lx text=[0x%lx,+0x%lx) pages=%u missing=%u nonexec=%u wx=%u%s%s\n",
           (unsigned long)mr->sm_target_satp, (unsigned long)mr->sm_text_base,
           (unsigned long)mr->sm_text_size, mr->sm_code_pages,
           mr->sm_code_missing, mr->sm_code_nonexec, mr->sm_code_wx,
           (mr->sm_code_flags & SM_CODE_RANGE_INCOMPLETE) ? " [RANGE_INCOMPLETE]" : "",
           (mr->sm_code_flags & SM_CODE_WX) ? " [W^X VIOLATION — code injection?]" : "");
    printf("  code hash (SHA3-512): ");
    for (int i = 0; i < 64; i++) printf("%02x", mr->sm_code_hash[i]);
    printf("\n");
  } else {
    printf("(not measured — no target satp/bounds supplied)\n");
  }

  uint32_t fc = mr->frame_count;
  if (fc > MONITOR_FRAMES_MAX) fc = MONITOR_FRAMES_MAX;
  for (uint32_t f = 0; f < fc; f++)
    print_frame(mr->frames[f], f);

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
  std::string expect_nonce_hex;   /* verifier-issued challenge (#1) */
  std::string expect_code_hex;    /* vendor reference code hash (#2) */
  TraceContract contract;   /* fail-closed coverage/loss policy (#4) */
  std::vector<std::vector<uint8_t>> sm_allow, enc_allow;  /* approved measurements (#3) */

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
    } else if (std::strcmp(argv[i], "--min-branches") == 0 && i + 1 < argc) {
      contract.min_checked = (uint32_t)strtoul(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--min-frames") == 0 && i + 1 < argc) {
      contract.min_frames = (uint32_t)strtoul(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--max-dropped") == 0 && i + 1 < argc) {
      contract.max_dropped = strtoull(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--max-skip-ratio") == 0 && i + 1 < argc) {
      contract.max_skip_ratio = strtod(argv[++i], nullptr);
    } else if (std::strcmp(argv[i], "--reject-ring-saturated") == 0) {
      contract.reject_ring_saturated = true;
    } else if (std::strcmp(argv[i], "--max-unobserved") == 0 && i + 1 < argc) {
      contract.max_unobserved = strtoull(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--expect-nonce") == 0 && i + 1 < argc) {
      expect_nonce_hex = argv[++i];
    } else if (std::strcmp(argv[i], "--expect-code-hash") == 0 && i + 1 < argc) {
      expect_code_hex = argv[++i];
    } else if (std::strcmp(argv[i], "--sm-allowlist") == 0 && i + 1 < argc) {
      auto v = hex_to_bytes(argv[++i]);
      if (v.size() != MDSIZE) {
        fprintf(stderr, "--sm-allowlist must be %d bytes (%d hex chars)\n",
                MDSIZE, MDSIZE * 2);
        return 1;
      }
      sm_allow.push_back(std::move(v));
    } else if (std::strcmp(argv[i], "--enclave-allowlist") == 0 && i + 1 < argc) {
      auto v = hex_to_bytes(argv[++i]);
      if (v.size() != MDSIZE) {
        fprintf(stderr, "--enclave-allowlist must be %d bytes (%d hex chars)\n",
                MDSIZE, MDSIZE * 2);
        return 1;
      }
      enc_allow.push_back(std::move(v));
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

  /* Measurement allowlist (#3): a signature chain proves the report is
   * internally consistent, but NOT that the SM / monitor-enclave that
   * signed it are the vendor-approved builds.  A tampered SM can forge a
   * self-consistent chain with its own keys, so unless the measured SM /
   * enclave hashes are on the vendor allowlist we do not trust them. */
  bool meas_checked = !sm_allow.empty() || !enc_allow.empty();
  bool meas_ok = true;
  if (meas_checked) {
    bool sm_ok = sm_allow.empty()  || hash_in_list(sm_allow, shash, MDSIZE);
    bool eh_ok = enc_allow.empty() || hash_in_list(enc_allow, ehash, MDSIZE);
    meas_ok = sm_ok && eh_ok;
    printf("Measurement allowlist: %s (SM %s, enclave %s)\n",
           meas_ok ? "OK" : "MISMATCH — untrusted SM/enclave build",
           sm_allow.empty()  ? "n/a" : (sm_ok ? "match" : "NO MATCH"),
           enc_allow.empty() ? "n/a" : (eh_ok ? "match" : "NO MATCH"));
  } else {
    printf("Measurement allowlist: NOT CHECKED "
           "(pass --sm-allowlist/--enclave-allowlist <hex>)\n");
  }

  int err = interpret_monitor(report);
  if (err) return err;

  const auto* mr = static_cast<const struct monitor_report*>(
                       report.getDataSection());

  /* ── Nonce freshness (#1) ───────────────────────────────────────────
   * The report echoes a nonce; freshness only holds if we compare it to
   * the value the verifier issued for THIS challenge.  Without
   * --expect-nonce we can only display it, so we say so plainly rather
   * than implying a freshness guarantee we did not check. */
  bool nonce_checked = false, nonce_ok = true;
  if (!expect_nonce_hex.empty()) {
    std::vector<uint8_t> want = hex_to_bytes(expect_nonce_hex);
    if (want.size() != 32) {
      fprintf(stderr, "--expect-nonce must be 32 bytes (64 hex chars)\n");
      return 1;
    }
    nonce_checked = true;
    nonce_ok = std::memcmp(want.data(), mr->nonce, 32) == 0;
    printf("\nNonce freshness : %s\n",
           nonce_ok ? "OK — echoed nonce matches the issued challenge"
                    : "MISMATCH — echoed nonce != issued challenge (STALE/REPLAY)");
  } else {
    printf("\nNonce freshness : NOT CHECKED "
           "(pass --expect-nonce <hex> to enforce)\n");
  }

  /* ── Frame/target process consistency (Tier 3 hardening) ────────────
   * Every preserved frame must belong to the SAME process (satp PPN) as
   * the code the SM measured, else the trace mixes processes and the CFG
   * judgement is meaningless.  The SM's window-cap fix makes each frame
   * single-process; this is the verifier-side check that enforces it. */
  bool satp_consistent = true;
  if (mr->sm_target_satp != 0) {
    const uint64_t PPN = 0xfffffffffffULL;   /* Sv39/48/57 root PPN bits */
    uint64_t ref = mr->sm_target_satp & PPN;
    uint32_t fc2 = mr->frame_count > MONITOR_FRAMES_MAX ? MONITOR_FRAMES_MAX
                                                        : mr->frame_count;
    for (uint32_t f = 0; f < fc2; f++)
      if ((mr->frames[f].satp & PPN) != ref) satp_consistent = false;
    printf("Frame/target consistency: %s\n",
           satp_consistent ? "OK — all frames share the measured process"
                           : "MISMATCH — frames mix processes (unreliable)");
  }

  /* ── Target code binding (#2, Phase B) ──────────────────────────────
   * Compare the SM's independent measurement of the mapped executable
   * pages to the vendor's reference.  This trusts the SM measurement,
   * not the untrusted host's self-declared expected_binary_hash. */
  bool code_checked = false, code_ok = true;
  if (!expect_code_hex.empty()) {
    std::vector<uint8_t> want = hex_to_bytes(expect_code_hex);
    if (want.size() != 64) {
      fprintf(stderr, "--expect-code-hash must be 64 bytes (128 hex chars)\n");
      return 1;
    }
    code_checked = true;
    bool measured   = (mr->sm_code_flags & SM_CODE_MEASURED) != 0;
    bool incomplete = (mr->sm_code_flags & SM_CODE_RANGE_INCOMPLETE) != 0;
    bool wx         = (mr->sm_code_flags & SM_CODE_WX) != 0;
    code_ok = measured && !incomplete && !wx &&
              std::memcmp(want.data(), mr->sm_code_hash, 64) == 0;
    printf("Target code binding: %s\n",
           code_ok    ? "OK — SM-measured code matches the vendor reference"
         : !measured  ? "FAIL — SM did not measure the target code"
         : incomplete ? "FAIL — SM measured an incomplete range"
         : wx         ? "FAIL — writable+executable page(s) (W^X violation)"
         :              "MISMATCH — SM-measured code != reference (tampered binary?)");
  }

  /* ── CFG verification (Phase 6) ─────────────────────────────────────
   * Only fires when the caller supplied both --cfg and --binary; without
   * either we fall through to the Phase-4 display-only behaviour. */
  bool cfg_run = false;
  CfgCheckResult cfg_res;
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

    cfg_res = check_trace(*mr, cfg, binary);
    apply_trace_contract(cfg_res, contract);   /* fail-closed coverage (#4) */
    cfg_run = true;

    printf("\n=== CFA Verification ===\n");
    printf("Binary measurement (SHA3-256) : %s\n",
           cfg_res.binary_hash_status.c_str());
    printf("Frames captured               : %u\n", cfg_res.frames_present);
    printf("Branches shipped (captured)   : %llu\n",
           (unsigned long long)cfg_res.captured);
    printf("Trace entries checked         : %u\n", cfg_res.entries_checked);
    printf("Trace entries skipped (out of .text): %u\n", cfg_res.entries_skipped);
    printf("Returns without observed call : %u\n",
           cfg_res.unverifiable_returns);
    printf("Branches dropped (SM > shipped): %llu\n",
           (unsigned long long)cfg_res.dropped);
    printf("Frames with saturated ring    : %u\n", cfg_res.frames_ring_saturated);
    printf("Preserve frame window full    : %s\n",
           cfg_res.frame_window_full ? "yes (overwrite not measurable)" : "no");
    printf("Observation span (mtime)      : %llu\n",
           (unsigned long long)cfg_res.obs_span);
    printf("Max unobserved gap (mtime)    : %llu\n",
           (unsigned long long)cfg_res.max_gap);
    printf("Violations                    : %zu\n", cfg_res.violations.size());
    printf("Trace verdict                 : %s\n",
           cfg_verdict_str(cfg_res.verdict));
    if (!cfg_res.inconclusive_reason.empty())
      printf("  reason: %s\n", cfg_res.inconclusive_reason.c_str());

    if (!cfg_res.violations.empty()) {
      printf("\n  Detail (first 16 of %zu):\n", cfg_res.violations.size());
      size_t cap = cfg_res.violations.size() < 16 ? cfg_res.violations.size() : 16;
      for (size_t i = 0; i < cap; i++) {
        printf("    [f%u i%u] %s\n",
               cfg_res.violations[i].frame_idx,
               cfg_res.violations[i].entry_idx,
               cfg_res.violations[i].detail.c_str());
      }
    }
  } else if (!cfg_path && !binary_path) {
    /* fine -- legacy display mode */
  } else {
    fprintf(stderr,
        "[!] --cfg and --binary must be passed together (got only one).\n");
    return 1;
  }

  /* Aggregate per-frame state across the report so the conclusion can
   * reflect the union (any frame's alert / mtime / etc.). */
  uint32_t agg_alert = 0;
  uint64_t latest_mtime = 0;
  {
    uint32_t fc = mr->frame_count;
    if (fc > MONITOR_FRAMES_MAX) fc = MONITOR_FRAMES_MAX;
    for (uint32_t f = 0; f < fc; f++) {
      agg_alert |= mr->frames[f].alert_flags;
      if (mr->frames[f].mtime > latest_mtime)
        latest_mtime = mr->frames[f].mtime;
    }
  }

  printf("\n=== Conclusion ===\n");
  if (cfg_run &&
      (!nonce_checked || !code_checked ||
       sm_allow.empty() || enc_allow.empty())) {
    printf(
      "RESULT: INCONCLUSIVE — trust binding policy is incomplete\n"
      "  A CFG-valid trace is not an attestation unless verification also\n"
      "  binds the verifier nonce, SM measurement, monitor-enclave\n"
      "  measurement, and SM-measured target code.  Supply --expect-nonce,\n"
      "  --expect-code-hash, --sm-allowlist, and --enclave-allowlist.\n");
    return 14;
  }
  if (nonce_checked && !nonce_ok) {
    printf(
      "RESULT: STALE / REPLAYED EVIDENCE — the echoed nonce does not match\n"
      "  the verifier-issued challenge.  The report may be a replay of an\n"
      "  older capture; rejecting fail-closed before any CFG judgement.\n");
    return 9;
  }
  if (meas_checked && !meas_ok) {
    printf(
      "RESULT: UNTRUSTED SM/ENCLAVE — the measured SM or monitor-enclave\n"
      "  hash is not on the vendor allowlist.  The signature chain may be\n"
      "  self-consistent under attacker-held keys; rejecting fail-closed.\n");
    return 10;
  }
  if (code_checked && !code_ok) {
    printf(
      "RESULT: TARGET CODE MISMATCH — the SM-measured executable pages do\n"
      "  not match the vendor reference.  The running binary differs from\n"
      "  what was certified, even if the host declared the expected hash;\n"
      "  rejecting fail-closed.\n");
    return 11;
  }
  if (!satp_consistent) {
    printf(
      "RESULT: MIXED-PROCESS EVIDENCE — the preserved frames belong to\n"
      "  different processes than the measured target, so the trace cannot\n"
      "  be judged against the target's CFG; rejecting fail-closed.\n");
    return 12;
  }
  if (agg_alert) {
    printf(
      "RESULT: TAMPER ALERT — CTR config drift detected at sample time\n"
      "  Inspect alert_flags above; the SM observed that mstateen0 /\n"
      "  sctrctl / sctrdepth / mstatus.TVM deviated from the baseline.\n");
  } else if (cfg_run) {
    if (cfg_res.verdict == CfgVerdict::VALID) {
      printf(
        "RESULT: TRACE VALID — every observed branch matches the CFG.\n"
        "  No control-flow integrity violation detected across %u frame(s)"
        " (latest mtime %lu).\n",
        mr->frame_count, (unsigned long)latest_mtime);
    } else if (cfg_res.verdict == CfgVerdict::INVALID) {
      printf(
        "RESULT: *** CONTROL-FLOW INTEGRITY VIOLATION DETECTED ***\n"
        "  The signed trace contains branches that do not lie on any\n"
        "  edge of the vendor-supplied static CFG.  This is the textbook\n"
        "  signature of an attacker-controlled return target -- e.g. a\n"
        "  ROP gadget chain entered via an overwritten saved RA.\n");
    } else {
      printf(
        "RESULT: INCONCLUSIVE — insufficient evidence (fail-closed)\n"
        "  This is NOT a pass.  Too little in-scope control-flow evidence\n"
        "  was captured to certify the trace, so the verifier refuses to\n"
        "  call it valid rather than silently accepting it.\n"
        "  reason: %s\n",
        cfg_res.inconclusive_reason.empty()
          ? "trace did not meet the verifier's Trace Contract"
          : cfg_res.inconclusive_reason.c_str());
    }
  } else if (mr->verdict == MONITOR_VERDICT_UNKNOWN) {
    printf(
      "RESULT: RAW EVIDENCE SIGNED — verdict pending CFG verification\n"
      "  Pass --cfg <cfg.json> --binary <elf> to validate the trace\n"
      "  against the vendor's control-flow description.\n");
  } else if (mr->verdict == MONITOR_VERDICT_ROP) {
    printf(
      "RESULT: UNINTENDED USE CONFIRMED (legacy in-enclave heuristic)\n");
  } else {
    printf("RESULT: No anomaly observed at the time of this snapshot.\n");
  }

  if (cfg_run) {
    if (cfg_res.verdict == CfgVerdict::INVALID)      return 4;
    if (cfg_res.verdict == CfgVerdict::INCONCLUSIVE) return 8;
  }
  if (agg_alert)
    return 13;
  return 0;
}
