/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * cfg_self_test -- exercise the CFG checker against synthetic traces.
 *
 * Phase 6 deliverable: the live snapshot pipeline does not yet pin
 * daemon-side traces in the SM ring (that's queued for Phase 7's OCALL
 * + multi-snapshot aggregation), so signed reports captured in QEMU
 * presently contain monitor-enclave branches rather than vuln-server
 * branches.  This binary lets us validate the CFG checker logic in
 * isolation by hand-constructing a monitor_report whose entries[]
 * exercise both a legal control-flow path and a ROP gadget chain.
 *
 * Phase A (#4) adds the fail-closed Trace Contract cases: an empty
 * report and a wholly-out-of-scope trace must come back INCONCLUSIVE,
 * NOT VALID, and a violation-free trace that misses the verifier's
 * coverage/loss bounds must be downgraded to INCONCLUSIVE.
 *
 * Usage:
 *   monitor-cfg-test --cfg <cfg.json> --binary <vuln-server.elf>
 *
 * Exit status is non-zero if any case's verdict differs from expected,
 * so it doubles as a regression test.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "shared/rop_policy.h"
#include "cfg_check.hpp"

static int g_failures = 0;

static uint64_t hex(uint64_t v) { return v; }   /* alias for readability */

static void zero_report(struct monitor_report* r) {
  std::memset(r, 0, sizeof(*r));
  r->magic   = MONITOR_REPORT_MAGIC;
  r->version = MONITOR_REPORT_VERSION;
}

/* Find the first DIRECT_CALL branch in *fn* whose target is *target*. */
static bool find_call_site(const Cfg& cfg,
                            const std::string& fn,
                            uint64_t target,
                            uint64_t& out_pc, uint64_t& out_ret_addr) {
  for (const auto& kv : cfg.branches) {
    const CfgBranch& b = kv.second;
    if (b.kind != "call") continue;
    if (b.function != fn) continue;
    if (b.target != target) continue;
    out_pc       = kv.first;
    out_ret_addr = b.ret_addr;
    return true;
  }
  return false;
}

/* Find any RET instruction inside the named function. */
static bool find_ret_in(const Cfg& cfg, const std::string& fn, uint64_t& out_pc) {
  for (const auto& kv : cfg.branches) {
    if (kv.second.kind == "ret" && kv.second.function == fn) {
      out_pc = kv.first;
      return true;
    }
  }
  return false;
}

static void print_result(const CfgCheckResult& res) {
  printf("  binary hash : %s\n", res.binary_hash_status.c_str());
  printf("  frames      : %u\n", res.frames_present);
  printf("  captured    : %llu\n", (unsigned long long)res.captured);
  printf("  checked     : %u\n", res.entries_checked);
  printf("  skipped     : %u\n", res.entries_skipped);
  printf("  unverified ret: %u\n", res.unverifiable_returns);
  printf("  dropped     : %llu\n", (unsigned long long)res.dropped);
  printf("  ring sat.   : %u\n", res.frames_ring_saturated);
  printf("  frame window full: %s\n", res.frame_window_full ? "yes" : "no");
  printf("  violations  : %zu\n", res.violations.size());
  size_t cap = res.violations.size() < 8 ? res.violations.size() : 8;
  for (size_t i = 0; i < cap; i++)
    printf("    [f%u i%u] %s\n",
           res.violations[i].frame_idx,
           res.violations[i].entry_idx,
           res.violations[i].detail.c_str());
  if (!res.inconclusive_reason.empty())
    printf("  reason      : %s\n", res.inconclusive_reason.c_str());
}

static void expect_verdict(const CfgCheckResult& res, CfgVerdict want) {
  bool ok = res.verdict == want;
  if (!ok) g_failures++;
  printf("  verdict     : %s (expected %s)  %s\n",
         cfg_verdict_str(res.verdict), cfg_verdict_str(want),
         ok ? "[PASS]" : "[FAIL]");
}

/* Build a single-frame report from `entries`, optionally overriding the
 * SM-side snapshot depth to simulate dropped branches, run the checker
 * (plus an optional Trace Contract), and assert the verdict. */
static void run_case(const char* label, const Cfg& cfg,
                     const std::vector<uint8_t>& bin,
                     const std::vector<rop_ctr_entry>& entries,
                     CfgVerdict want,
                     uint32_t depth_override = 0,
                     const TraceContract* contract = nullptr) {
  struct monitor_report r;
  zero_report(&r);
  uint32_t n = (uint32_t)entries.size();
  if (n > MAX_ROP_ENTRIES) n = MAX_ROP_ENTRIES;
  r.verdict     = MONITOR_VERDICT_UNKNOWN;
  r.frame_count = 1;
  struct monitor_frame& f = r.frames[0];
  f.depth       = depth_override ? depth_override : n;
  f.entry_count = n;
  f.wrptr       = n;       /* < MAX_ROP_ENTRIES, so storage order = time order */
  for (uint32_t i = 0; i < n; i++) f.entries[i] = entries[i];

  printf("\n--- case: %s (%u entries%s) ---\n", label, n,
         contract ? ", + trace contract" : "");
  auto res = check_trace(r, cfg, bin);
  if (contract) apply_trace_contract(res, *contract);
  print_result(res);
  expect_verdict(res, want);
}

int main(int argc, char* argv[]) {
  const char* cfg_path = nullptr;
  const char* bin_path = nullptr;
  for (int i = 1; i < argc; i++) {
    if (!std::strcmp(argv[i], "--cfg") && i + 1 < argc) cfg_path = argv[++i];
    else if (!std::strcmp(argv[i], "--binary") && i + 1 < argc) bin_path = argv[++i];
  }
  if (!cfg_path || !bin_path) {
    fprintf(stderr,
        "Usage: %s --cfg <cfg.json> --binary <elf>\n", argv[0]);
    return 1;
  }

  Cfg cfg;
  std::string err;
  if (!load_cfg(cfg_path, cfg, err)) {
    fprintf(stderr, "load_cfg: %s\n", err.c_str());
    return 1;
  }
  std::ifstream bf(bin_path, std::ios::binary);
  if (!bf) { perror(bin_path); return 1; }
  std::vector<uint8_t> bin((std::istreambuf_iterator<char>(bf)),
                            std::istreambuf_iterator<char>());

  if (cfg.functions.find("main")     == cfg.functions.end() ||
      cfg.functions.find("handle")   == cfg.functions.end() ||
      cfg.functions.find("rop_step") == cfg.functions.end()) {
    fprintf(stderr, "[!] cfg is missing one of main/handle/rop_step.\n");
    return 1;
  }
  uint64_t handle_addr = cfg.functions.at("handle").start;
  uint64_t rop_step    = cfg.functions.at("rop_step").start;

  uint64_t main_call_pc, main_call_ret;
  if (!find_call_site(cfg, "main", handle_addr, main_call_pc, main_call_ret)) {
    fprintf(stderr,
        "[!] cfg has no DIRECT_CALL from main to handle@0x%lx.\n",
        (unsigned long)handle_addr);
    return 1;
  }
  uint64_t handle_ret_pc;
  if (!find_ret_in(cfg, "handle", handle_ret_pc)) {
    fprintf(stderr, "[!] cfg has no RET inside handle.\n");
    return 1;
  }
  uint64_t rop_step_ret_pc;
  if (!find_ret_in(cfg, "rop_step", rop_step_ret_pc)) {
    fprintf(stderr, "[!] cfg has no RET inside rop_step.\n");
    return 1;
  }

  printf("Anchor PCs derived from CFG:\n");
  printf("  main      call  -> handle  @ 0x%lx (ret addr 0x%lx)\n",
         (unsigned long)main_call_pc, (unsigned long)main_call_ret);
  printf("  handle    ret             @ 0x%lx\n", (unsigned long)handle_ret_pc);
  printf("  rop_step  ret             @ 0x%lx\n", (unsigned long)rop_step_ret_pc);
  printf("  rop_step  start           @ 0x%lx\n", (unsigned long)rop_step);

  /* Case 1: legal main -> handle -> ret-back-to-main */
  std::vector<rop_ctr_entry> legal;
  legal.push_back({hex(main_call_pc), hex(handle_addr),
                    CTR_TYPE_DIRECT_CALL, 0});
  legal.push_back({hex(handle_ret_pc), hex(main_call_ret),
                    CTR_TYPE_RETURN, 0});
  run_case("legal call/return", cfg, bin, legal, CfgVerdict::VALID);

  /* Case 2: ROP chain.
   * Setup: a "fake" call through handle's ret arrives at rop_step; then
   * rop_step's ret hits another rop_step, etc. -- the canonical poisoned
   * saved-ra chain.  We cannot witness the original CALL into rop_step
   * because there isn't one -- the chain is entered by hijacking handle's
   * RA.  In CTR terms this surfaces as: handle's RET goes to rop_step. */
  std::vector<rop_ctr_entry> rop;
  rop.push_back({hex(main_call_pc), hex(handle_addr),
                  CTR_TYPE_DIRECT_CALL, 0});
  rop.push_back({hex(handle_ret_pc), hex(rop_step),
                  CTR_TYPE_RETURN, 0});
  for (int i = 0; i < 4; i++)
    rop.push_back({hex(rop_step_ret_pc), hex(rop_step),
                    CTR_TYPE_RETURN, 0});
  run_case("ROP chain (handle ret hijacked into rop_step)", cfg, bin, rop,
           CfgVerdict::INVALID);

  /* Case 3: empty report (no frames).  The old fail-open checker returned
   * VALID here; it must now be INCONCLUSIVE. */
  {
    struct monitor_report r;
    zero_report(&r);
    r.verdict     = MONITOR_VERDICT_UNKNOWN;
    r.frame_count = 0;
    printf("\n--- case: empty report (0 frames) ---\n");
    auto res = check_trace(r, cfg, bin);
    print_result(res);
    expect_verdict(res, CfgVerdict::INCONCLUSIVE);
  }

  /* Case 4: a frame whose branches are all outside .text (kernel/trap
   * noise).  Nothing in-scope is checked -> INCONCLUSIVE, not VALID. */
  {
    std::vector<rop_ctr_entry> oos;
    oos.push_back({0x1, 0x2, CTR_TYPE_RETURN, 0});
    oos.push_back({0x3, 0x4, CTR_TYPE_DIRECT_CALL, 0});
    run_case("all branches out of .text", cfg, bin, oos,
             CfgVerdict::INCONCLUSIVE);
  }

  /* Case 5: a legal trace that violates the verifier's Trace Contract
   * (demands far more in-scope branches than were observed). */
  {
    TraceContract strict;
    strict.min_checked = 100;
    run_case("legal but below min_checked", cfg, bin, legal,
             CfgVerdict::INCONCLUSIVE, 0, &strict);
  }

  /* Case 6: a legal trace whose SM ring saturated (depth == ring size)
   * under a contract that rejects saturated rings. */
  {
    TraceContract nores;
    nores.reject_ring_saturated = true;
    run_case("legal but CTR ring saturated", cfg, bin, legal,
             CfgVerdict::INCONCLUSIVE, CTR_SNAPSHOT_MAX_ENTRIES, &nores);
  }

  /* Build a two-frame legal report whose samples are far apart in
   * mtime, for the #7 freshness cases. */
  auto build_two_frames = [&](uint64_t gap) {
    struct monitor_report r;
    zero_report(&r);
    r.verdict     = MONITOR_VERDICT_UNKNOWN;
    r.frame_count = 2;
    uint32_t n = (uint32_t)legal.size();
    for (uint32_t fi = 0; fi < 2; fi++) {
      struct monitor_frame& f = r.frames[fi];
      f.depth = n; f.entry_count = n; f.wrptr = n;
      f.mtime = (fi == 0) ? 1000ULL : (1000ULL + gap);
      for (uint32_t i = 0; i < n; i++) f.entries[i] = legal[i];
    }
    return r;
  };

  /* Case 7 (#7): two legal frames with a large sampling gap, under a
   * tight max_unobserved -> INCONCLUSIVE (blind window). */
  {
    struct monitor_report r = build_two_frames(999000);
    TraceContract fresh; fresh.max_unobserved = 1000;
    printf("\n--- case: sampling gap beyond max_unobserved (+contract) ---\n");
    auto res = check_trace(r, cfg, bin);
    apply_trace_contract(res, fresh);
    print_result(res);
    printf("  obs_span    : %llu\n  max_gap     : %llu\n",
           (unsigned long long)res.obs_span, (unsigned long long)res.max_gap);
    expect_verdict(res, CfgVerdict::INCONCLUSIVE);
  }

  /* Case 8 (#7): same frames, generous bound -> VALID. */
  {
    struct monitor_report r = build_two_frames(999000);
    TraceContract fresh; fresh.max_unobserved = 100000000ULL;
    printf("\n--- case: sampling gap within max_unobserved (+contract) ---\n");
    auto res = check_trace(r, cfg, bin);
    apply_trace_contract(res, fresh);
    print_result(res);
    printf("  obs_span    : %llu\n  max_gap     : %llu\n",
           (unsigned long long)res.obs_span, (unsigned long long)res.max_gap);
    expect_verdict(res, CfgVerdict::VALID);
  }

  /* Case 9: adversarial frame boundary between a legitimate CALL and a
   * poisoned RET.  The old checker reset its shadow stack at frame 1, saw
   * an empty stack for the RET, skipped the target check, and returned
   * VALID because both entries still counted as checked.  Independent
   * frames carry no authenticated shadow-stack continuity, so the sound
   * result is INCONCLUSIVE. */
  {
    struct monitor_report r;
    zero_report(&r);
    r.verdict     = MONITOR_VERDICT_UNKNOWN;
    r.frame_count = 2;

    r.frames[0].depth       = 1;
    r.frames[0].entry_count = 1;
    r.frames[0].wrptr       = 1;
    r.frames[0].entries[0] =
        {hex(main_call_pc), hex(handle_addr), CTR_TYPE_DIRECT_CALL, 0};

    r.frames[1].depth       = 1;
    r.frames[1].entry_count = 1;
    r.frames[1].wrptr       = 1;
    r.frames[1].entries[0] =
        {hex(handle_ret_pc), hex(rop_step), CTR_TYPE_RETURN, 0};

    printf("\n--- case: boundary-split poisoned return ---\n");
    auto res = check_trace(r, cfg, bin);
    print_result(res);
    expect_verdict(res, CfgVerdict::INCONCLUSIVE);
  }

  /* Case 10: an exception/interrupt marker also destroys the observed
   * call-stack prefix.  A later RET must not become VALID merely because
   * some other in-scope branches met min_checked. */
  {
    std::vector<rop_ctr_entry> split;
    split.push_back({hex(main_call_pc), hex(handle_addr),
                     CTR_TYPE_DIRECT_CALL, 0});
    split.push_back({0x1, 0x2, CTR_TYPE_EXCEPTION, 0});
    split.push_back({hex(handle_ret_pc), hex(rop_step),
                     CTR_TYPE_RETURN, 0});
    run_case("exception-reset poisoned return", cfg, bin, split,
             CfgVerdict::INCONCLUSIVE);
  }

  printf("\n==== self-test %s (%d failure%s) ====\n",
         g_failures == 0 ? "PASSED" : "FAILED",
         g_failures, g_failures == 1 ? "" : "s");
  return g_failures == 0 ? 0 : 1;
}
