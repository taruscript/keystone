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
 * Usage:
 *   monitor-cfg-test --cfg <cfg.json> --binary <vuln-server.elf>
 *
 * It locates the relevant addresses (handle, rop_step, win, ...) by
 * reading them straight out of the CFG description, builds two synthetic
 * traces, and prints whether the checker accepts the legal one and
 * rejects the ROP one.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "shared/rop_policy.h"
#include "cfg_check.hpp"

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

static void run_case(const char* label, const Cfg& cfg,
                     const std::vector<uint8_t>& bin,
                     const std::vector<rop_ctr_entry>& entries) {
  struct monitor_report r;
  zero_report(&r);
  uint32_t n = (uint32_t)entries.size();
  if (n > MAX_ROP_ENTRIES) n = MAX_ROP_ENTRIES;
  r.depth          = n;
  r.entry_count    = n;
  r.snapshot_wrptr = n;       /* < MAX_ROP_ENTRIES, so storage order = time order */
  r.verdict        = MONITOR_VERDICT_UNKNOWN;
  for (uint32_t i = 0; i < n; i++) r.entries[i] = entries[i];

  printf("\n--- case: %s (%u entries) ---\n", label, n);
  auto res = check_trace(r, cfg, bin);
  printf("  binary hash : %s\n", res.binary_hash_status.c_str());
  printf("  checked     : %u\n", res.entries_checked);
  printf("  skipped     : %u\n", res.entries_skipped);
  printf("  violations  : %zu\n", res.violations.size());
  size_t cap = res.violations.size() < 8 ? res.violations.size() : 8;
  for (size_t i = 0; i < cap; i++)
    printf("    [%2u] %s\n",
           res.violations[i].entry_idx,
           res.violations[i].detail.c_str());
  printf("  verdict     : %s\n",
         res.valid ? "TRACE VALID"
                   : "*** CFI VIOLATION DETECTED ***");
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
  run_case("legal call/return", cfg, bin, legal);

  /* Case 2: ROP chain.
   * Setup: a "fake" call through handle's ret arrives at rop_step; then
   * rop_step's ret hits another rop_step, etc. -- the canonical poisoned
   * saved-ra chain.  We cannot witness the original CALL into rop_step
   * because there isn't one -- the chain is entered by hijacking handle's
   * RA.  In CTR terms this surfaces as: handle's RET goes to rop_step.
   * The shadow stack here started empty (window opens mid-execution),
   * so the FIRST violation is the no-CFG-edge case for the spurious
   * call into rop_step; subsequent rop_step rets either (a) chain into
   * each other, or (b) rop_step's ret target lands somewhere unexpected.
   * Either way we want check_trace to call this trace invalid. */
  std::vector<rop_ctr_entry> rop;
  /* a few legal frames first to populate the shadow stack so the RA
   * hijack on the third entry produces a "shadow stack expected X"
   * violation rather than just an empty-stack tolerance. */
  rop.push_back({hex(main_call_pc), hex(handle_addr),
                  CTR_TYPE_DIRECT_CALL, 0});
  /* attacker-driven RET out of handle that lands on rop_step instead
   * of main_call_ret: */
  rop.push_back({hex(handle_ret_pc), hex(rop_step),
                  CTR_TYPE_RETURN, 0});
  /* rop_step's own ret hits another rop_step (gadget chain): */
  for (int i = 0; i < 4; i++)
    rop.push_back({hex(rop_step_ret_pc), hex(rop_step),
                    CTR_TYPE_RETURN, 0});
  run_case("ROP chain (handle ret hijacked into rop_step)", cfg, bin, rop);

  return 0;
}
