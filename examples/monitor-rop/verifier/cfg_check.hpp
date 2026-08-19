/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * CFG-based path checking for monitor-rop attestation reports.
 *
 * Owns a parsed cfg.json (vendor-supplied) and walks the CTR trace from
 * a monitor_report against it.  Reports each entry that does not lie on
 * a legal control-flow edge -- the textbook signature of a ROP chain
 * driven by an overwritten saved RA.
 */
#ifndef _MONITOR_ROP_CFG_CHECK_HPP_
#define _MONITOR_ROP_CFG_CHECK_HPP_

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "shared/rop_policy.h"

struct CfgBranch {
  std::string kind;            /* "ret", "call", "jump", "branch",
                                  "indirect_call", "indirect_jump" */
  uint64_t    target  = 0;     /* direct call/jump only */
  uint64_t    ret_addr = 0;    /* call only */
  uint32_t    size    = 0;     /* 2 or 4 */
  std::vector<uint64_t> targets;            /* conditional branch */
  std::vector<uint64_t> possible_targets;   /* indirect call/jump */
  std::string function;
};

struct CfgFunction {
  uint64_t start;
  uint64_t end;
};

struct Cfg {
  std::vector<uint8_t>           binary_hash;        /* SHA3-256 */
  uint64_t                       text_base = 0;
  uint64_t                       text_size = 0;
  std::map<uint64_t, CfgBranch>  branches;
  std::map<std::string, CfgFunction> functions;
  std::vector<uint64_t>          indirect_target_pool;
};

struct CfgViolation {
  uint32_t    frame_idx;       /* which monitor_frame (0..frame_count-1) */
  uint32_t    entry_idx;       /* index in time-ordered trace within frame */
  std::string detail;
};

/* Three-valued, fail-closed verdict (thesis Trace Contract / USENIX P2).
 * A trace is VALID only when it is BOTH violation-free AND carries enough
 * in-scope evidence to justify that conclusion.  INVALID means a concrete
 * control-flow integrity violation was observed.  INCONCLUSIVE means the
 * evidence is insufficient (0 frames, 0 in-.text branches checked, or the
 * verifier's Trace Contract on coverage/loss was not met) -- it is NOT a
 * pass.  The old fail-open behaviour (empty/out-of-scope trace -> VALID)
 * is exactly what this replaces. */
enum class CfgVerdict { VALID, INVALID, INCONCLUSIVE };

const char* cfg_verdict_str(CfgVerdict v);

struct CfgCheckResult {
  CfgVerdict                 verdict = CfgVerdict::INCONCLUSIVE;
  bool                       valid = false;  /* == (verdict==VALID); kept for callers */
  uint32_t                   frames_present  = 0;   /* frames actually walked        */
  uint64_t                   captured        = 0;   /* branches shipped across frames */
  uint32_t                   entries_checked = 0;   /* in-.text, CFG-checked          */
  uint32_t                   entries_skipped = 0;   /* outside .text                  */
  uint32_t                   unverifiable_returns = 0; /* RET without proven CALL      */
  uint64_t                   dropped         = 0;   /* SM depth beyond shipped subset */
  uint32_t                   frames_ring_saturated = 0;   /* HW/SM CTR ring wrapped   */
  bool                       any_frame_truncated = false; /* frame hit MAX_ROP_ENTRIES */
  bool                       frame_window_full = false;   /* K slots: overwrite unknown */
  uint64_t                   obs_span        = 0;   /* newest-oldest frame mtime (#7) */
  uint64_t                   max_gap         = 0;   /* largest gap between samples (#7)*/
  std::vector<CfgViolation>  violations;
  std::string                binary_hash_status;    /* human-readable */
  std::string                inconclusive_reason;   /* set when verdict==INCONCLUSIVE */
};

/* Verifier policy: how much in-scope evidence a violation-free trace must
 * carry before it may be reported VALID (thesis §Trace Contract, USENIX
 * P2).  Anything below these bounds is downgraded to INCONCLUSIVE rather
 * than silently accepted.  Defaults are permissive except for the two
 * structural checks (>=1 frame, >=1 checked branch) which check_trace
 * already enforces unconditionally.  Loss defaults are fail-closed; a
 * caller may explicitly relax them through verifier policy where the OS is
 * trusted or availability is preferred over an attestation claim. */
struct TraceContract {
  uint32_t min_frames            = 1;           /* need >=1 captured frame           */
  uint32_t min_checked           = 1;           /* need >=1 in-.text branch checked   */
  double   max_skip_ratio        = 1.0;         /* skipped/(checked+skipped); 1=off   */
  uint64_t max_dropped           = 0;           /* no silently omitted branches       */
  bool     reject_ring_saturated = true;        /* wrapped ring => insufficient       */
  bool     reject_frame_window_full = true;     /* K frames: no overwrite counter     */
  /* #7 freshness: largest tolerated gap (in mtime ticks) between two
   * consecutive preserved samples.  A gap beyond this is a blind window
   * in which an attack could hide, so it is fail-closed (INCONCLUSIVE). */
  uint64_t max_unobserved        = UINT64_MAX;
};

/* Apply the contract to an already-computed result.  Only ever downgrades
 * VALID -> INCONCLUSIVE (never upgrades, never clears a violation).  Sets
 * res.inconclusive_reason and returns the final verdict. */
CfgVerdict apply_trace_contract(CfgCheckResult& res, const TraceContract& c);

/* Parse a cfg.json file written by sdk/tools/cfg_extract/cfg_extract.py.
 * Returns false on parse error and writes the message to *err. */
bool load_cfg(const std::string& path, Cfg& out, std::string& err);

/* Run the full CFG check and return a populated result.  binary_image is
 * the raw bytes of the daemon ELF used to compute SHA3-256 against
 * report.expected_binary_hash and cfg.binary_hash. */
CfgCheckResult check_trace(const struct monitor_report& r,
                            const Cfg& cfg,
                            const std::vector<uint8_t>& binary_image);

/* Fetch the function name covering *pc*, or "?" if none.  Used by the
 * pretty-printer in verify.cpp to label trace entries. */
const std::string& cfg_function_at(const Cfg& cfg, uint64_t pc);

#endif /* _MONITOR_ROP_CFG_CHECK_HPP_ */
