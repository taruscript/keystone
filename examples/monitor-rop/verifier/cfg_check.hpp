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
  uint32_t    entry_idx;       /* index in time-ordered trace */
  std::string detail;
};

struct CfgCheckResult {
  bool                       valid = true;
  uint32_t                   entries_checked = 0;
  uint32_t                   entries_skipped = 0;   /* outside .text */
  std::vector<CfgViolation>  violations;
  std::string                binary_hash_status;    /* human-readable */
};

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
