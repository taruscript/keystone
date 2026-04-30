/* SPDX-License-Identifier: BSD-2-Clause */
#include "cfg_check.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

#include "verifier/json11.h"
extern "C" {
#include "common/sha3.h"
}

using json11::Json;

/* ───────────────────────── helpers ────────────────────────── */

static uint64_t parse_hex(const std::string& s) {
  if (s.empty()) return 0;
  size_t off = (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 2 : 0;
  return std::stoull(s.substr(off), nullptr, 16);
}

static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    unsigned v = 0;
    std::sscanf(hex.c_str() + i, "%2x", &v);
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

static std::string bytes_to_hex(const uint8_t* b, size_t n) {
  std::string s;
  s.reserve(2 * n);
  char buf[3];
  for (size_t i = 0; i < n; i++) {
    std::snprintf(buf, sizeof(buf), "%02x", b[i]);
    s.append(buf);
  }
  return s;
}

static std::string format_violation(uint32_t i, const struct rop_ctr_entry& e,
                                     const std::string& msg) {
  char buf[256];
  std::snprintf(buf, sizeof(buf),
      "entry %u: type=%s from=0x%lx to=0x%lx -- %s",
      i, rop_branch_type_str(e.type),
      (unsigned long)e.from, (unsigned long)e.to,
      msg.c_str());
  return std::string(buf);
}

/* ───────────────────────── CFG loader ─────────────────────── */

bool load_cfg(const std::string& path, Cfg& out, std::string& err) {
  std::ifstream f(path);
  if (!f) { err = "cannot open " + path; return false; }
  std::string text((std::istreambuf_iterator<char>(f)),
                    std::istreambuf_iterator<char>());

  std::string parse_err;
  Json root = Json::parse(text, parse_err);
  if (!parse_err.empty()) {
    err = "json parse: " + parse_err; return false;
  }

  out.binary_hash = hex_to_bytes(root["binary_hash_sha3_256"].string_value());
  if (out.binary_hash.size() != 32) {
    err = "binary_hash_sha3_256 must be 32 bytes (got " +
           std::to_string(out.binary_hash.size()) + ")";
    return false;
  }
  out.text_base = parse_hex(root["text_base"].string_value());
  out.text_size = parse_hex(root["text_size"].string_value());

  for (const auto& kv : root["functions"].object_items()) {
    CfgFunction fn;
    fn.start = parse_hex(kv.second["start"].string_value());
    fn.end   = parse_hex(kv.second["end"].string_value());
    out.functions[kv.first] = fn;
  }

  for (const auto& kv : root["branches"].object_items()) {
    uint64_t pc = parse_hex(kv.first);
    const Json& v = kv.second;
    CfgBranch b;
    b.kind = v["kind"].string_value();
    b.size = static_cast<uint32_t>(v["size"].int_value());
    if (v["target"].is_string())   b.target   = parse_hex(v["target"].string_value());
    if (v["ret_addr"].is_string()) b.ret_addr = parse_hex(v["ret_addr"].string_value());
    if (v["function"].is_string()) b.function = v["function"].string_value();
    for (const Json& t : v["targets"].array_items())
      b.targets.push_back(parse_hex(t.string_value()));
    for (const Json& t : v["possible_targets"].array_items())
      b.possible_targets.push_back(parse_hex(t.string_value()));
    out.branches[pc] = std::move(b);
  }

  for (const Json& t : root["indirect_target_pool"].array_items())
    out.indirect_target_pool.push_back(parse_hex(t.string_value()));

  return true;
}

/* ─────────────────── time-order reordering ───────────────── */
/* CTR is a HW ring of CTR_SNAPSHOT_MAX_ENTRIES slots.  WRPTR points
 * at the slot the HW will fill *next*, which is also the oldest valid
 * slot when the ring is full.  When depth < ring size the ring did not
 * wrap and storage order already equals time order. */
static std::vector<rop_ctr_entry>
reorder_by_wrptr(const struct monitor_report& r) {
  std::vector<rop_ctr_entry> out;
  uint32_t n = std::min<uint32_t>(r.entry_count, MAX_ROP_ENTRIES);
  out.reserve(n);

  /* The ring slot count *we sample* is bounded by MAX_ROP_ENTRIES; if
   * the SM trimmed entries[] we only have what fits.  WRPTR is mod the
   * HW depth (256) and not directly comparable to MAX_ROP_ENTRIES, so
   * the safest behaviour is: only attempt the wrptr permutation when
   * the trace is genuinely full (entry_count == MAX_ROP_ENTRIES).  In
   * the non-full case, storage order is already arrival order. */
  if (n < MAX_ROP_ENTRIES || r.snapshot_wrptr >= n) {
    for (uint32_t i = 0; i < n; i++) out.push_back(r.entries[i]);
    return out;
  }
  uint32_t start = r.snapshot_wrptr % n;
  for (uint32_t i = 0; i < n; i++)
    out.push_back(r.entries[(start + i) % n]);
  return out;
}

/* ────────────────────── trace checker ────────────────────── */

const std::string& cfg_function_at(const Cfg& cfg, uint64_t pc) {
  static const std::string none = "?";
  for (const auto& kv : cfg.functions)
    if (pc >= kv.second.start && pc < kv.second.end) return kv.first;
  return none;
}

CfgCheckResult check_trace(const struct monitor_report& r,
                            const Cfg& cfg,
                            const std::vector<uint8_t>& binary_image)
{
  CfgCheckResult res;

  /* Step 1: binary measurement.  We compute SHA3-256 of the supplied
   * ELF and compare against (a) the report's expected_binary_hash if
   * the eapp filled it in, and (b) the CFG's binary_hash.  A mismatch
   * means the CFG description is for a different daemon than the one
   * we're attesting -- everything below would be meaningless. */
  uint8_t observed[32] = {0};
  sha3((void*)binary_image.data(), binary_image.size(), observed, 32);

  bool report_hash_zero = true;
  for (int i = 0; i < 32; i++)
    if (r.expected_binary_hash[i]) { report_hash_zero = false; break; }

  if (!report_hash_zero &&
      std::memcmp(observed, r.expected_binary_hash, 32) != 0) {
    res.violations.push_back({0,
        "binary hash differs from report.expected_binary_hash"});
    res.valid = false;
  }
  if (cfg.binary_hash.size() == 32 &&
      std::memcmp(observed, cfg.binary_hash.data(), 32) != 0) {
    res.violations.push_back({0, "binary hash differs from CFG description"});
    res.valid = false;
  }
  res.binary_hash_status = bytes_to_hex(observed, 32);

  if (!res.valid) return res;  /* don't walk the trace if we don't trust it */

  /* Step 2: time reorder. */
  auto trace = reorder_by_wrptr(r);

  /* Step 3: shadow-stack walk. */
  std::vector<uint64_t> shadow;

  for (uint32_t i = 0; i < trace.size(); i++) {
    const auto& e = trace[i];

    /* Skip out-of-scope entries (kernel branches, traps).  This is
     * coarse: any branch whose source is outside the daemon's .text
     * is treated as "not described by the vendor's CFG". */
    if (e.from < cfg.text_base ||
        e.from >= cfg.text_base + cfg.text_size) {
      res.entries_skipped++;
      /* Reset shadow stack on trap/exception markers since the kernel
       * exit/entry path mangles ra -- we cannot rely on prior call
       * frames after that. */
      if (e.type == CTR_TYPE_EXCEPTION || e.type == CTR_TYPE_INTERRUPT ||
          e.type == CTR_TYPE_TRAP_RET)
        shadow.clear();
      continue;
    }
    res.entries_checked++;

    auto it = cfg.branches.find(e.from);
    if (it == cfg.branches.end()) {
      res.violations.push_back({i, format_violation(i, e,
          "no CFG branch at this PC -- code path not in static analysis")});
      res.valid = false;
      continue;
    }
    const CfgBranch& b = it->second;

    switch (e.type) {
      case CTR_TYPE_DIRECT_CALL: {
        if (b.kind != "call") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says DIRECT_CALL")});
          res.valid = false;
          break;
        }
        if (b.target != e.to) {
          char buf[128];
          std::snprintf(buf, sizeof(buf),
              "DIRECT_CALL target mismatch: CFG=0x%lx observed=0x%lx",
              (unsigned long)b.target, (unsigned long)e.to);
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
          break;
        }
        shadow.push_back(b.ret_addr);
        break;
      }

      case CTR_TYPE_INDIRECT_CALL: {
        if (b.kind != "indirect_call") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says INDIRECT_CALL")});
          res.valid = false;
          break;
        }
        bool ok = std::find(b.possible_targets.begin(),
                             b.possible_targets.end(), e.to) !=
                  b.possible_targets.end();
        if (!ok) {
          char buf[160];
          std::snprintf(buf, sizeof(buf),
              "INDIRECT_CALL to 0x%lx not in CFG possible_targets (%zu candidates)",
              (unsigned long)e.to, b.possible_targets.size());
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
        }
        shadow.push_back(b.ret_addr);
        break;
      }

      case CTR_TYPE_RETURN: {
        if (b.kind != "ret") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says RETURN")});
          res.valid = false;
          break;
        }
        if (shadow.empty()) {
          /* Window started mid-execution -- legitimate return whose
           * matching call happened before our snapshot.  Tolerate. */
          break;
        }
        uint64_t expected = shadow.back();
        shadow.pop_back();
        if (expected != e.to) {
          char buf[200];
          std::snprintf(buf, sizeof(buf),
              "RA HIJACK: shadow stack expected 0x%lx, observed return to 0x%lx (%s)",
              (unsigned long)expected, (unsigned long)e.to,
              cfg_function_at(cfg, e.to).c_str());
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
        }
        break;
      }

      case CTR_TYPE_DIRECT_JUMP:
      case CTR_TYPE_OTHER_DIR_JUMP: {
        if (b.kind != "jump") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says DIRECT_JUMP")});
          res.valid = false;
          break;
        }
        if (b.target != e.to) {
          char buf[128];
          std::snprintf(buf, sizeof(buf),
              "DIRECT_JUMP target mismatch: CFG=0x%lx observed=0x%lx",
              (unsigned long)b.target, (unsigned long)e.to);
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
        }
        break;
      }

      case CTR_TYPE_INDIRECT_JUMP:
      case CTR_TYPE_OTHER_IND_JUMP: {
        if (b.kind != "indirect_jump") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says INDIRECT_JUMP")});
          res.valid = false;
          break;
        }
        bool ok = std::find(b.possible_targets.begin(),
                             b.possible_targets.end(), e.to) !=
                  b.possible_targets.end();
        if (!ok) {
          char buf[160];
          std::snprintf(buf, sizeof(buf),
              "INDIRECT_JUMP to 0x%lx not in CFG possible_targets (%zu candidates)",
              (unsigned long)e.to, b.possible_targets.size());
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
        }
        break;
      }

      case CTR_TYPE_TAKEN_BRANCH:
      case CTR_TYPE_NONTAKEN_BRANCH: {
        if (b.kind != "branch") {
          res.violations.push_back({i, format_violation(i, e,
              "CFG kind=" + b.kind + " but trace says BRANCH")});
          res.valid = false;
          break;
        }
        bool ok = std::find(b.targets.begin(), b.targets.end(), e.to) !=
                   b.targets.end();
        if (!ok) {
          char buf[160];
          std::snprintf(buf, sizeof(buf),
              "BRANCH to 0x%lx not in CFG targets {0x%lx, 0x%lx}",
              (unsigned long)e.to,
              (unsigned long)(b.targets.size() > 0 ? b.targets[0] : 0),
              (unsigned long)(b.targets.size() > 1 ? b.targets[1] : 0));
          res.violations.push_back({i, format_violation(i, e, buf)});
          res.valid = false;
        }
        break;
      }

      case CTR_TYPE_EXCEPTION:
      case CTR_TYPE_INTERRUPT:
      case CTR_TYPE_TRAP_RET:
      case CTR_TYPE_CO_ROUTINE_SWAP:
        /* Asynchronous events; not control-flow integrity violations
         * by themselves.  Conservatively reset the shadow stack since
         * trap/return mangles ra. */
        shadow.clear();
        break;

      default:
        break;
    }
  }
  return res;
}
