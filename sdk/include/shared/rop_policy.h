/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * ROP attestation policy structures shared between the SM, eapp, and verifier.
 *
 * Flow:
 *   1. eapp builds rop_attest_request and calls attest_enclave(report, &req, sizeof(req))
 *   2. SM detects the magic, reads CTR hardware, analyzes for ROP, writes
 *      rop_attest_data back into report.enclave.data and signs it.
 *   3. Third party verifies the Ed25519 signature chain and interprets the
 *      rop_attest_data to confirm whether ROP was detected.
 */
#ifndef __ROP_POLICY_H__
#define __ROP_POLICY_H__

#include <stdint.h>

/* Magic value in the first 4 bytes signals an ROP attestation request.
 * ASCII "ROPR" in little-endian. */
#define ROP_ATTEST_MAGIC    0x52505052UL
#define ROP_REPORT_VERSION  1U

/* Flags written by SM into rop_attest_data.flags */
#define ROP_DETECTED_FLAG   (1U << 0)   /* ROP pattern detected */
#define ROP_CTR_EMPTY_FLAG  (1U << 1)   /* CTR buffer was empty (CTR not enabled?) */

/* Maximum CTR entries captured into the report (fits 1024-byte data limit). */
#define MAX_ROP_ENTRIES     30

/* Branch types per RISC-V Ssctr spec (CTRDATA[3:0]) */
#define CTR_TYPE_NONE              0
#define CTR_TYPE_EXCEPTION         1
#define CTR_TYPE_INTERRUPT         2
#define CTR_TYPE_TRAP_RET          3
#define CTR_TYPE_NONTAKEN_BRANCH   4
#define CTR_TYPE_TAKEN_BRANCH      5
#define CTR_TYPE_INDIRECT_CALL     8
#define CTR_TYPE_DIRECT_CALL       9
#define CTR_TYPE_INDIRECT_JUMP    10
#define CTR_TYPE_DIRECT_JUMP      11
#define CTR_TYPE_CO_ROUTINE_SWAP  12
#define CTR_TYPE_RETURN           13
#define CTR_TYPE_OTHER_IND_JUMP   14
#define CTR_TYPE_OTHER_DIR_JUMP   15

/* One captured CTR entry (24 bytes). */
struct rop_ctr_entry {
  uint64_t from;    /* branch source address (CTRSOURCE with VALID bit cleared) */
  uint64_t to;      /* branch target address (CTRTARGET with MISP bit in flags)  */
  uint32_t type;    /* CTR_TYPE_* from CTRDATA[3:0] */
  uint32_t flags;   /* bit 0: mispredicted */
};

/* Phase 2/3: CTR snapshot ring entry shared between SM, runtime, and eapps. */
#define CTR_SNAPSHOT_MAX_ENTRIES   256

/* Tamper-detection bits raised by the SM at sample time when CTR config
 * has drifted from the Phase 1 baseline.  Phase 4 onward: SM no longer
 * computes ROP_LIKELY -- detection is delegated to the verifier's CFG
 * checker.  The bit is kept reserved for layout stability. */
#define CTR_ALERT_NONE             0u
#define CTR_ALERT_MSTATEEN_DRIFT   (1u << 0)
#define CTR_ALERT_SCTRCTL_DRIFT    (1u << 1)
#define CTR_ALERT_SCTRDEPTH_DRIFT  (1u << 2)
/* (1u << 3) was CTR_ALERT_ROP_LIKELY in Phase 1-3+D; retired in Phase 4
 * when the heuristic moved out of the SM.  Reserved to keep on-wire
 * compatibility with older verifier builds that read this position. */
#define CTR_ALERT_RESERVED_3       (1u << 3)

struct ctr_snapshot {
  uint64_t mtime;           /* mtime CSR value at capture                  */
  uint64_t satp;            /* S-mode satp at capture (process identity)   */
  uint32_t depth;           /* number of valid entries[] below             */
  uint32_t alert_flags;     /* CTR_ALERT_* bitfield, 0 means HW intact     */
  uint32_t wrptr;           /* sctrstatus.WRPTR at capture (HW write head) */
  uint32_t reserved;        /* keep struct 8-byte aligned                  */
  struct rop_ctr_entry entries[CTR_SNAPSHOT_MAX_ENTRIES];
};

/* Phase 3-3: monitor-enclave attestation report.  The monitor enclave
 * pulls a snapshot from the SM ring, runs ROP analysis locally, and asks
 * attest_enclave to sign the result.  Magic intentionally differs from
 * ROP_ATTEST_MAGIC so the SM does not run its own analysis on top. */
#define MONITOR_REPORT_MAGIC   0x544E4F4DUL  /* "MONT" little-endian */
#define MONITOR_REPORT_VERSION 1U

#define MONITOR_VERDICT_NORMAL  0u
#define MONITOR_VERDICT_ROP     1u
/* Phase 4 onward: SM/eapp do not compute a verdict.  The verifier
 * runs CFG-based path checking and produces the final judgement, so
 * the report carries UNKNOWN to signal "raw evidence, please verify". */
#define MONITOR_VERDICT_UNKNOWN 2u

struct monitor_report {
  uint32_t magic;        /* MONITOR_REPORT_MAGIC                       */
  uint32_t version;
  uint8_t  nonce[32];    /* verifier-supplied nonce, echoed for binding */
  uint64_t mtime;        /* mtime of the analyzed snapshot              */
  uint64_t satp;         /* satp of the analyzed snapshot               */
  uint32_t depth;        /* number of CTR entries in the snapshot       */
  uint32_t alert_flags;  /* CTR_ALERT_* observed at sample time         */
  uint32_t ret_count;    /* RETURN entries in the snapshot              */
  uint32_t call_count;   /* DIRECT_CALL + INDIRECT_CALL entries         */
  uint32_t gadget_count; /* short-distance returns (informational)      */
  uint32_t verdict;      /* MONITOR_VERDICT_*                           */
  uint32_t entry_count;  /* number of evidence entries below            */
  uint32_t snapshot_wrptr; /* HW WRPTR at sample time, for time reorder  */
  /* Phase 4: SHA-256 of the daemon binary the verifier should hold.
   * Filled by the eapp from a host-supplied OCALL once Phase 7 wires
   * that up; until then it is left zeroed -- legacy verifiers ignore
   * trailing bytes outside the bounded fields. */
  uint8_t  expected_binary_hash[32];
  struct rop_ctr_entry entries[MAX_ROP_ENTRIES];
};

/*
 * Written by SM into report.enclave.data when magic matches.
 * sizeof = 4+4+32+4+4+4+4+4+4 + 30*24 = 64 + 720 = 784 bytes (< 1024).
 */
struct rop_attest_data {
  uint32_t magic;                            /* ROP_ATTEST_MAGIC */
  uint32_t version;                          /* ROP_REPORT_VERSION */
  uint8_t  nonce[32];                        /* caller nonce echoed from request */
  uint32_t flags;                            /* ROP_*_FLAG bitfield */
  uint32_t ret_count;                        /* total RETURN entries in CTR */
  uint32_t call_count;                       /* total CALL entries in CTR */
  uint32_t gadget_count;                     /* short-gadget sequences detected */
  uint32_t entry_count;                      /* number of valid entries below */
  uint32_t reserved;
  struct rop_ctr_entry entries[MAX_ROP_ENTRIES];
};

/*
 * Sent by eapp as the "data" argument to attest_enclave().
 * The SM detects magic, reads CTR, overwrites this with rop_attest_data.
 */
struct rop_attest_request {
  uint32_t magic;     /* ROP_ATTEST_MAGIC */
  uint32_t reserved;
  uint8_t  nonce[32]; /* random nonce supplied by the verifier */
};

/* Phase 7: binary-info exchange between the host runner and the
 * monitor enclave.  The host owns the daemon ELF, computes its
 * SHA3-256, and parses the .text bounds; it ships the result to the
 * eapp through OCALL_GET_BINARY_INFO so the eapp can (a) embed the
 * hash into the signed report.expected_binary_hash and (b) ask the SM
 * for a snapshot whose entries reference [text_base, text_base+
 * text_size) -- i.e. one actually generated by the daemon being
 * attested rather than by the monitor enclave's own startup. */
struct binary_info {
  uint8_t  sha3_256[32];
  uint64_t text_base;
  uint64_t text_size;
  /* Phase 8: Linux satp value of the target process, resolved from its
   * pid via KEYSTONE_IOC_GET_PROC_SATP.  When non-zero the eapp asks
   * the SM to pin to this exact page table; when zero the SM falls
   * back to the Phase 7 heuristic filter. */
  uint64_t target_satp;
};

#ifdef __cplusplus
#include <cstdint>

static inline const char* rop_branch_type_str(uint32_t type) {
  switch (type) {
    case CTR_TYPE_NONE:             return "NONE";
    case CTR_TYPE_EXCEPTION:        return "EXCEPTION";
    case CTR_TYPE_INTERRUPT:        return "INTERRUPT";
    case CTR_TYPE_TRAP_RET:         return "TRAP_RET";
    case CTR_TYPE_NONTAKEN_BRANCH:  return "NONTAKEN_BR";
    case CTR_TYPE_TAKEN_BRANCH:     return "TAKEN_BR";
    case CTR_TYPE_INDIRECT_CALL:    return "IND_CALL";
    case CTR_TYPE_DIRECT_CALL:      return "DIR_CALL";
    case CTR_TYPE_INDIRECT_JUMP:    return "IND_JUMP";
    case CTR_TYPE_DIRECT_JUMP:      return "DIR_JUMP";
    case CTR_TYPE_CO_ROUTINE_SWAP:  return "COROUTINE";
    case CTR_TYPE_RETURN:           return "RETURN";
    case CTR_TYPE_OTHER_IND_JUMP:   return "OTHER_IND_JUMP";
    case CTR_TYPE_OTHER_DIR_JUMP:   return "OTHER_DIR_JUMP";
    default:                        return "RESERVED";
  }
}
#endif /* __cplusplus */

#endif /* __ROP_POLICY_H__ */
