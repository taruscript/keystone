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

/* Size in bytes of the signed `struct report` the SM returns from
 * attest_enclave() (definition in sm/src/enclave.h).  It is FIXED
 * regardless of the signed data_len because enclave_report.data is a
 * fixed ATTEST_DATA_MAXLEN-byte array:
 *
 *   enclave_report = hash(MDSIZE=64) + data_len(8)
 *                    + data(ATTEST_DATA_MAXLEN=8192) + signature(64)  = 8328
 *   sm_report      = hash(64) + public_key(32) + signature(64)        =  160
 *   + dev_public_key(32)                                              =   32
 *                                                                      = 8520
 *
 * Every attest_enclave() caller's report buffer must be at least this
 * big, and the eyrie runtime copies exactly this many bytes back to the
 * caller (runtime/call/syscall.c).  sm/src/enclave.c static-asserts
 * sizeof(struct report) == KEYSTONE_REPORT_SIZE, so any change to
 * ATTEST_DATA_MAXLEN that is not mirrored here fails the SM build. */
#define KEYSTONE_REPORT_SIZE  8520u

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

/* Phase 2/3: CTR snapshot ring entry shared between SM, runtime, and eapps.
 *
 * Phase 10 shrunk this from 256 to 64.  The HW CTR ring is 256 deep but
 * we only ever ship MAX_ROP_ENTRIES (=30) branches per frame to the
 * verifier, so a 64-entry buffer in the snapshot is plenty.  The cost
 * being optimised is the SM-side slow path: reading one CTR entry takes
 * 5 indirect CSR ops, so 256 entries == 1280 CSR ops per trap.  At the
 * vuln-server's ~10 kHz busy-loop syscall rate the SM would otherwise
 * saturate the emulated CPU during the brief unfrozen window between
 * `register` and `freeze`. */
#define CTR_SNAPSHOT_MAX_ENTRIES   64

/* Tamper-detection bits raised by the SM at sample time when CTR config
 * has drifted from the Phase 1 baseline.  Phase 4 onward: SM no longer
 * computes ROP_LIKELY -- detection is delegated to the verifier's CFG
 * checker.  The bit is kept reserved for layout stability. */
#define CTR_ALERT_NONE             0u
#define CTR_ALERT_MSTATEEN_DRIFT   (1u << 0)
#define CTR_ALERT_SCTRCTL_DRIFT    (1u << 1)
#define CTR_ALERT_SCTRDEPTH_DRIFT  (1u << 2)
/* Phase 11: mstatus.TVM is the trusted boundary for per-address-space
 * attribution.  If it is clear, S-mode can change satp without an M-mode
 * snapshot and every per-satp claim is unsound.  Bit 3 was reserved after
 * the old ROP heuristic was retired, so reuse it for this structural
 * baseline check. */
#define CTR_ALERT_TVM_DRIFT        (1u << 3)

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
/* Phase 10 multi-frame: version 2 carries up to MONITOR_FRAMES_MAX
 * per-satp frames (each a slice of the SM's preserve ring).  Older
 * v1 readers consumed a single embedded trace; the v2 layout moves
 * per-frame fields into struct monitor_frame so the verifier can
 * CFG-check every frame the SM observed under the watched satp. */
#define MONITOR_REPORT_VERSION 4U

#define MONITOR_VERDICT_NORMAL  0u
#define MONITOR_VERDICT_ROP     1u
/* Phase 4 onward: SM/eapp do not compute a verdict.  The verifier
 * runs CFG-based path checking and produces the final judgement, so
 * the report carries UNKNOWN to signal "raw evidence, please verify". */
#define MONITOR_VERDICT_UNKNOWN 2u

/* Phase B (#2 Trusted Target Binding): flags for the SM's independent
 * measurement of the target's executable code.  MEASURED = the SM walked
 * the target page table and hashed at least one mapped X page;
 * RANGE_INCOMPLETE = some pages in the declared .text range were not
 * mapped executable+user (the measurement is over a partial region and
 * must be treated fail-closed). */
#define SM_CODE_MEASURED          (1u << 0)
#define SM_CODE_RANGE_INCOMPLETE  (1u << 1)
#define SM_CODE_WX                (1u << 2)  /* writable+executable page seen */

/* Phase 10: maximum number of frames a single signed report can
 * carry.  Matches CTR_WATCH_RING_K in the SM (sm/src/ctr_snapshot.c).
 * sizeof(monitor_report) ~= 80 + 64*752 = 48208 bytes, so
 * ATTEST_DATA_MAXLEN must be at least 64 KiB.  Larger K + smaller
 * report no longer trade off against SM heuristics -- the verifier
 * walks ALL K frames and reports any CFI violation, so K is bounded
 * only by signing cost and BSS budget. */
#define MONITOR_FRAMES_MAX  8

/* One captured frame from the SM's per-satp preserve ring.  All
 * fields except entries[] are copied verbatim from struct
 * ctr_snapshot; entries[] is the verifier-friendly subset (most
 * recent MAX_ROP_ENTRIES branches in time order, decoded out of
 * the HW ring on the eapp side). */
struct monitor_frame {
  uint64_t mtime;
  uint64_t satp;
  uint32_t depth;
  uint32_t wrptr;
  uint32_t alert_flags;
  uint32_t entry_count;
  struct rop_ctr_entry entries[MAX_ROP_ENTRIES];
};

struct monitor_report {
  uint32_t magic;        /* MONITOR_REPORT_MAGIC                       */
  uint32_t version;      /* MONITOR_REPORT_VERSION (=2)                */
  uint8_t  nonce[32];    /* verifier-supplied nonce, echoed for binding */
  /* SHA-256 of the daemon binary the verifier holds; lets the verifier
   * reject reports paired with the wrong CFG file.  Host fills via
   * OCALL_GET_BINARY_INFO; zeroed when no binary info was supplied. */
  uint8_t  expected_binary_hash[32];
  uint32_t verdict;      /* MONITOR_VERDICT_*                          */
  uint32_t frame_count;  /* 0..MONITOR_FRAMES_MAX                      */
  /* Phase B (#2 Trusted Target Binding).  The eapp fills the three input
   * fields from binary_info; the SM, at attest time, walks the page
   * table rooted at sm_target_satp and hashes the executable pages
   * actually mapped in [sm_text_base, sm_text_base+sm_text_size),
   * writing sm_code_hash/pages/flags before signing.  This lets the
   * verifier trust the SM's independent measurement instead of the
   * untrusted host's self-declared expected_binary_hash. */
  uint64_t sm_target_satp;   /* eapp input: watched process satp        */
  uint64_t sm_text_base;     /* eapp input: .text base VA               */
  uint64_t sm_text_size;     /* eapp input: .text size                  */
  uint8_t  sm_code_hash[64]; /* SM output: SHA3-512 of mapped X pages   */
  uint32_t sm_code_pages;    /* SM output: pages measured               */
  uint32_t sm_code_missing;  /* SM output: pages unmapped in range      */
  uint32_t sm_code_nonexec;  /* SM output: pages mapped but not X       */
  uint32_t sm_code_wx;       /* SM output: writable+executable pages    */
  uint32_t sm_code_flags;    /* SM output: SM_CODE_*                     */
  struct monitor_frame frames[MONITOR_FRAMES_MAX];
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
