/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * CTR-based ROP detection for the Keystone Security Monitor.
 *
 * Called from attest_enclave() after copying the eapp's request data.
 * Reads the CTR hardware buffer (via SISELECT/SIREG indirect CSRs) from
 * M-mode, analyzes the branch trace for ROP patterns, and writes a signed
 * rop_attest_data record back into the attestation report's data section.
 *
 * Why M-mode can read CTR during attest_enclave:
 *   ctr_clear_records() is only called from swap_prev_smode_csrs(), which is
 *   only invoked on stop_enclave / context-switch paths -- NOT on the regular
 *   SBI call path used by attest_enclave.  The CTR buffer therefore still
 *   contains the enclave's trace when the SM handles the SBI call.
 */
#ifndef _CTR_ROP_H_
#define _CTR_ROP_H_

#include <stdint.h>

/* Mirror the compile-time guard used in thread.c */
#if defined(KEYSTONE_ENABLE_CTR) && defined(__riscv) && (__riscv_xlen == 64)
#define KEYSTONE_CTR_ENABLED 1
#endif

/* Shared policy constants and struct definitions (same as SDK header) */
#define ROP_ATTEST_MAGIC    0x52505052UL
#define ROP_REPORT_VERSION  1U
#define ROP_DETECTED_FLAG   (1U << 0)
#define ROP_CTR_EMPTY_FLAG  (1U << 1)
#define MAX_ROP_ENTRIES     30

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

struct rop_ctr_entry {
  uint64_t from;
  uint64_t to;
  uint32_t type;
  uint32_t flags;
};

struct rop_attest_data {
  uint32_t magic;
  uint32_t version;
  uint8_t  nonce[32];
  uint32_t flags;
  uint32_t ret_count;
  uint32_t call_count;
  uint32_t gadget_count;
  uint32_t entry_count;
  uint32_t reserved;
  struct rop_ctr_entry entries[MAX_ROP_ENTRIES];
};

struct rop_attest_request {
  uint32_t magic;
  uint32_t reserved;
  uint8_t  nonce[32];
};

#ifdef KEYSTONE_CTR_ENABLED
/* CSR numbers for Ssctr / Sscsrind (from RISC-V Ssctr 1.0 spec) */
#ifndef CSR_SISELECT
#define CSR_SISELECT  0x150
#endif
#ifndef CSR_SIREG
#define CSR_SIREG     0x151
#endif
#ifndef CSR_SIREG2
#define CSR_SIREG2    0x152
#endif
#ifndef CSR_SIREG3
#define CSR_SIREG3    0x153
#endif
#ifndef CSR_SCTRCTL
#define CSR_SCTRCTL   0x14e
#endif
#ifndef CSR_SCTRSTATUS
#define CSR_SCTRSTATUS 0x14f
#endif
#ifndef CSR_SCTRDEPTH
#define CSR_SCTRDEPTH 0x15f
#endif

#ifndef CTR_ENTRIES_FIRST
#define CTR_ENTRIES_FIRST  0x200
#endif
#ifndef CTR_ENTRIES_LAST
#define CTR_ENTRIES_LAST   0x2ff
#endif

/* CTRSOURCE / CTRTARGET / CTRDATA bit definitions */
#define CTRSOURCE_VALID    0x1UL   /* bit 0 of SIREG: entry is valid */
#define CTRTARGET_MISP     0x1UL   /* bit 0 of SIREG2: branch mispredicted */
#define CTRDATA_TYPE_MASK  0xFUL   /* bits [3:0] of SIREG3 */
#define SCTRDEPTH_MASK     0x7UL   /* bits [2:0] of SCTRDEPTH */

/*
 * Read CTR entries, perform ROP analysis, and fill *out.
 * req->nonce is echoed into out->nonce.
 */
void sm_ctr_rop_analyze(struct rop_attest_data *out,
                         const struct rop_attest_request *req);
#endif /* KEYSTONE_CTR_ENABLED */

#endif /* _CTR_ROP_H_ */
