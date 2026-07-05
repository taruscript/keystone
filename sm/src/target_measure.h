/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Trusted Target Binding (#2 / Phase B): SM-side measurement of the
 * executable code a监視対象 U-mode process actually has mapped.
 *
 * The host is untrusted, so its self-declared binary hash cannot be the
 * basis of the firmware-identity check (b).  Instead the SM walks the
 * page table rooted at the target's S-mode satp, finds the pages that
 * are genuinely mapped executable+user in the vendor's .text range, and
 * hashes their physical contents.  A tampered process that declares the
 * legitimate ELF hash but runs different code produces a different SM
 * measurement, so the substitution is caught.
 */
#ifndef _TARGET_MEASURE_H_
#define _TARGET_MEASURE_H_

#include <stdint.h>
#include "ctr_rop.h"  /* defines KEYSTONE_CTR_ENABLED (gated on KEYSTONE_ENABLE_CTR) */
#include "crypto.h"   /* hash_ctx, MDSIZE, hash_init/extend_page/finalize */

#ifdef KEYSTONE_CTR_ENABLED

/* Per-page accounting for one measurement pass. */
struct code_meas_stats {
  uint32_t pages_measured;   /* mapped U+X pages hashed          */
  uint32_t pages_missing;    /* unmapped / invalid PTE in range  */
  uint32_t pages_nonexec;    /* mapped but PTE_X clear           */
  uint32_t pages_nonuser;    /* mapped but PTE_U clear           */
  uint32_t pages_wx;         /* mapped X pages that are ALSO writable
                                (W^X violation = code-injection flag) */
};

/* Translate one S-mode virtual address through the page table rooted at
 * `satp` (Sv39 / Sv48 / Sv57).  Returns 0 and fills *pa_out / *pte_out on
 * a valid leaf; non-zero if unmapped, invalid, or the walk would leave
 * DRAM.  M-mode reads the page-table memory directly (no paging in
 * M-mode), exactly as attest.c hashes enclave pages by physical address. */
int tm_translate(uint64_t satp, uint64_t va, uint64_t *pa_out, uint64_t *pte_out);

/* Measure the executable code the process rooted at `satp` actually has
 * mapped in [va_base, va_base+va_size): page-align down, walk each page,
 * require PTE_V|PTE_U|PTE_X, and SHA3-512 the physical page bytes in
 * ascending-VA order.  Writes the digest to out[MDSIZE] and per-page
 * counts to *st (may be NULL).  Returns 0 when at least one page was
 * measured, -1 otherwise. */
int sm_measure_code(uint64_t satp, uint64_t va_base, uint64_t va_size,
                    uint8_t out[MDSIZE], struct code_meas_stats *st);

#endif /* KEYSTONE_CTR_ENABLED */
#endif /* _TARGET_MEASURE_H_ */
