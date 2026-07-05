/* SPDX-License-Identifier: BSD-2-Clause */
#include "target_measure.h"

#ifdef KEYSTONE_CTR_ENABLED

#include "page.h"            /* PTE_*, RISCV_PGSIZE, RISCV_PGSHIFT, PTE_PPN_SHIFT */
#include <sbi/sbi_string.h>

/* QEMU virt and the Keystone target place DRAM at 0x80000000.  Bound
 * every physical address the walk produces to a generous DRAM window so
 * a malicious S-mode page table cannot steer the M-mode reads at MMIO or
 * off-memory addresses. */
#define TM_DRAM_BASE   0x80000000UL
#define TM_DRAM_END    (TM_DRAM_BASE + (16UL << 30))   /* 16 GiB ceiling */

#define TM_VPN_BITS    9
#define TM_VPN_MASK    ((1UL << TM_VPN_BITS) - 1)
#define TM_PPN_MASK    0xfffffffffffUL   /* 44-bit PPN, bits [43:0] */

static inline int tm_pa_in_dram(uint64_t pa) {
  return pa >= TM_DRAM_BASE && pa < TM_DRAM_END;
}

/* Number of page-table levels for the satp mode; 0 = bare/unsupported. */
static int tm_levels(uint64_t satp, uint64_t *root_ppn) {
  uint64_t mode = (satp >> 60) & 0xfUL;
  *root_ppn = satp & TM_PPN_MASK;
  switch (mode) {
    case 8:  return 3;   /* Sv39 */
    case 9:  return 4;   /* Sv48 */
    case 10: return 5;   /* Sv57 */
    default: return 0;   /* bare or unsupported */
  }
}

int tm_translate(uint64_t satp, uint64_t va, uint64_t *pa_out, uint64_t *pte_out) {
  uint64_t root_ppn;
  int levels = tm_levels(satp, &root_ppn);
  if (levels == 0)
    return -1;

  uint64_t ppn = root_ppn;
  for (int lvl = levels - 1; lvl >= 0; lvl--) {
    uint64_t vpn      = (va >> (RISCV_PGSHIFT + TM_VPN_BITS * lvl)) & TM_VPN_MASK;
    uint64_t pte_addr = (ppn << RISCV_PGSHIFT) + vpn * sizeof(uint64_t);
    if (!tm_pa_in_dram(pte_addr))
      return -1;

    uint64_t pte = *(volatile uint64_t *)(uintptr_t)pte_addr;
    if (!(pte & PTE_V))
      return -1;

    if ((pte & (PTE_R | PTE_W | PTE_X)) == 0) {
      /* pointer PTE: descend to the next level */
      ppn = (pte >> PTE_PPN_SHIFT) & TM_PPN_MASK;
      continue;
    }

    /* leaf PTE (possibly a superpage): keep the PTE's PPN above this
     * level and take the VA's low bits below it. */
    uint64_t off_bits = RISCV_PGSHIFT + TM_VPN_BITS * lvl;
    uint64_t off_mask = (off_bits >= 64) ? ~0UL : ((1UL << off_bits) - 1);
    uint64_t pa       = ((pte >> PTE_PPN_SHIFT) & TM_PPN_MASK) << RISCV_PGSHIFT;
    pa = (pa & ~off_mask) | (va & off_mask);

    if (pte_out) *pte_out = pte;
    if (pa_out)  *pa_out  = pa;
    return 0;
  }
  return -1;   /* ran out of levels without a leaf */
}

int sm_measure_code(uint64_t satp, uint64_t va_base, uint64_t va_size,
                    uint8_t out[MDSIZE], struct code_meas_stats *st) {
  hash_ctx ctx;
  hash_init(&ctx);
  if (st)
    sbi_memset(st, 0, sizeof(*st));
  if (va_size == 0) {
    hash_finalize(out, &ctx);
    return -1;
  }

  uint64_t va     = va_base & ~((uint64_t)RISCV_PGSIZE - 1);
  uint64_t va_end = va_base + va_size;
  uint32_t measured = 0;

  for (; va < va_end; va += RISCV_PGSIZE) {
    uint64_t pa, pte;
    if (tm_translate(satp, va, &pa, &pte) != 0) {
      if (st) st->pages_missing++;
      continue;
    }
    if (!(pte & PTE_X)) { if (st) st->pages_nonexec++; continue; }
    if (!(pte & PTE_U)) { if (st) st->pages_nonuser++; continue; }
    if (!tm_pa_in_dram(pa) || !tm_pa_in_dram(pa + RISCV_PGSIZE - 1)) {
      if (st) st->pages_missing++;
      continue;
    }
    /* W^X: a page that is executable AND writable is a code-injection
     * red flag; legit .text is r-x.  Count it but still hash it (the
     * hash will differ from the vendor reference anyway). */
    if ((pte & PTE_W) && st) st->pages_wx++;
    hash_extend_page(&ctx, (void *)(uintptr_t)pa);
    if (st) st->pages_measured++;
    measured++;
  }

  hash_finalize(out, &ctx);
  return measured > 0 ? 0 : -1;
}

#endif /* KEYSTONE_CTR_ENABLED */
